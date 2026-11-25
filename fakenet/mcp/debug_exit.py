# Copyright 2026 Google LLC
"""Native debug events for the dedicated managed image, independent of WER.

This module never enables reporting, patches a target, or claims knowledge of
an exit initiator. Only the initial attach breakpoint is consumed; application
exceptions retain normal Windows dispatch. Every exit still requires a dump.
"""
import ctypes as c
import math
import time

from fakenet.mcp.exit_backend import DEBUG

DWORD, WORD, HANDLE, POINTER = c.c_uint32, c.c_uint16, c.c_void_p, c.c_void_p
DBG_CONTINUE = 0x10002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001


class ExceptionRecord(c.Structure):
    pass


ExceptionRecord._fields_ = [('code', DWORD), ('flags', DWORD),
    ('record', c.POINTER(ExceptionRecord)), ('address', POINTER),
    ('count', DWORD), ('information', c.c_size_t * 15)]


class ExceptionInfo(c.Structure):
    _fields_ = [('record', ExceptionRecord), ('first', DWORD)]


class CreateInfo(c.Structure):
    _fields_ = [(name, HANDLE) for name in ('file', 'process', 'thread')] + [
        ('base', POINTER), ('offset', DWORD), ('size', DWORD),
        ('tls', POINTER), ('start', POINTER), ('name', POINTER), ('unicode', WORD)]


class LibraryInfo(c.Structure):
    _fields_ = [('file', HANDLE), ('base', POINTER), ('offset', DWORD),
                ('size', DWORD), ('name', POINTER), ('unicode', WORD)]


class ExitInfo(c.Structure):
    _fields_ = [('code', DWORD)]


class EventData(c.Union):
    _fields_ = [('exception', ExceptionInfo), ('created', CreateInfo),
                ('library', LibraryInfo), ('exit', ExitInfo)]


class DebugEvent(c.Structure):
    _fields_ = [('kind', DWORD), ('pid', DWORD), ('tid', DWORD), ('data', EventData)]


def _number(value):
    return type(value) in (int, float) and math.isfinite(value)


def observation_deadline(notice, target, helper, owner_cap, now):
    if (not isinstance(notice, dict) or notice.get('backend') != DEBUG
            or notice.get('target') != target or notice.get('helper') != helper
            or notice.get('event_kind') not in (1, 5)
            or notice.get('event_kind') == 1 and notice.get('first_chance') != 0):
        raise ValueError('debug exit observation identity/event mismatch')
    start, end = notice.get('observed_monotonic'), notice.get('deadline_monotonic')
    if (not _number(start) or not _number(end) or not _number(now)
            or start > now or not start < end <= start + 60):
        raise ValueError('debug exit observation deadline mismatch')
    if owner_cap is not None and not _number(owner_cap):
        raise ValueError('debug exit owner deadline invalid')
    return min(end, owner_cap) if owner_cap is not None else end


def validate_observation(report, target, actual_exit_code):
    observed = report.get('notification') or {}
    if any(name in observed for name in ('initiator_pid', 'initiator_tid')):
        raise ValueError('debug events cannot identify an exit initiator')
    if (report.get('backend') != DEBUG or observed.get('backend') != DEBUG
            or report.get('classification') != 'process_exit_initiator_unknown'):
        raise ValueError('debug exit classification/backend mismatch')
    if (type(actual_exit_code) is not int or not 0 <= actual_exit_code <= 0xffffffff
            or type(observed.get('exit_status')) is not int
            or observed['exit_status'] != actual_exit_code):
        raise ValueError('debug event/pinned native exit code mismatch')
    if (set(observed) != {'backend', 'target_pid', 'exit_status', 'exit_tid'}
            or observed.get('target_pid') != target['pid']
            or type(observed.get('exit_tid')) is not int or observed['exit_tid'] <= 0
            or report.get('dump_timepoint') not in ('exit_debug_event',
                'unhandled_exception_debug_event', 'owner_before_job_termination')):
        raise ValueError('debug exit native observation incomplete')
    return True


def native_exit_code(target):
    if not target.exited():
        raise RuntimeError('native exit code requested before pinned process ended')
    function = target.kernel.GetExitCodeProcess
    function.argtypes, function.restype = [HANDLE, c.POINTER(DWORD)], c.c_int
    code = DWORD()
    if not function(target.handle, c.byref(code)):
        raise c.WinError(c.get_last_error())
    # WAIT signalled, rather than code != STILL_ACTIVE, proves termination.
    return code.value


class NativeDebugSession:
    """One calling thread owns the debug object and its sole pending event."""
    def __init__(self, target):
        if c.sizeof(c.c_void_p) != 8 or c.sizeof(DebugEvent) != 176:
            raise RuntimeError('debug exit backend requires verified Win64 ABI')
        self.target, self.kernel = target, c.WinDLL('kernel32', use_last_error=True)
        self.attached = False
        self.pending = None
        self.initial_breakpoint_seen = False
        for name, args in (
            ('DebugActiveProcess', [DWORD]),
            ('DebugSetProcessKillOnExit', [c.c_int]),
            ('DebugActiveProcessStop', [DWORD]),
            ('WaitForDebugEvent', [c.POINTER(DebugEvent), DWORD]),
            ('ContinueDebugEvent', [DWORD, DWORD, DWORD]),
            ('CloseHandle', [HANDLE]),
        ):
            fn = getattr(self.kernel, name)
            fn.argtypes, fn.restype = args, c.c_int

    def attach(self):
        if self.attached or self.target.exited():
            raise RuntimeError('debug target is already attached/ended')
        if not self.kernel.DebugActiveProcess(self.target.pid):
            raise c.WinError(c.get_last_error())
        self.attached = True
        if not self.kernel.DebugSetProcessKillOnExit(False):
            raise c.WinError(c.get_last_error())

    def next_event(self, timeout_ms=100):
        if not self.attached or self.pending is not None:
            raise RuntimeError('debug event owner/pending mismatch')
        event = DebugEvent()
        if not self.kernel.WaitForDebugEvent(c.byref(event), timeout_ms):
            error = c.get_last_error()
            if error == 121:
                return None
            raise c.WinError(error)
        self.pending = event
        if event.pid != self.target.pid:
            raise RuntimeError('foreign debug event refused')
        row = dict(kind=event.kind, pid=event.pid, tid=event.tid,
                   observed_monotonic=time.monotonic())
        if event.kind == 1:
            value = event.data.exception
            row.update(exception_code=value.record.code,
                       exception_address=value.record.address or 0,
                       first_chance=value.first)
        elif event.kind == 5:
            row['exit_status'] = event.data.exit.code
        return row

    def continue_event(self):
        event = self.pending
        if event is None:
            raise RuntimeError('no owned debug event')
        status = DBG_CONTINUE
        if event.kind == 1:
            if (event.data.exception.record.code == 0x80000003
                    and event.data.exception.first == 1 and not self.initial_breakpoint_seen):
                self.initial_breakpoint_seen = True
            else:
                status = DBG_EXCEPTION_NOT_HANDLED
        file_handle = (event.data.created.file if event.kind == 3 else
                       event.data.library.file if event.kind == 6 else None)
        if file_handle:
            if not self.kernel.CloseHandle(file_handle):
                raise c.WinError(c.get_last_error())
            if event.kind == 3:
                event.data.created.file = None
            else:
                event.data.library.file = None
        if not self.kernel.ContinueDebugEvent(event.pid, event.tid, status):
            raise c.WinError(c.get_last_error())
        self.pending = None
        if event.kind == 5:
            # Windows closes its event-provided process/thread handles here.
            # The separately opened TargetHandle remains owned by our caller.
            self.attached = False

    def close(self):
        if self.pending is not None:
            self.continue_event()
        if self.attached:
            if not self.kernel.DebugActiveProcessStop(self.target.pid):
                raise c.WinError(c.get_last_error())
            self.attached = False
