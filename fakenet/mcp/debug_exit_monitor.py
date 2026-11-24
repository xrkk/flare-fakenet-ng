# Copyright 2026 Google LLC
"""Dedicated debugger for the packaged managed process; no WER interaction."""
import os
import threading
import time
import uuid
from pathlib import Path
import sys

from fakenet.mcp.exit_backend import DEBUG
from fakenet.mcp.exit_files import root, read, publish, run_directory, validate_target, digest, QUOTA
from fakenet.mcp.exit_native import TargetHandle, verify_dump
from fakenet.mcp.debug_exit import NativeDebugSession, native_exit_code
from fakenet.mcp.service_stop import process_identity


def main(run_id):
    target = supervisor = session = guard = None
    report = directory = None
    finished = threading.Event()
    deadline = [time.monotonic() + 30]
    def expire():
        while not finished.wait(0.05):
            if deadline[0] is not None and time.monotonic() >= deadline[0]:
                os._exit(124)
    watchdog = threading.Thread(target=expire, name='debug-exit-window', daemon=True)
    watchdog.start()
    try:
        if str(uuid.UUID(run_id)) != run_id:
            raise ValueError('invalid debug run identity')
        record = read(root() / 'target.json')
        validate_target(record, record['pid'])
        if record['run_id'] != run_id or record.get('exit_evidence_backend') != DEBUG:
            raise ValueError('debug target backend/run mismatch')
        directory = run_directory(root(), run_id)
        if not directory.is_dir() or (directory / 'entry.json').exists():
            raise RuntimeError('debug run missing or already acquired')
        package = Path(sys.executable).resolve().parent.parent
        target = TargetHandle(record['pid'])
        actual = target.identity()
        if (actual['creation_time'] != record['creation_time'] or actual['image'] != record['image']
                or actual['image'].casefold() != str(package / 'fakenetng-mcp-managed.exe').casefold()
                or target.command_line() != record['command_line']):
            raise RuntimeError('debug managed identity mismatch')
        supervisor = TargetHandle(record['supervisor_pid'])
        if (supervisor.identity()['creation_time'] != record['supervisor_creation_time']
                or supervisor.identity()['image'].casefold() != str(package / 'fakenetng-mcp.exe').casefold()):
            raise RuntimeError('debug supervisor native identity mismatch')
        # Must be born in the independent owner-created Job, never assigned later.
        kernel = target.kernel
        import ctypes as c
        contained = c.c_int()
        kernel.GetCurrentProcess.restype = c.c_void_p
        kernel.IsProcessInJob.argtypes = [c.c_void_p, c.c_void_p, c.POINTER(c.c_int)]
        if not kernel.IsProcessInJob(kernel.GetCurrentProcess(), None, c.byref(contained)) or not contained.value:
            raise RuntimeError('debug helper is not Job contained')
        if not kernel.IsProcessInJob(target.handle, None, c.byref(contained)) or not contained.value:
            raise RuntimeError('debug managed target is not Job contained')
        helper = process_identity()
        publish(directory / 'entry.json', dict(target=record, helper=helper, acquired=True, backend=DEBUG))
        while time.monotonic() < deadline[0]:
            try:
                ack = read(directory / 'owner-acquired.json')
            except FileNotFoundError:
                if supervisor.exited(): raise RuntimeError('debug owner ended')
                time.sleep(0.02); continue
            if ack != dict(target=record, helper=helper):
                raise RuntimeError('debug helper owner ACK mismatch')
            break
        else:
            raise TimeoutError('debug owner pin deadline')
        session = NativeDebugSession(target)
        session.attach()
        # Attach-generated thread/module events are drained before ready. Only
        # the initial attach breakpoint is swallowed; application exceptions
        # remain unhandled by this observer.
        while not session.initial_breakpoint_seen:
            if supervisor.exited(): raise RuntimeError('debug owner ended during attach')
            event = session.next_event()
            if event is None: continue
            if event['kind'] == 5 or (event['kind'] == 1 and event['first_chance'] == 0):
                raise RuntimeError('debug target exited before readiness')
            session.continue_event()
        publish(directory / 'debug-ready.json', dict(target=record, helper=helper, attached=True, backend=DEBUG))
        deadline[0] = None
        report = dict(schema='fakenet.exit-result.v1', backend=DEBUG, target=record,
            helper=helper, classification='process_exit_initiator_unknown', complete=False)
        while True:
            if supervisor.exited(): raise RuntimeError('debug supervisor ended')
            event = session.next_event()
            if event is None: continue
            is_exit = event['kind'] == 5
            is_crash = event['kind'] == 1 and event['first_chance'] == 0
            if is_exit or is_crash:
                if deadline[0] is None:
                    deadline[0] = event['observed_monotonic'] + 60
                    notice = dict(backend=DEBUG, target=record, helper=helper,
                        event_kind=event['kind'], observed_monotonic=event['observed_monotonic'],
                        deadline_monotonic=deadline[0])
                    if is_crash: notice['first_chance'] = 0
                    publish(directory / 'debug-observation.json', notice)
                if not report.get('dump'):
                    from fakenet.mcp.exit_guard import SingleFlight
                    from fakenet.mcp.exit_monitor import active_bytes
                    guard = SingleFlight()
                    while not guard.acquire():
                        if time.monotonic() >= deadline[0]: raise TimeoutError('debug dump writer deadline')
                        time.sleep(0.02)
                    try:
                        final = directory / 'target.dmp'
                        if final.exists():
                            # Reuse only the owner's verified, same-run dump.
                            owner = read(directory / 'owner-dump.json')
                            size = verify_dump(final, record['pid'], QUOTA)
                            sha, checked = digest(final, QUOTA, deadline[0])
                            if owner.get('size') != size or owner.get('sha256') != sha or checked != size:
                                raise RuntimeError('debug owner dump mismatch')
                            point = 'owner_before_job_termination'
                        else:
                            remaining = QUOTA - active_bytes(root()) - 128 * 1024
                            if remaining <= 0: raise RuntimeError('debug dump quota exhausted')
                            partial = directory / 'target.dmp.partial'
                            report['dump_io'] = target.dump(partial, quota=remaining, deadline=deadline[0])
                            size = verify_dump(partial, record['pid'], remaining)
                            sha, checked = digest(partial, remaining, deadline[0])
                            if checked != size: raise RuntimeError('debug dump changed')
                            os.rename(partial, final)
                            point = 'exit_debug_event' if is_exit else 'unhandled_exception_debug_event'
                        report.update(dump=dict(name='target.dmp', size=size, sha256=sha), dump_timepoint=point)
                    finally:
                        guard.close(); guard = None
                if is_exit:
                    report['notification'] = dict(backend=DEBUG, target_pid=event['pid'],
                        exit_tid=event['tid'], exit_status=event['exit_status'])
                    session.continue_event()
                    while not target.exited():
                        if time.monotonic() >= deadline[0]: raise TimeoutError('debug native exit deadline')
                        time.sleep(0.01)
                    if native_exit_code(target) != event['exit_status']:
                        raise RuntimeError('debug/native exit code mismatch')
                    break
            session.continue_event()
        session.close(); session = None
        target.close(); target = None
        report.update(complete=True, target_handle_closed=True, completed_monotonic=time.monotonic())
        if report['completed_monotonic'] > deadline[0]: raise TimeoutError('debug collection exceeded deadline')
        publish(directory / 'result.json', report)
        return 0
    except BaseException as exc:
        if report is not None:
            report.update(complete=False, error=repr(exc)[:512])
            try: publish(directory / 'result.json', report)
            except Exception: pass
        return 2
    finally:
        try:
            if session is not None: session.close()
        finally:
            for handle in (target, supervisor):
                if handle is not None: handle.close()
            if guard is not None: guard.close()
            finished.set()
            watchdog.join(timeout=0.1)
