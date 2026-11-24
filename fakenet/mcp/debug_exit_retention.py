# Copyright 2026 Google LLC
"""Active debug helper ownership; target lifetime is not a collection deadline."""
import os
import time

from fakenet.mcp.exit_retention import ExitRetention, FINALIZE_BUDGET
from fakenet.mcp.exit_native import TargetHandle
from fakenet.mcp.exit_backend import DEBUG
from fakenet.mcp.debug_exit import observation_deadline, validate_observation, native_exit_code


class DebugExitRetention(ExitRetention):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._debug_fds, self._debug_inherited = [], []

    def _release_debug_inputs(self):
        import msvcrt
        errors = []
        for handle in list(self._debug_inherited):
            try:
                os.set_handle_inheritable(handle, False)
                self._debug_inherited.remove(handle)
            except BaseException as exc:
                errors.append(repr(exc))
        for fd in list(self._debug_fds):
            try:
                if msvcrt.get_osfhandle(fd) not in self._debug_inherited:
                    os.close(fd)
                    self._debug_fds.remove(fd)
            except BaseException as exc:
                errors.append(repr(exc))
        if errors:
            raise RuntimeError('debug helper input release failed: ' + '; '.join(errors))

    def resources_ended(self):
        return (not self._debug_fds and not self._debug_inherited and super().resources_ended())

    def _release_gate(self):
        self._release_debug_inputs()
        super()._release_gate()

    def _prepare_record(self):
        self.record['exit_evidence_backend'] = DEBUG

    def _prepare_monitor(self):
        from fakenet.mcp.jobobject import ManagedJob
        from fakenet.mcp.service_stop import process_identity
        import msvcrt
        # Record Job ownership before spawn; failure leaves it visible to settle.
        self._helper_job = ManagedJob()
        fds, inherited = self._debug_fds, self._debug_inherited
        try:
            for _ in range(3):
                fds.append(os.open(os.devnull, os.O_RDWR | os.O_BINARY))
            for fd in fds:
                handle = msvcrt.get_osfhandle(fd)
                os.set_handle_inheritable(handle, True)
                inherited.append(handle)
            pid = self._helper_job.spawn([str(self.helper_image), '--debug', self.record['run_id']],
                                         self.directory, inherited)
            self._helper = TargetHandle(pid, allow_terminate=True)
            actual = self._helper.identity()
            import ctypes as c
            times = [c.c_uint64() for _ in range(4)]
            if not self._helper.kernel.GetProcessTimes(self._helper_job.process, *[c.byref(x) for x in times]):
                raise c.WinError(c.get_last_error())
            if actual['creation_time'] != str(times[0].value):
                raise RuntimeError('debug helper differs from original CreateProcess object')
            self._helper_identity = process_identity(pid)
            if (actual['creation_time'] != self._helper_identity['creation_time'] or
                    actual['image'].casefold() != str(self.helper_image).casefold()):
                raise RuntimeError('debug helper native identity mismatch')
        finally:
            self._release_debug_inputs()
        end = min(self.deadline or float('inf'), time.monotonic() + 30)
        while time.monotonic() < end:
            entry = self._read_optional('entry.json')
            if entry:
                if entry != dict(target=self.record, helper=self._helper_identity, acquired=True, backend=DEBUG):
                    raise RuntimeError('debug helper entry mismatch')
                self._publish('owner-acquired.json', dict(target=self.record, helper=self._helper_identity))
                break
            if self._helper.exited():
                raise RuntimeError('debug helper ended before attach')
            time.sleep(0.02)
        else:
            raise TimeoutError('debug helper initialization deadline')
        while time.monotonic() < end:
            ready = self._read_optional('debug-ready.json')
            if ready:
                if ready != dict(target=self.record, helper=self._helper_identity, attached=True, backend=DEBUG):
                    raise RuntimeError('debug helper attach acknowledgment mismatch')
                return
            if self._helper.exited():
                raise RuntimeError('debug helper ended before readiness')
            time.sleep(0.02)
        raise TimeoutError('debug attach readiness deadline')

    def _check_result(self, report):
        if self._target is None or not self._target.exited():
            raise RuntimeError('debug target native exit not observed')
        validate_observation(report, self.record, native_exit_code(self._target))
        if not report.get('dump') or native_exit_code(self._helper) != 0:
            raise RuntimeError('debug helper failed or mandatory dump missing')
        return super()._check_result(report)

    def _watch(self):
        stage = 'observe debug exit event'
        try:
            while True:
                now = time.monotonic()
                if self._cancel.is_set() and self.deadline is None:
                    self.deadline = now + 60
                notice = self._read_optional('debug-observation.json')
                if notice:
                    self.deadline = observation_deadline(notice, self.record, self._helper_identity,
                                                         self.deadline, time.monotonic())
                if self._helper.exited():
                    stage = 'verify debug helper result'
                    report = self._read_optional('result.json')
                    if not report:
                        raise RuntimeError('debug helper ended without report')
                    self._finish(self._record_observation(self._check_result(report)))
                    return
                if self._target.exited() and self.deadline is None:
                    self.deadline = now + 60
                if self.deadline is not None and now >= self.deadline:
                    raise TimeoutError('debug exit evidence deadline exceeded')
                time.sleep(0.02)
        except BaseException as exc:
            self._failure = repr(exc)
            report = dict(complete=False, backend=DEBUG, target=self.record,
                          failure_stage=stage, error=self._failure)
            try:
                self._finalization_deadline = time.monotonic() + FINALIZE_BUDGET
                self._drain_existing_diagnostics(self._finalization_deadline)
                self._end_helpers(self._finalization_deadline)
                self._finish(self._record_observation(report))
            except BaseException as cleanup:
                self.result = dict(report, cleanup_error=repr(cleanup), helper_ended=False,
                                   retained_target_handle_closed=False)
        finally:
            self._finalization_deadline = None
            self.done.set()

    def collect_owner_dump(self, budget=45, force=False):
        # A resident debugger is not evidence of an in-progress dump. The
        # existing global writer flight still serializes both producers.
        return super().collect_owner_dump(budget=budget, force=True)
