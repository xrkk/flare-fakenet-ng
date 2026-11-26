"""Read-only native handles for baseline UDP owners that may exit during a run.

A PID-only absence is never proof. Handles are acquired before managed launch,
kept until the audit finishes, and never reconstructed from persisted evidence.
"""
import copy
import ntpath
import time


class NativeOwnerHandle:
    def __init__(self, pid):
        import ctypes as c
        from ctypes import wintypes as w
        self.pid = int(pid)
        self.initial_identity = None
        self.kernel = c.WinDLL('kernel32', use_last_error=True)
        self.kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.kernel.OpenProcess.restype = w.HANDLE
        self.kernel.CloseHandle.argtypes = [w.HANDLE]
        self.kernel.CloseHandle.restype = w.BOOL
        self.handle = self.kernel.OpenProcess(0x1000 | 0x100000, False, self.pid)
        if not self.handle:
            raise OSError('baseline owner handle unavailable')

    def observe(self):
        from fakenet.mcp.reboot_recovery import native_process_identity
        if not self.handle:
            raise OSError('baseline owner handle is closed')
        current = native_process_identity(self.pid, retained_handle=self.handle,
                                          retained_identity=self.initial_identity)
        if self.initial_identity is None and current.get('alive') is True:
            self.initial_identity = copy.deepcopy(current)
        return current

    def close(self):
        if self.handle:
            if not self.kernel.CloseHandle(self.handle):
                raise OSError('baseline owner handle close failed')
            self.handle = None


class EndpointOwnerHandles:
    def __init__(self, baseline, factory=NativeOwnerHandle):
        from fakenet.mcp.reboot_recovery import endpoint_rows
        self.run_id = baseline['run_id']
        self.entries = []
        self.closed = False
        context = baseline.get('reboot_context') or {}
        owners = {x['pid']: x for x in context.get('owners', [])}
        pids = {row[3] for row in endpoint_rows(baseline['sections']['listen_ports']) if row[0] == 'UDP'}
        try:
            for pid in sorted(pids):
                old = owners.get(pid) or {}
                if old.get('alive') is not True or old.get('error'):
                    continue
                handle = None
                try:
                    handle = factory(pid)
                    current = handle.observe()
                    if (current.get('alive') is not True or
                            current.get('birth_ticks') != old.get('birth_ticks') or
                            ntpath.normcase(current.get('image') or '') != ntpath.normcase(old.get('image') or '')):
                        raise ValueError('baseline owner instance changed before handle retention')
                    self.entries.append({'pid': pid, 'acquired_ns': time.time_ns(),
                                         'initial': current, 'handle': handle})
                    handle = None
                except (OSError, ValueError):
                    # Missing identity supplies no exception. The audit retains
                    # its old strict refusal for this owner.
                    pass
                finally:
                    if handle is not None:
                        handle.close()
        except BaseException:
            self.close()
            raise

    def observe(self):
        result = {'run_id': self.run_id, 'owners': [], 'closed': self.closed}
        if not self.closed:
            for entry in self.entries:
                row = {k: copy.deepcopy(v) for k, v in entry.items() if k != 'handle'}
                try:
                    row['current'] = entry['handle'].observe()
                except OSError:
                    row['current'] = {'pid': entry['pid'], 'error': 'retained native observation failed'}
                result['owners'].append(row)
        result['observed_ns'] = time.time_ns()
        return result

    def close(self):
        if self.closed:
            return
        failures = []
        for entry in self.entries:
            try:
                entry['handle'].close()
            except OSError as exc:
                failures.append(str(exc))
        if failures:
            raise OSError('; '.join(failures))
        self.closed = True
