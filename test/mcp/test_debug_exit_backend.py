"""The WER-independent branch must be explicit and retain native proof gates."""
import copy
import hashlib
import json
from pathlib import Path

import pytest

from fakenet.mcp import config, exit_installation

SPE = 'silent-process-exit-v1'
DEBUG = 'debug-events-v1'


def test_explicit_backend_roundtrip_and_legacy_default():
    legacy = config.ServiceConfig('192.168.255.20', 28788, ['192.168.255.1'])
    assert legacy.exit_evidence_backend == SPE
    assert 'exit_evidence_backend' not in legacy.to_dict()
    current = config.ServiceConfig.from_dict(dict(listen_ip='192.168.255.20',
        listen_port=28788, allowed_host_ips=['192.168.255.1'], exit_evidence_backend=DEBUG))
    assert current.exit_evidence_backend == DEBUG
    assert current.to_dict()['exit_evidence_backend'] == DEBUG
    for value in ('', 'auto', 'disabled', 'true', True, None, ['debug-events-v1']):
        with pytest.raises(ValueError, match='exit.*backend'):
            config.ServiceConfig('192.168.255.20', 28788, ['192.168.255.1'],
                                 exit_evidence_backend=value)


def package(tmp_path, modes=None):
    names = ['fakenetng-mcp.exe', 'fakenetng-mcp-managed.exe',
             'exit-helper/fakenetng-mcp-exit-monitor.exe']
    rows = []
    for name in names:
        p = tmp_path/name; p.parent.mkdir(exist_ok=True); p.write_bytes(name.encode())
        rows.append(dict(path=name, size=p.stat().st_size,
                         sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
    manifest = dict(schema='fakenet.mcp-candidate-manifest.v1', files=rows)
    if modes is not None: manifest['exit_evidence_backends'] = modes
    (tmp_path/'mcp-candidate-manifest.json').write_text(json.dumps(manifest))
    return tmp_path


def test_debug_backend_cannot_be_enabled_on_an_old_manifest(tmp_path, monkeypatch):
    package(tmp_path)
    monkeypatch.setattr(exit_installation, 'verify_directory',
                        lambda: pytest.fail('unsupported package must fail before registry/ACL admission'))
    with pytest.raises(RuntimeError, match='not declared'):
        exit_installation.verify(tmp_path, backend=DEBUG)


def test_debug_install_only_restores_owned_SPE_registration_without_WER_changes(tmp_path, monkeypatch):
    from fakenet.mcp import exit_files, exit_guard, exit_registration
    package(tmp_path, [SPE, DEBUG]); data = tmp_path/'evidence'; data.mkdir()
    journal = data/'registration.json'; journal.write_text('{"phase":"installed"}')
    calls = []
    class Registry:
        def read(self, key, name):
            calls.append(('read', key, name))
            return None
    class Guard:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    monkeypatch.setattr(exit_guard, 'SingleFlight', Guard)
    monkeypatch.setattr(exit_installation, 'root', lambda: data)
    monkeypatch.setattr(exit_installation, 'protect_directory', lambda: data)
    monkeypatch.setattr(exit_installation, 'verify_directory', lambda: None)
    monkeypatch.setattr(exit_installation, 'assert_no_helpers', lambda p: None)
    monkeypatch.setattr(exit_registration, 'WindowsRegistry', Registry)
    def restore(registry, path):
        calls.append(('restore_owned', str(path)))
        path.write_text('{"phase":"restored"}')
    monkeypatch.setattr(exit_registration, 'restore', restore)
    monkeypatch.setattr(exit_registration, 'install', lambda *a: pytest.fail('must not arm SPE'))
    assert exit_installation.install(tmp_path, backend=DEBUG) is True
    assert any(row[0] == 'restore_owned' for row in calls)
    assert all('Windows Error Reporting' not in str(row) and 'WerSvc' not in str(row) for row in calls)


def test_debug_source_never_calls_spe_native_classification_waiver():
    from fakenet.mcp.debug_exit import validate_observation
    identity = dict(pid=42, creation_time='1234', image='managed')
    report = dict(backend=DEBUG, notification=dict(backend=DEBUG, target_pid=42,
        exit_status=0xc006, exit_tid=17), classification='process_exit_initiator_unknown',
        dump_timepoint='exit_debug_event')
    assert validate_observation(report, identity, 0xc006) is True
    for key, value in [('initiator_pid', 42), ('initiator_tid', 17)]:
        changed = copy.deepcopy(report); changed['notification'][key] = value
        with pytest.raises(ValueError, match='initiator'):
            validate_observation(changed, identity, 0xc006)
    for code in (0, 0xc007, None):
        with pytest.raises(ValueError, match='exit code'):
            validate_observation(report, identity, code)
    changed = copy.deepcopy(report); changed['classification'] = 'controlled_normal_exit'
    with pytest.raises(ValueError, match='classification'):
        validate_observation(changed, identity, 0xc006)


def test_observation_window_is_bounded_by_actual_report_and_owner_cap():
    from fakenet.mcp.debug_exit import observation_deadline
    identity = dict(pid=42, creation_time='1234')
    helper = dict(pid=44, creation_time='1236')
    notice = dict(backend=DEBUG, target=identity, helper=helper,
                  event_kind=5, observed_monotonic=100.0, deadline_monotonic=160.0)
    assert observation_deadline(notice, identity, helper, 155, 101) == 155
    for changed in [dict(notice, target=dict(pid=42, creation_time='1235')),
                    dict(notice, helper=dict(pid=44, creation_time='other')),
                    dict(notice, deadline_monotonic=161),
                    dict(notice, observed_monotonic=float('nan')),
                    dict(notice, event_kind=6)]:
        with pytest.raises(ValueError): observation_deadline(changed, identity, helper, None, 101)


def test_debug_events_do_not_swallow_application_exceptions_or_double_close_file():
    from fakenet.mcp.debug_exit import (NativeDebugSession, DebugEvent, DBG_CONTINUE,
                                       DBG_EXCEPTION_NOT_HANDLED)
    class Kernel:
        def __init__(self): self.status = []; self.closed = []; self.fail_once = True
        def CloseHandle(self, value): self.closed.append(value); return True
        def ContinueDebugEvent(self, pid, tid, status):
            self.status.append(status); return True
    obj = NativeDebugSession.__new__(NativeDebugSession)
    obj.kernel = Kernel(); obj.attached = True; obj.initial_breakpoint_seen = False
    def dispatch(code, first):
        event = DebugEvent(); event.kind = 1; event.pid = 42; event.tid = 43
        event.data.exception.record.code = code; event.data.exception.first = first
        obj.pending = event; obj.continue_event()
    dispatch(0x80000003, 1)
    dispatch(0x80000003, 1)
    dispatch(0xc0000005, 1)
    dispatch(0xc0000005, 0)
    assert obj.kernel.status == [DBG_CONTINUE] + [DBG_EXCEPTION_NOT_HANDLED] * 3
    event = DebugEvent(); event.kind = 6; event.data.library.file = 123
    obj.pending = event; obj.continue_event()
    assert obj.kernel.closed == [123] and event.data.library.file is None


def test_native_exit_status_259_is_valid_only_after_signalled_handle():
    import ctypes
    from fakenet.mcp.debug_exit import native_exit_code
    class Function:
        def __call__(self, handle, output): output._obj.value = 259; return 1
    class Kernel: GetExitCodeProcess = Function()
    class Target:
        kernel = Kernel(); handle = 42; signalled = False
        def exited(self): return self.signalled
    obj = Target()
    with pytest.raises(RuntimeError, match='before.*ended'): native_exit_code(obj)
    obj.signalled = True
    assert native_exit_code(obj) == 259


def test_resident_helper_age_is_not_an_exit_collection_deadline(monkeypatch):
    import threading
    from fakenet.mcp import debug_exit_retention as module
    obj = module.DebugExitRetention.__new__(module.DebugExitRetention)
    obj.deadline = None; obj._cancel = threading.Event(); obj.done = threading.Event()
    obj.record = dict(pid=42, creation_time='1234'); obj._helper_identity = dict(pid=44, creation_time='1')
    clock = [1000.0]
    class Target:
        def exited(self): return False
    class Helper:
        def exited(self): return clock[0] > 1120
    obj._target = Target(); obj._helper = Helper()
    monkeypatch.setattr(module.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(module.time, 'sleep', lambda _: clock.__setitem__(0, clock[0] + 61))
    obj._read_optional = lambda name: None if name == 'debug-observation.json' else {'complete': True}
    obj._check_result = lambda report: report
    obj._record_observation = lambda report: report
    obj._finish = lambda report: setattr(obj, 'result', report)
    obj._watch()
    assert obj.result['complete'] and obj.deadline is None and obj.done.is_set()


def test_real_cold_boot_fractional_deadline_keeps_exact_producer_ceiling():
    import math
    from fakenet.mcp.debug_exit import observation_deadline
    identity = dict(pid=42, creation_time='1234')
    helper = dict(pid=44, creation_time='1236')
    # Win10AI original selftest: start=72.687, end=132.687. Subtraction
    # rounds to 60.000000000000014 although the producer used start + 60.
    start = 72.687
    ceiling = start + 60
    assert ceiling - start > 60
    notice = dict(backend=DEBUG, target=identity, helper=helper,
                  event_kind=5, observed_monotonic=start,
                  deadline_monotonic=ceiling)
    assert observation_deadline(notice, identity, helper, None, 73) == ceiling
    assert observation_deadline(notice, identity, helper, 130, 73) == 130
    for end in (start, math.nextafter(start, -math.inf),
                math.nextafter(ceiling, math.inf)):
        with pytest.raises(ValueError, match='deadline mismatch'):
            observation_deadline(dict(notice, deadline_monotonic=end),
                                 identity, helper, None, 73)
