# Copyright 2026 Google LLC
"""P03 unit tests: exclusion clause, snapshot, baseline schema, recovery."""

import json

import os

import pytest

from fakenet.mcp.baseline import BASELINE_FIELDS
from fakenet.mcp.controlfilter import (ControlFilterError,
                                       apply_control_link_exclusion,
                                       build_control_link_exclusion_clause)
from fakenet.mcp.snapshot import SnapshotError, StateSnapshot
from fakenet.mcp.supervisor import perform_startup_recovery


def test_clause_built_for_valid_pair():
    assert build_control_link_exclusion_clause('192.168.204.1', 28788) == \
        '(ip.DstAddr != 192.168.204.1 or ip.Protocol != 6 or (tcp.SrcPort != 28788))'
    assert build_control_link_exclusion_clause(
        '192.168.204.1', '28788,28787') == \
        '(ip.DstAddr != 192.168.204.1 or ip.Protocol != 6 or ' \
        '(tcp.SrcPort != 28788 and tcp.SrcPort != 28787))'


def test_apply_exclusion_known_shapes():
    negative = ('(ip.DstAddr != 192.168.204.1 or ip.Protocol != 6 or (tcp.SrcPort != 28788))')
    assert apply_control_link_exclusion(
        'outbound and ip', '192.168.204.1', '28788') == \
        'outbound and ip and %s' % negative
    assert apply_control_link_exclusion(
        'outbound and (ip or ipv6)', '192.168.204.1', '28788') == \
        '(outbound and ip and %s) or (outbound and ipv6)' % negative
    rebuilt = ('(outbound and (ip or ipv6)) or (inbound and ip and '
               'ip.SrcAddr == 1.2.3.4 and ip.DstAddr == 5.6.7.8 and '
               'ip.Protocol == 6)')
    applied = apply_control_link_exclusion(
        rebuilt, '192.168.204.1', '28788')
    assert applied.startswith(
        '(outbound and ip and %s) or (outbound and ipv6) or (' % negative)
    assert apply_control_link_exclusion(
        'outbound and ip', '', '') == 'outbound and ip'


def test_apply_exclusion_unknown_shape_fails_closed():
    with pytest.raises(ControlFilterError):
        apply_control_link_exclusion(
            'something else entirely', '192.168.204.1', '28788')


def test_loopback_exclusion_known_shapes():
    from fakenet.mcp.controlfilter import apply_loopback_exclusion
    l4 = ('(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255)')
    l6 = 'ipv6.DstAddr != ::1'
    # bare bases
    assert apply_loopback_exclusion('outbound and ip') == \
        'outbound and ip and %s' % l4
    assert apply_loopback_exclusion('outbound and (ip or ipv6)') == \
        '(outbound and ip and %s) or (outbound and ipv6 and %s)' % (l4, l6)
    # wrapped dual + process-redirect tail keeps the inbound arm untouched
    rebuilt = ('(outbound and (ip or ipv6)) or (inbound and ip and '
               'ip.SrcAddr == 1.2.3.4 and ip.DstAddr == 5.6.7.8 and '
               'ip.Protocol == 6)')
    out = apply_loopback_exclusion(rebuilt)
    assert out.startswith(
        '(outbound and ip and %s) or (outbound and ipv6 and %s) or (inbound'
        % (l4, l6))
    # composition with a control-link-excluded filter (dual + tail)
    composed = ('(outbound and ip and (ip.DstAddr != 192.168.204.1 or '
                '(tcp.SrcPort != 28788 and tcp.SrcPort != 28787))) or '
                '(outbound and ipv6) or (inbound and ip and '
                'ip.Protocol == 6)')
    out = apply_loopback_exclusion(composed)
    assert out == ('(outbound and ip and (ip.DstAddr != 192.168.204.1 or '
                   '(tcp.SrcPort != 28788 and tcp.SrcPort != 28787)) and '
                   '%s) or (outbound and ipv6 and %s) or (inbound and ip '
                   'and ip.Protocol == 6)' % (l4, l6))
    # legacy family without an ipv6 arm (incl. control-link output)
    assert apply_loopback_exclusion(
        'outbound and ip and (ip.DstAddr != 192.168.204.1 or '
        '(tcp.SrcPort != 28788))') == (
        'outbound and ip and (ip.DstAddr != 192.168.204.1 or '
        '(tcp.SrcPort != 28788)) and %s' % l4)
    # idempotent
    once = apply_loopback_exclusion('outbound and (ip or ipv6)')
    assert apply_loopback_exclusion(once) == once


def test_loopback_exclusion_unknown_shape_fails_closed():
    from fakenet.mcp.controlfilter import apply_loopback_exclusion
    with pytest.raises(ControlFilterError):
        apply_loopback_exclusion('inbound and icmp')


@pytest.mark.skipif(os.name != 'nt',
                    reason='WinDivert DLL only loadable on Windows/Wine')
def test_loopback_exclusion_filter_text_is_windivert_valid():
    from fakenet.mcp.controlfilter import apply_loopback_exclusion
    pytest.importorskip('pydivert')
    try:
        from pydivert import WinDivert
    except Exception:  # noqa: BLE001 - DLL may be absent on this host
        pytest.skip('pydivert WinDivert DLL unavailable')
    for shape in ('outbound and ip', 'outbound and (ip or ipv6)',
                  '(outbound and ip and (ip.DstAddr != 192.168.204.1 or '
                  '(tcp.SrcPort != 28788 and tcp.SrcPort != 28790))) or '
                  '(outbound and ipv6) or (inbound and ip and '
                  'ip.Protocol == 6)'):
        valid, position, message = WinDivert.check_filter(
            apply_loopback_exclusion(shape))
        assert valid, (position, message)


def test_clause_none_when_unset():
    assert build_control_link_exclusion_clause('', '') is None
    assert build_control_link_exclusion_clause(None, None) is None


@pytest.mark.parametrize('ip,port', [
    ('', '28788'), ('192.168.204.1', ''), ('192.168.204.1', 'x'),
    ('192.168.204.01', '28788'), ('::ffff:192.168.204.1', '28788'),
    ('not-an-ip', '28788'), ('192.168.204.1/24', '28788')])
def test_clause_fails_closed(ip, port):
    with pytest.raises(ControlFilterError):
        build_control_link_exclusion_clause(ip, port)


def test_snapshot_roundtrip_and_atomic_replace(tmp_path):
    snapshot = StateSnapshot(tmp_path / 'state' / 'state.json')
    snapshot.write(run_id='r1', controller_id='c', state_version=3,
                   command_id='command-1', config_sha256='a' * 64,
                   baseline_path='/b.json', needs_recovery=True)
    data, corrupt = snapshot.read()
    assert corrupt is False
    assert data['run_id'] == 'r1' and data['needs_recovery'] is True
    leftovers = [item.name for item in (tmp_path / 'state').iterdir()]
    assert leftovers == ['state.json']


def test_snapshot_requires_all_fields(tmp_path):
    snapshot = StateSnapshot(tmp_path / 'state.json')
    with pytest.raises(SnapshotError):
        snapshot.write(run_id='r')


def test_snapshot_detects_corrupt(tmp_path):
    snapshot = StateSnapshot(tmp_path / 'state.json')
    snapshot.write(run_id='r1', controller_id=None, state_version=1,
                   command_id='command-1', config_sha256='a' * 64, baseline_path='',
                   needs_recovery=False)
    (tmp_path / 'state.json').write_text('{broken', encoding='utf-8')
    data, corrupt = snapshot.read()
    assert data is None and corrupt is True


def test_baseline_schema_covers_frozen_fields(tmp_path):
    from fakenet.mcp.baseline import BaselineStore

    store = BaselineStore(tmp_path / 'baselines')
    record = store.save('run-1', sections={
        field: 'value-%s' % field for field in BASELINE_FIELDS})
    assert set(record['fields']) == set(BASELINE_FIELDS)
    loaded = store.load('run-1')
    assert loaded['run_id'] == 'run-1'
    assert set(loaded['sections']) == set(BASELINE_FIELDS)


def test_recovery_stopped_when_no_marker(tmp_path):
    snapshot = StateSnapshot(tmp_path / 'state.json')
    snapshot.write(run_id='r1', controller_id=None, state_version=1,
                   command_id='command-1', config_sha256='a' * 64, baseline_path='',
                   needs_recovery=False)
    view = _View()
    assert perform_startup_recovery(snapshot, None, view) == 'stopped'


def test_recovery_clean_when_baseline_matches(tmp_path):
    from fakenet.mcp.baseline import BaselineStore

    store = BaselineStore(tmp_path / 'baselines')
    store.save('r1', sections={field: '' for field in BASELINE_FIELDS})
    snapshot = StateSnapshot(tmp_path / 'state.json')
    snapshot.write(run_id='r1', controller_id='c', state_version=2,
                   command_id='command-1', config_sha256='a' * 64,
                   baseline_path=str(tmp_path / 'baselines' / 'r1.json'),
                   needs_recovery=True)
    view = _View()
    # monkeypatch capture to the same empty sections
    import fakenet.mcp.baseline as baseline_module

    original = baseline_module.capture
    baseline_module.capture = lambda: {
        field: '' for field in BASELINE_FIELDS}
    try:
        assert perform_startup_recovery(snapshot, store, view) == 'stopped'
    finally:
        baseline_module.capture = original
    data, _ = snapshot.read()
    assert data['needs_recovery'] is False


def test_recovery_failed_when_environment_differs(tmp_path):
    from fakenet.mcp.baseline import BaselineStore

    store = BaselineStore(tmp_path / 'baselines')
    store.save('r1', sections={field: '' for field in BASELINE_FIELDS})
    snapshot = StateSnapshot(tmp_path / 'state.json')
    snapshot.write(run_id='r1', controller_id='c', state_version=2,
                   command_id='command-1', config_sha256='a' * 64,
                   baseline_path=str(tmp_path / 'baselines' / 'r1.json'),
                   needs_recovery=True)
    import fakenet.mcp.baseline as baseline_module

    original = baseline_module.capture
    baseline_module.capture = lambda: {
        field: 'changed' for field in BASELINE_FIELDS}
    view = _View()
    try:
        assert perform_startup_recovery(snapshot, store, view) == 'failed'
    finally:
        baseline_module.capture = original


def test_recovery_failed_when_snapshot_corrupt_with_residue(tmp_path):
    (tmp_path / 'state.json').write_text('corrupt{', encoding='utf-8')
    snapshot = StateSnapshot(tmp_path / 'state.json')
    view = _View()
    assert perform_startup_recovery(snapshot, None, view) == 'failed'


class _View:
    def __init__(self):
        self._failure_reason = None


def test_baseline_waits_for_dead_owned_socket_rows(monkeypatch):
    """The listen-port baseline must not record rows of ended helpers."""
    from fakenet.mcp import baseline
    calls = {'netstat': 0}

    class FakeRun:
        def __init__(self, text):
            self.text = text

        def run(self, command, **kwargs):
            calls['netstat'] += 1
            # first poll: one UDP row owned by a dead pid; later: clean
            if calls['netstat'] == 1:
                return type('R', (), {'stdout': 'UDP 0.0.0.0:55330 *:* 4242\n'})()
            return type('R', (), {'stdout': 'UDP 0.0.0.0:5353 *:* 7636\n'})()

    monkeypatch.setattr(baseline.subprocess, 'run', FakeRun(None).run)
    from fakenet.mcp import jobobject
    monkeypatch.setattr(jobobject, 'process_alive', lambda pid: pid == 7636)
    baseline.settle_dead_socket_rows(deadline=__import__('time').monotonic() + 5)
    assert calls['netstat'] >= 2


def test_startup_network_prerequisite_polls_transient_adapter_gap(tmp_path, monkeypatch):
    import json as json_module

    import pytest

    from fakenet.mcp import startup_network as module
    good = {'get_adapters_addresses': {'result': 0},
            'get_adapters_info': {'result': 0},
            'active_ethernet': [{'if_index': 11}], 'nonzero_ipv4': ['192.168.204.233']}
    dipped = dict(good, active_ethernet=[])

    clock = {'now': 1000.0}
    monkeypatch.setattr(module.time, 'monotonic', lambda: clock['now'])
    monkeypatch.setattr(module.time, 'sleep',
                        lambda seconds: clock.__setitem__('now', clock['now'] + seconds))

    states = iter([dipped, dipped, good])
    monkeypatch.setattr(module, 'observe_native_prerequisites', lambda probe=None: next(states))
    record = module.persist_and_assert(tmp_path, deadline=clock['now'] + 30)
    assert record['prerequisite_attempts'] == 3
    assert record['active_ethernet']

    monkeypatch.setattr(module, 'observe_native_prerequisites', lambda probe=None: dipped)
    (tmp_path / 'x').mkdir()
    with pytest.raises(module.StartupNetworkError) as caught:
        module.persist_and_assert(tmp_path / 'x', deadline=clock['now'] + 30)
    assert 'no active Ethernet' in str(caught.value)
    # The final failed observation is still persisted for the record and the
    # poll stayed bounded (25s cap with 2s spacing).
    saved = json_module.loads(
        (tmp_path / 'x' / 'pre-start-native-network.json').read_text())
    assert saved['prerequisite_attempts'] == 13 and not saved['active_ethernet']


def test_restart_passes_the_quiescence_marker_start_does_not(monkeypatch):
    """Option A (2026-09-28): only the restart lifecycle asks the second
    start to adopt a held reviewed image; a fresh start keeps the strict
    pre-READY quiescence rejection."""
    from fakenet.mcp import supervisor as supervisor_module

    calls = []

    class _Recording:
        def start(self, coordinator, controller, config_identity,
                  restart_quiescence=False):
            calls.append(restart_quiescence)
            return {'state': 'healthy'}

    instance = _Recording()
    monkeypatch.setattr(supervisor_module.RealSupervisor, 'stop',
                        lambda self, coordinator, baseline_audit=True,
                        deadline=None: {'state': 'stopped'})
    monkeypatch.setattr(supervisor_module.RealSupervisor, 'start',
                        instance.start)
    monkeypatch.setattr(supervisor_module, 'RESTART_SETTLE_SECONDS', 0.0)
    holder = supervisor_module.RealSupervisor.__new__(
        supervisor_module.RealSupervisor)
    result = supervisor_module.RealSupervisor.restart(
        holder, None, None, {'name': 'default.ini', 'builtin': True})
    assert result['state'] == 'healthy'
    assert calls == [True]

    instance.start(None, None, {'name': 'default.ini', 'builtin': True})
    assert calls == [True, False]
