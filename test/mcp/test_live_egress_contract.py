"""Actual filter builder and managed observations must meet verifier inputs."""
from types import SimpleNamespace

from fakenet.mcp.controlfilter import (
    apply_control_link_exclusion, apply_local_control_exclusion, apply_loopback_exclusion)
from fakenet.mcp.egress_verification import parse_control_filter, _inbound_safe
from fakenet.mcp.managed import probe_instance
from fakenet.mcp.coordination import Coordinator
from fakenet.mcp.testdouble import LifecycleDouble
import pytest


@pytest.mark.parametrize('base', ['outbound and ip', 'outbound and (ip or ipv6)'])
def test_actual_filter_builder_accepts_control_target_and_rejects_bypass(base):
    actual = apply_loopback_exclusion(apply_control_link_exclusion(
        base, '192.168.204.1', '28787,28788,28790'))
    parsed = parse_control_filter(actual, '192.168.204.1')
    assert parsed['ok'], (actual, parsed)
    assert parsed['ports'] == [28787, 28788, 28790]
    assert not parse_control_filter(actual + ' or true', '192.168.204.1')['ok']
    assert not parse_control_filter(actual, '192.168.204.2')['ok']


def test_live_inbound_sniff_contract_uses_actual_flags():
    from pydivert import Flag
    alive = SimpleNamespace(is_alive=lambda: True)
    inbound = SimpleNamespace(_flags=Flag.SNIFF,
                              _filter=b'inbound and (ip or ipv6)')
    diverter = SimpleNamespace(
        handle=SimpleNamespace(is_open=True), diverter_thread=alive,
        inbound_capture_thread=alive, capture_failure=None,
        _inbound_capture_handle=inbound, filter='outbound and ip')
    provider = SimpleNamespace(health_snapshot=lambda: {'handles': [1], 'alive': True})
    instance = SimpleNamespace(diverter=diverter,
                               running_listener_providers=[provider],
                               diverter_config={'controllinkexcludeip': '192.168.204.1'})
    health = probe_instance(instance)
    assert _inbound_safe(health)[0]
    assert health['control_link_exclude_ip'] == '192.168.204.1'
    inbound._flags = Flag.DROP
    assert not _inbound_safe(probe_instance(instance))[0]


def test_old_operations_keep_cross_kind_replay_compatibility():
    coord = Coordinator(LifecycleDouble())
    first = coord.submit(command_id='legacy', expected_version=1,
                         controller='A', controller_valid=True, kind='old-a',
                         describe={}, execute=lambda c: {'state': 'stopped'})
    replay = coord.submit(command_id='legacy', expected_version=99,
                          controller='A', controller_valid=True, kind='old-b',
                          describe={}, execute=lambda c: pytest.fail('re-executed'))
    assert replay['replayed'] is True
    assert replay['state_version'] == first['state_version']


@pytest.mark.parametrize('base', ['outbound and ip', 'outbound and (ip or ipv6)'])
def test_local_management_exemption_keeps_remote_control_proof(base):
    local = '192.0.2.149'
    host = '192.0.2.1'
    ports = '28788,28787,28790'
    remote = apply_loopback_exclusion(apply_control_link_exclusion(base, host, ports))
    actual = apply_local_control_exclusion(remote, local, ports)
    remote_clause = '(ip.DstAddr != 192.0.2.1 or ip.Protocol != 6 or (tcp.SrcPort != 28788 and tcp.SrcPort != 28787 and tcp.SrcPort != 28790))'
    result = parse_control_filter(actual, host)
    assert result['ok'], result
    assert result['ports'] == [28787, 28788, 28790]
    # The same-machine term cannot prove a remote exclusion by itself.
    assert not parse_control_filter(actual.replace(remote_clause, 'true'), host)['ok']
    assert not parse_control_filter(actual.replace('ip.Protocol != 6', 'ip.Protocol != 17'), host)['ok']
    without_one = actual.replace(' and tcp.SrcPort != 28790))', '))', 1)
    assert 28790 not in parse_control_filter(without_one, host)['ports']
    widened = actual.replace(' and (ip.SrcAddr', ' or (ip.SrcAddr', 1)
    assert not parse_control_filter(widened, host)['ok']
    assert not parse_control_filter(actual + ' or true', host)['ok']


def test_captured_filter_shape_verifies_with_current_parser():
    # Normalized lab addresses, otherwise the exact producer string from the run.
    captured = (
        '(outbound and ip and (ip.DstAddr != 192.0.2.1 or (tcp.SrcPort != 28788 and '
        'tcp.SrcPort != 28787 and tcp.SrcPort != 28790)) and (ip.DstAddr < 127.0.0.0 or '
        'ip.DstAddr > 127.255.255.255) and (ip.SrcAddr != 192.0.2.149 or ip.DstAddr != '
        '192.0.2.149 or ip.Protocol != 6 or ((tcp.SrcPort != 28787 and tcp.DstPort != '
        '28787) and (tcp.SrcPort != 28788 and tcp.DstPort != 28788) and (tcp.SrcPort != '
        '28790 and tcp.DstPort != 28790)))) or (outbound and ipv6 and ipv6.DstAddr != ::1)'
    )
    result = parse_control_filter(captured, '192.0.2.1')
    assert result == dict(ok=True, reason='restricted_filter_control_excluded',
                          ports=[28787, 28788, 28790])
    assert parse_control_filter(captured) == result
    assert not parse_control_filter('outbound and @local-control@ and tcp.SrcPort != 28790')['ok']


def test_captured_filter_with_record_only_inbound_arm_verifies():
    captured = (
        '(outbound and ip and (ip.DstAddr != 192.0.2.1 or (tcp.SrcPort != 28788 and '
        'tcp.SrcPort != 28787 and tcp.SrcPort != 28790)) and (ip.DstAddr < 127.0.0.0 or '
        'ip.DstAddr > 127.255.255.255) and (ip.SrcAddr != 192.0.2.149 or ip.DstAddr != '
        '192.0.2.149 or ip.Protocol != 6 or ((tcp.SrcPort != 28787 and tcp.DstPort != '
        '28787) and (tcp.SrcPort != 28788 and tcp.DstPort != 28788) and (tcp.SrcPort != '
        '28790 and tcp.DstPort != 28790)))) or (outbound and ipv6 and ipv6.DstAddr != ::1) '
        'or (inbound and ip and ip.SrcAddr == 192.0.2.1 and ip.DstAddr == 192.0.2.149 '
        'and ip.Protocol == 6)'
    )
    result = parse_control_filter(captured, '192.0.2.1')
    assert result['ok'], result
    assert result['ports'] == [28787, 28788, 28790]
    assert result['inbound_capture_arm'] == {
        'source': '192.0.2.1', 'destination': '192.0.2.149'}
    # The record-only inbound arm cannot be relabeled as an outbound bypass.
    assert not parse_control_filter(
        captured.replace('inbound', 'outbound', 1), '192.0.2.1')['ok']
    # A changed inbound protocol is not silently accepted.
    assert not parse_control_filter(
        captured.replace('ip.Protocol == 6', 'ip.Protocol == 17'),
        '192.0.2.1')['ok']
