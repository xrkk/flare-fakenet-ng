"""Control TCP exemptions must not hide UDP/DNS reverse-NAT packets."""
import ctypes
import socket
import struct
import sys

import pytest

from fakenet.mcp.controlfilter import (
    apply_control_link_exclusion, apply_local_control_exclusion,
    apply_loopback_exclusion, build_control_link_exclusion_clause)
from fakenet.mcp.egress_verification import parse_control_filter


def complete_filter(base):
    value = apply_control_link_exclusion(base, '192.168.255.20', '28788,28787')
    value = apply_loopback_exclusion(value)
    return apply_local_control_exclusion(value, '192.168.255.20', '28788,28787')


@pytest.mark.parametrize('base', ['outbound and ip', 'outbound and (ip or ipv6)'])
def test_protocol_guard_is_consumable_and_control_proof_remains_strict(base):
    clause = build_control_link_exclusion_clause('192.168.255.20', '28788,28787')
    assert 'or ip.Protocol != 6 or' in clause
    value = complete_filter(base)
    parsed = parse_control_filter(value, '192.168.255.20')
    assert parsed['ok'], parsed
    assert parsed['ports'] == [28787, 28788]
    for changed in (value + ' or true', value.replace('ip.Protocol != 6',
                                                     'ip.Protocol != 17')):
        assert not parse_control_filter(changed, '192.168.255.20')['ok']


@pytest.mark.skipif(sys.platform != 'win32', reason='native WinDivert DLL evaluation requires Windows')
def test_native_control_filter_protocol_semantics():
    # Pure DLL helper evaluation: no driver handle, packet injection or VM mutation.
    from pydivert.windivert_dll import instance
    from pydivert.windivert_dll.structs import WinDivertAddress
    evaluate = instance().WinDivertHelperEvalFilter
    address = WinDivertAddress()
    local = socket.inet_aton('192.168.255.20')
    external = socket.inet_aton('198.51.100.77')
    for base in ('outbound and ip', 'outbound and (ip or ipv6)'):
        value = complete_filter(base).encode('ascii')
        for protocol, sport, dport, destination, expected in (
                (17, 1337, 54211, local, True),
                (17, 53, 54212, local, True),
                (17, 28788, 54213, local, True),
                (17, 54214, 443, external, True),
                (6, 28788, 54215, local, False),
                (6, 54215, 28788, local, False),
                (6, 28787, 54216, local, False),
                (6, 1337, 54217, local, True)):
            transport = (struct.pack('!HHHH', sport, dport, 12, 0) + b'test'
                         if protocol == 17 else
                         struct.pack('!HHIIBBHHH', sport, dport, 0, 0,
                                     0x50, 0x10, 4096, 0, 0))
            packet = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport),
                                 0, 0, 64, protocol, 0, local, destination) + transport
            assert bool(evaluate(value, 0, packet, len(packet),
                                 ctypes.byref(address))) is expected, (
                                     base, protocol, sport, dport, destination)
