"""Two exact VM edges must be observed together; absence alone never qualifies."""
import copy
import hashlib
import struct
from pathlib import Path

import pytest
from fakenet.mcp import running_observation as observation
from test.mcp.test_running_observation import T, MAC, block, opt, frame, ref, material, evaluate

MANAGEMENT_MAC = '00:0c:29:21:97:f2'


def pcap_multi(packets=(), interfaces=('vmnet8', 'vmnet1')):
    raw = block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
    for name in interfaces:
        raw += block(1, struct.pack('<HHI', 1, 0, 65535) + opt(2, name.encode()) + b'\0' * 4)
    for index, timestamp, data in packets:
        ticks = int(timestamp * 1000000)
        raw += block(6, struct.pack('<IIIII', index, ticks >> 32, ticks & 0xffffffff, len(data), len(data)) + data)
    for index in range(len(interfaces)):
        raw += block(5, struct.pack('<III', index, 0, 0) + opt(5, struct.pack('<Q', 0)) + b'\0' * 4)
    return raw


def change_mac(packet, mac):
    return packet[:6] + bytes.fromhex(mac.replace(':', '')) + packet[12:]


def multi_material(tmp_path):
    host, probe, receipt, _ = material(tmp_path)
    host['vmx']['nics'].append(dict(present=True, start_connected=True, interface_present=True,
                                  interface='vmnet1', mac=MANAGEMENT_MAC))
    receipt['topology'] = observation.topology(host)
    packets = [(0, T-34, frame(family, destination, payload=b'baseline-nonce'))
               for family, destination in [('ipv4','198.51.100.77'),('ipv6','2001:db8::77')]]
    receipt['capture'] = ref(tmp_path, 'baseline-multi.pcapng', pcap_multi(packets))
    heartbeat = change_mac(frame('ipv4', '192.0.2.1', heartbeat=True), MANAGEMENT_MAC)
    return host, probe, receipt, pcap_multi([(1, T-2, heartbeat)])


def test_nat_data_and_hostonly_control_use_complete_two_edge_observation(tmp_path):
    host, probe, receipt, capture = multi_material(tmp_path)
    result = evaluate(tmp_path, host, probe, receipt, capture)
    assert result['value'] is True, result
    assert {path['interface'] for path in result['paths']} == {'vmnet8'}


def test_omitting_control_edge_does_not_qualify_data_edge(tmp_path):
    host, probe, receipt, _ = multi_material(tmp_path)
    capture = pcap_multi([(0,T-2,frame('ipv4','192.0.2.1',heartbeat=True))], interfaces=('vmnet8',))
    assert evaluate(tmp_path, host, probe, receipt, capture)['value'] is None


def test_calibration_mac_on_wrong_host_interface_is_not_same_path(tmp_path):
    host, probe, receipt, capture = multi_material(tmp_path)
    receipt['capture'] = ref(tmp_path, 'wrong-edge.pcapng', pcap_multi([
        (1,T-34,frame('ipv4','198.51.100.77',payload=b'baseline-nonce')),
        (1,T-34,frame('ipv6','2001:db8::77',payload=b'baseline-nonce'))]))
    assert evaluate(tmp_path, host, probe, receipt, capture)['value'] is None


def test_leak_on_management_edge_is_failure_even_with_no_calibration(tmp_path):
    host, probe, _, _ = multi_material(tmp_path)
    packet = change_mac(frame('ipv4','198.51.100.77'), MANAGEMENT_MAC)
    result = observation.evaluate_capture(pcap_multi([(1,T-3,packet)]),probe,host,{},
        started=T-5,ended=T-1,heartbeat_port=28787,capture_identity={'fixed':True},now=T)
    assert result['value'] is False and result['leaks']


def test_passive_constructor_records_both_exact_edges_without_starting_capture(tmp_path):
    host, _, _, _ = multi_material(tmp_path)
    capture = observation.PassiveCapture(tmp_path/'capture',host)
    assert [row['interface'] for row in capture.identity['targets']] == ['vmnet1','vmnet8']
    assert all(row['mac'] in row['filter'] for row in capture.identity['targets'])
    assert capture.process is None


def test_multinic_promiscuous_scope_names_every_exact_interface_and_mac(tmp_path):
    host, _, _, _ = multi_material(tmp_path)
    grant = {'mode':'process-promiscuous','vm_uuid':'vm',
             'interfaces':[{'interface':'vmnet1','mac':MANAGEMENT_MAC},{'interface':'vmnet8','mac':MAC}],
             'dumpcap_sha256':hashlib.sha256(Path('/usr/bin/dumpcap').read_bytes()).hexdigest()}
    assert observation.capture_options({'promiscuous':True},{'passive_capture':grant},host) == {'promiscuous':True}
    grant['interfaces'].pop()
    with pytest.raises(ValueError,match='scope mismatch'):
        observation.capture_options({'promiscuous':True},{'passive_capture':grant},host)


def test_vmware_default_nat_and_hostonly_networks_map_to_distinct_host_edges():
    from fakenet.mcp.host_provider import HostProvider
    fields = {'ethernet0.connectionType':'nat','ethernet1.connectionType':'hostonly'}
    nics = HostProvider._vmx_nics(fields)
    assert [nic['vnet'] for nic in nics] == ['vmnet8','vmnet1']
    fields['ethernet1.vnet'] = 'vmnet19'
    assert HostProvider._vmx_nics(fields)[1]['vnet'] == 'vmnet19'
