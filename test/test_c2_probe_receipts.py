"""Real packet-callback proof for live C2 admission without closing a capture."""
import base64
import hashlib
import json
import uuid

import pytest

from test_capture_originals import tcp_packet, make_diverter, close_capture

NONCE='a'*32
PRODUCER=dict(pid=42,creation_time='123456789012345678')
CAPTURE=str(uuid.UUID('11111111-2222-4333-8444-555555555555'))


def packet(payload,reverse=False,seq=1):
    args=('192.168.255.1','192.168.255.20',39991,49331) if reverse else ('192.168.255.20','192.168.255.1',49331,39991)
    return tcp_packet(*args,seq,payload)


def entry(raw,n=1):
    return dict(logical_packet_id='packet-'+str(n),ordinal=n,
        observation_role='initial',direction='outbound',flow_id='flow-1',timestamp=123.5,
        length=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def recorder(**kwargs):
    from fakenet.capture_probe import Recorder
    return Recorder(PRODUCER,**kwargs)


def test_probe_receipt_retains_actual_packet_and_producer_without_pcap(tmp_path):
    raw=packet(b'REQ MALTRACE-C2-'+NONCE.encode()+b'\n')
    row=recorder().observe(raw,entry(raw),CAPTURE,'packets.pcap')
    assert row['schema']=='fakenet.c2-packet-probe.v1' and row['nonce']==NONCE
    assert row['producer']==PRODUCER and row['capture_id']==CAPTURE
    assert row['pair_basename']=='packets.pcap' and row['observation']==entry(raw)
    assert base64.b64decode(row['packet_b64'],validate=True)==raw
    assert not list(tmp_path.iterdir())


def test_only_bounded_exact_markers_and_consistent_actual_bytes_are_admitted():
    probe=recorder()
    for body in [b'ordinary sample bytes',b'MALTRACE-C2-short',b'MALTRACE-C2-'+b'g'*32,
                 b'MALTRACE-C2-'+b'a'*33,b'MALTRACE-C2-'+b'a'*32+b'x',
                 b'MALTRACE-C2-'+b'a'*32+b' MALTRACE-C2-'+b'b'*32]:
        raw=packet(body)
        assert probe.observe(raw,entry(raw),CAPTURE,'packets.pcap') is None
    raw=packet(b'MALTRACE-C2-'+NONCE.encode())
    with pytest.raises(ValueError,match='packet.*identity'):
        probe.observe(raw,dict(entry(raw),sha256='0'*64),CAPTURE,'packets.pcap')


def test_same_flow_tail_reverse_and_expiration_keep_sequence_bytes_honest():
    now=[0.0];probe=recorder(clock=lambda:now[0]);raw=packet(b'MALTRACE-C2-'+NONCE.encode(),seq=10)
    assert probe.observe(raw,entry(raw),CAPTURE,'p.pcap')['nonce']==NONCE
    tail=packet(b'actual-tail',seq=53)
    assert base64.b64decode(probe.observe(tail,entry(tail,2),CAPTURE,'p.pcap')['packet_b64'])==tail
    reverse=packet(b'actual-reply-tail',reverse=True)
    assert probe.observe(reverse,entry(reverse,3),CAPTURE,'p.pcap')['nonce']==NONCE
    now[0]=31.0
    assert probe.observe(tail,entry(tail,4),CAPTURE,'p.pcap') is None


def test_budget_does_not_turn_unobserved_tail_into_receipt():
    probe=recorder(max_packets=1)
    raw=packet(b'MALTRACE-C2-'+NONCE.encode());assert probe.observe(raw,entry(raw),CAPTURE,'p.pcap')
    tail=packet(b'missing-tail')
    assert probe.observe(tail,entry(tail,2),CAPTURE,'p.pcap') is None


def test_actual_writer_callback_emits_before_buffered_pcap_is_closed(tmp_path,monkeypatch,caplog):
    import fakenet.capture_probe as module
    monkeypatch.setattr(module,'native_recorder',lambda:recorder())
    d=make_diverter(tmp_path);raw=packet(b'REQ MALTRACE-C2-'+NONCE.encode()+b'\n')
    with caplog.at_level('INFO',logger=d.logger.name):
        observed=d.record_raw_capture(raw,observation_role='inbound',direction='inbound')
    rows=[json.loads(r.message.split('C2_PROBE_PACKET ',1)[1]) for r in caplog.records if r.message.startswith('C2_PROBE_PACKET ')]
    assert len(rows)==1 and rows[0]['observation']==observed
    assert rows[0]['capture_id']==d._capture_originals.capture_id
    assert not d.dual_pcap._closed and not d._capture_originals.sealed
    assert __import__('pathlib').Path(d.pcap_filename).stat().st_size<24
    assert close_capture(d).healthy


def test_failed_pair_write_never_emits_successful_probe_receipt(tmp_path,monkeypatch,caplog):
    import fakenet.capture_probe as module
    from fakenet.diverters.pcapwriter import PcapWriteError
    monkeypatch.setattr(module,'native_recorder',lambda:recorder())
    d=make_diverter(tmp_path);raw=packet(b'REQ MALTRACE-C2-'+NONCE.encode()+b'\n')
    def fail(*args):raise PcapWriteError('owned simulated write failure')
    monkeypatch.setattr(d.dual_pcap,'write_ip_packet',fail)
    with pytest.raises(PcapWriteError):d.record_raw_capture(raw,observation_role='inbound',direction='inbound')
    assert not any(r.message.startswith('C2_PROBE_PACKET ') for r in caplog.records)
    close_capture(d)


def test_a_new_marker_on_same_live_flow_cannot_reset_byte_packet_or_time_budget():
    probe=recorder(max_packets=1)
    raw=packet(b'MALTRACE-C2-'+NONCE.encode());assert probe.observe(raw,entry(raw),CAPTURE,'p.pcap')
    replaced=packet(b'MALTRACE-C2-'+b'b'*32)
    assert probe.observe(replaced,entry(replaced,2),CAPTURE,'p.pcap') is None
    assert probe.observe(raw,entry(raw,3),CAPTURE,'p.pcap') is None


def test_real_outbound_writer_and_inbound_callback_share_one_probe_recorder(tmp_path,monkeypatch,caplog):
    import fakenet.capture_probe as module
    from test_capture_originals import packet_context
    created=[]
    def create():
        created.append(recorder())
        return created[-1]
    monkeypatch.setattr(module,'native_recorder',create)
    d=make_diverter(tmp_path)
    up=packet(b'REQ MALTRACE-C2-'+NONCE.encode()+b'\n')
    down=packet(b'RES MALTRACE-C2-'+NONCE.encode()+b'\n',reverse=True)
    context=packet_context(up,direction='outbound')
    with caplog.at_level('INFO',logger=d.logger.name):
        assert d.write_pcap(context) is True
        assert d.write_pcap(context) is True  # unchanged second hook is deduplicated
        inbound=d.record_raw_capture(down,observation_role='inbound',direction='inbound')
    rows=[json.loads(r.message.split('C2_PROBE_PACKET ',1)[1]) for r in caplog.records if r.message.startswith('C2_PROBE_PACKET ')]
    assert len(created)==1 and len(rows)==2
    assert [base64.b64decode(r['packet_b64'],validate=True) for r in rows]==[up,down]
    assert rows[0]['observation']['observation_role']=='initial'
    assert rows[0]['observation']['direction']=='outbound'
    assert rows[1]['observation']==inbound
    assert [r['observation']['ordinal'] for r in rows]==[1,2]
    assert rows[0]['capture_id']==rows[1]['capture_id']
    assert not d.dual_pcap._closed and not d._capture_originals.sealed
    assert close_capture(d).healthy
