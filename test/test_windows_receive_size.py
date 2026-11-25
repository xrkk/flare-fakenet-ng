"""The real receiver loops must not inherit pydivert's 1500-byte default."""
import struct
import threading
from unittest import mock

from fakenet.diverters import windows
from test_windows_inbound_capture import make_diverter, _FakePacket


def frame(length=1530):
    raw = bytearray(length)
    raw[0] = 0x45
    struct.pack_into('!H', raw, 2, length)
    raw[8:10] = bytes([64, 6])
    raw[12:20] = bytes([127, 0, 0, 1, 127, 0, 0, 1])
    raw[32] = 0x50
    return bytes(raw)


class Handle:
    def __init__(self, diverter, packet):
        self.diverter, self.packet = diverter, packet
        self.requested = []

    def recv(self, bufsize=1500):
        self.requested.append(bufsize)
        self.diverter._stopping.set()
        return _FakePacket(self.packet[:bufsize])


def test_inbound_passive_receiver_preserves_above_ethernet_mtu_bytes():
    d = make_diverter()
    raw = frame()
    d._inbound_capture_handle = Handle(d, raw)
    d.dual_pcap = mock.Mock()
    d._record_capture_failure = mock.Mock()
    d._inbound_capture_loop()
    assert d.dual_pcap.write_ip_packet.call_args.args[0] == raw
    assert d._inbound_capture_handle.requested[0] >= 65535
    d._record_capture_failure.assert_not_called()


def test_main_diverter_receiver_preserves_full_packet_before_context_or_send():
    d = make_diverter()
    raw = frame(65535)
    d.handle = Handle(d, raw)
    d._diverter_exited = threading.Event()
    received = []
    d._handle_legacy_packet = lambda p: received.append(bytes(p.raw))
    d._record_capture_failure = mock.Mock()
    d.divert_thread()
    assert received == [raw]
    assert d._diverter_exited.is_set()
    d._record_capture_failure.assert_not_called()
