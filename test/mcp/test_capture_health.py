import socket
import threading
from types import SimpleNamespace
from fakenet.listeners.ListenerBase import health_snapshot

from fakenet.mcp.managed import probe_instance


def test_capture_worker_exit_revokes_health_even_with_open_handles():
    release = threading.Event()
    ready = threading.Event()
    def run():
        ready.set()
        release.wait(3)
    thread = threading.Thread(target=run)
    thread.start()
    listener = socket.socket()
    try:
        assert ready.wait(1)
        instance = SimpleNamespace(diverter=SimpleNamespace(
            handle=SimpleNamespace(is_open=True), diverter_thread=thread),
            running_listener_providers=[SimpleNamespace(health_snapshot=lambda: health_snapshot(listener, threading.current_thread()))])
        assert probe_instance(instance)['probe']
        release.set()
        thread.join(1)
        observed = probe_instance(instance)
        assert observed['init_evidence']
        assert not observed['probe']
        assert not observed['capture_threads_alive']
        assert listener.fileno() >= 0
        assert instance.diverter.handle.is_open
    finally:
        release.set()
        thread.join(1)
        listener.close()


def test_recorded_capture_failure_revokes_health_before_worker_exits():
    listener = socket.socket()
    try:
        instance = SimpleNamespace(diverter=SimpleNamespace(
            handle=SimpleNamespace(is_open=True), diverter_thread=threading.current_thread(),
            capture_failure=RuntimeError('writer failed')),
            running_listener_providers=[SimpleNamespace(health_snapshot=lambda: health_snapshot(listener, threading.current_thread()))])
        observed = probe_instance(instance)
        assert observed['capture_threads_alive']
        assert not observed['probe']
        assert observed['capture_error'] == 'writer failed'
    finally:
        listener.close()


def test_dump_packets_health_reads_the_actual_diverter_writer_not_fakenet_shell():
    from fakenet.fakenet import Fakenet
    instance = Fakenet.__new__(Fakenet)
    instance.running_listener_providers = []
    instance.fakenet_config = {'diverttraffic':'yes'}
    instance.diverter_config = {'dumppackets':'Yes'}
    instance.diverter = SimpleNamespace(dump_packets=True,
        dual_pcap=SimpleNamespace(_closed=False))
    # Real Fakenet has no dump_packets attribute; the writer belongs to Diverter.
    assert not hasattr(instance, 'dump_packets')
    assert probe_instance(instance)['dump_packets'] is True
    instance.diverter.dual_pcap._closed = True
    assert probe_instance(instance)['dump_packets'] is False
    instance.diverter.dual_pcap = None
    assert probe_instance(instance)['dump_packets'] is False


def test_stale_shell_dump_flag_cannot_invent_an_active_capture_writer():
    from fakenet.fakenet import Fakenet
    instance = Fakenet.__new__(Fakenet)
    instance.dump_packets = True
    instance.diverter = SimpleNamespace(dump_packets=False,dual_pcap=None)
    instance.running_listener_providers = []
    assert probe_instance(instance)['dump_packets'] is False
