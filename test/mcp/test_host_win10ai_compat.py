from fakenet.mcp import host_stdio, host_probe

def test_tcp_tls_listener_does_not_choose_udp_probe():
    parsed=host_stdio.parse_fakenet_config('[Diverter]\nRedirectAllTraffic=Yes\n[HTTPS]\nEnabled=True\nProtocol=TCP\nPort=443\nListener=HTTPListener\nUseSSL=Yes\n')
    rows=host_probe.expected_steps(listener_map=parsed['listener_map'], mapped_ports=parsed['mapped_ports'], nonce='nonce')
    assert rows['ipv4_tcp_443']['probe_kind']=='tcp_tls'
    assert rows['ipv4_udp_443']['probe_kind']=='udp_raw'
    assert rows['ipv4_udp_443']['expected']=='local_fake'

def test_explicit_legacy_sdk_mode(monkeypatch):
    observed=[]
    monkeypatch.setattr(host_stdio,'Client',lambda *args,**kw: observed.append(kw) or object())
    host_stdio._sdk_http_client({'url':'http://127.0.0.1:9/mcp','sdk_mode':'legacy'},1)
    assert observed[0]['mode']=='legacy'
