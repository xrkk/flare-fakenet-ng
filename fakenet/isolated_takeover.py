"""Explicit private takeover without a default route; no network mutations."""
import ipaddress
import re
import time

TRUE = {'yes', 'true', 'on', 'enable', 'enabled'}
FALSE = {'no', 'false', 'off', 'disable', 'disabled'}

def settings(config):
    c = {str(k).lower(): v for k, v in config.items()}
    flag = str(c.get('isolatedtakeoverwithoutdefaultroute', 'no')).strip().lower()
    if flag in FALSE:
        return None
    if flag not in TRUE:
        raise ValueError('IsolatedTakeoverWithoutDefaultRoute must be explicit Yes/No')
    if str(c.get('externalaccesspolicy', '')).lower() not in ('egresscontrol', 'domainallowlist'):
        raise ValueError('isolated takeover requires EgressControl')
    for key in ('externalalloweddomains', 'externalallowedipv4rules'):
        if str(c.get(key, '')).strip():
            raise ValueError('isolated takeover forbids real egress exceptions')
    for key in ('fixgateway', 'fixdns', 'externalprocessredirectenabled'):
        if str(c.get(key, 'no')).lower() not in FALSE:
            raise ValueError('isolated takeover forbids gateway/DNS repair and process redirects')
    for key in ('externalblockexternalipv6', 'externalblockquic', 'dumppackets', 'modifylocaldns'):
        if str(c.get(key, '')).lower() not in TRUE:
            raise ValueError('isolated takeover requires capture and IPv6/QUIC blocking')
    if str(c.get('externalnonallowedaction', '')).lower() != 'divert':
        raise ValueError('isolated takeover requires Divert')
    sink = ipaddress.IPv4Address(str(c.get('externaltakeoveripv4', '')))
    if not any(sink in ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError('isolated takeover requires an RFC1918 sink')
    return str(sink)

def connected_route(text, sink):
    """Require the same concrete non-loopback connected LAN route, not a default."""
    target = ipaddress.IPv4Address(sink)
    matches = set()
    for line in str(text).splitlines():
        row = line.split()
        if len(row) != 5 or not re.fullmatch(r'[0-9]+', row[4]):
            continue
        try:
            network = ipaddress.IPv4Network(row[0] + '/' + row[1], strict=True)
            interface = ipaddress.IPv4Address(row[3])
        except ValueError:
            continue
        if network.prefixlen == 0:
            raise ValueError('isolated takeover unexpectedly has an active default route')
        if row[2].casefold() not in {'on-link', '在链路上'}:
            continue
        if (0 < network.prefixlen < 32 and target in network and interface in network
                and interface != target and not interface.is_loopback
                and interface not in (network.network_address, network.broadcast_address)):
            matches.add((str(network), str(interface)))
    if len(matches) != 1:
        raise ValueError('isolated takeover requires one active connected sink route')
    return sorted(matches)[0]

def stable_route(first, second, sink):
    a, b = connected_route(first, sink), connected_route(second, sink)
    if a != b:
        raise ValueError('isolated takeover connected route changed during capture')
    return a

def native_route(config, platform, read_routes):
    sink = settings(config)
    if sink is None or platform != 'nt':
        return False
    first = read_routes()
    time.sleep(0.1)
    stable_route(first, read_routes(), sink)
    return True
