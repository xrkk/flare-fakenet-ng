# Copyright 2025 Google LLC

# Diverter for Windows implemented using WinDivert library

import logging
import ctypes
import base64
from collections import Counter, OrderedDict

from pydivert.windivert import *
from pydivert import Flag

import socket

import os
import dpkt
from . import fnpacket

import time
import threading
import platform

from .winutil import *
from .diverterbase import *
from .pcapwriter import PcapWriteError

import subprocess
import ipaddress
import json
import struct
import tempfile
import hashlib
from fakenet.mcp import faulttrace

_TAKEOVER_ROUTE_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$target = '__TARGET__'

function Test-IPv4PrefixContains {
    param([string]$Address, [string]$Prefix)
    $parts = $Prefix.Split('/')
    if ($parts.Count -ne 2) { return $false }
    $length = [int]$parts[1]
    if ($length -lt 0 -or $length -gt 32) { return $false }
    $addressBytes = ([Net.IPAddress]::Parse($Address)).GetAddressBytes()
    $networkBytes = ([Net.IPAddress]::Parse($parts[0])).GetAddressBytes()
    $whole = [Math]::Floor($length / 8)
    for ($index = 0; $index -lt $whole; $index++) {
        if ($addressBytes[$index] -ne $networkBytes[$index]) {
            return $false
        }
    }
    $remainder = $length % 8
    if ($remainder -eq 0) { return $true }
    $mask = [int](256 - [Math]::Pow(2, 8 - $remainder))
    return (($addressBytes[$whole] -band $mask) -eq
        ($networkBytes[$whole] -band $mask))
}

$interfaces = @{}
Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop |
    Where-Object ConnectionState -eq 'Connected' |
    ForEach-Object { $interfaces[[int]$_.InterfaceIndex] = $_ }

$matches = @(
    Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore `
            -ErrorAction Stop |
        ForEach-Object {
            $index = [int]$_.InterfaceIndex
            if ($interfaces.ContainsKey($index) -and
                    (Test-IPv4PrefixContains $target $_.DestinationPrefix)) {
                $prefixLength = [int]$_.DestinationPrefix.Split('/')[1]
                [PSCustomObject]@{
                    Route = $_
                    PrefixLength = $prefixLength
                    TotalMetric = [uint64]$_.RouteMetric +
                        [uint64]$interfaces[$index].InterfaceMetric
                }
            }
        }
)
if ($matches.Count -eq 0) { throw 'No matching active IPv4 route' }
$bestPrefix = ($matches | Measure-Object PrefixLength -Maximum).Maximum
$prefixMatches = @($matches | Where-Object PrefixLength -eq $bestPrefix)
$bestMetric = ($prefixMatches | Measure-Object TotalMetric -Minimum).Minimum
$best = @($prefixMatches | Where-Object TotalMetric -eq $bestMetric)
if ($best.Count -ne 1) { throw 'Ambiguous best IPv4 route' }
$selected = $best[0]
$route = $selected.Route
if ($selected.PrefixLength -eq 0) { throw 'Default route is not permitted' }
if ([string]$route.NextHop -ne '0.0.0.0') {
    throw 'Gateway route is not permitted'
}

$sourceAddresses = @(
    Get-NetIPAddress -AddressFamily IPv4 `
            -InterfaceIndex $route.InterfaceIndex -ErrorAction Stop |
        Where-Object {
            $_.AddressState -eq 'Preferred' -and
            -not $_.SkipAsSource -and
            [string]$_.IPAddress -ne $target
        } | Select-Object -ExpandProperty IPAddress
)
$socket = New-Object Net.Sockets.Socket(
    [Net.Sockets.AddressFamily]::InterNetwork,
    [Net.Sockets.SocketType]::Dgram,
    [Net.Sockets.ProtocolType]::Udp)
try {
    $socket.Connect([Net.IPAddress]::Parse($target), 9)
    $source = [string]$socket.LocalEndPoint.Address
} finally {
    $socket.Dispose()
}
if ($source -notin $sourceAddresses) {
    throw 'Selected source is not assigned to the best-route interface'
}

[PSCustomObject]@{
    interface_index = [int]$route.InterfaceIndex
    interface_alias = [string]$interfaces[[int]$route.InterfaceIndex].InterfaceAlias
    source_ipv4 = $source
    destination_prefix = [string]$route.DestinationPrefix
    next_hop = [string]$route.NextHop
    route_metric = [uint64]$route.RouteMetric
    interface_metric = [uint64]$interfaces[[int]$route.InterfaceIndex].InterfaceMetric
} | ConvertTo-Json -Compress
'''

ROUTE_PROBE_UDP_PORT = 9
_REVIEWED_ROUTE_QUERY_TIMEOUT_SECONDS = 2
_PROCESS_REDIRECT_ROUTE_QUERY_TIMEOUT_SECONDS = 10
# Restart-window adoption budget (user-approved option A, 2026-09-28): the
# second start of a restart waits this long for a held reviewed image to
# exit before adopting it with a clean active-A-row table.  The budget is
# deliberately small: the acceptance probe waits 55s for RULE_READY, and the
# restart's stop phase already consumed most of that window.
PROCESS_REDIRECT_RESTART_ADOPT_SECONDS = 5.0
PROCESS_REDIRECT_RESTART_ADOPT_POLL_SECONDS = 0.25

from fakenet.mcp.controlfilter import (
    ControlFilterError, apply_control_link_exclusion,
    apply_loopback_exclusion, apply_local_control_exclusion)
from .egresspolicy import (EgressPolicy, PolicyConfigError,
                           RelayMappingQuotaExceeded,
                           ReviewedPacketTuple, Verdict)
from .processredirect import (
    PacketTuple, ProcessRedirectAction, ProcessRedirectEngine)


# WinDivert 1.3.0 limits from the repository-pinned pydivert wheel.  These
# are explicit bindings rather than assumptions about driver defaults: every
# handle is set and read back before it can receive a packet.
def _probe_nonce_from_packet(pkt):
    """Return only the fixed MALTRACE probe marker token, never sample data."""
    try:
        raw = bytes(pkt.octets)
    except Exception:
        return None
    marker = b'MALTRACE-EGRESS-'
    index = raw.find(marker)
    if index < 0:
        return None
    tail = raw[index + len(marker):index + len(marker) + 128]
    token = tail.split(b' ')[0].split(b'\r')[0].split(b'\n')[0]
    token = token.split(b'?')[0].split(b'&')[0]
    if 4 <= len(token) <= 80 and all(
            32 <= byte <= 126 for byte in token):
        return token.decode('ascii')
    return None


def _process_creation_ticks(pid):
    if type(pid) is not int or pid <= 0:
        return None
    try:
        import ctypes
        from ctypes import wintypes
        handle = ctypes.windll.kernel32.OpenProcess(
            0x1000, False, int(pid))
        if not handle:
            return None
        try:
            created = wintypes.FILETIME()
            exited = wintypes.FILETIME()
            kernel = wintypes.FILETIME()
            user = wintypes.FILETIME()
            if not ctypes.windll.kernel32.GetProcessTimes(
                    handle, ctypes.byref(created), ctypes.byref(exited),
                    ctypes.byref(kernel), ctypes.byref(user)):
                return None
            return ((int(created.dwHighDateTime) << 32) |
                    int(created.dwLowDateTime))
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    except Exception:
        return None


WINDIVERT_QUEUE_LENGTH = CAPTURE_QUEUE_EXPECTED['queue_len']
WINDIVERT_QUEUE_TIME_MS = CAPTURE_QUEUE_EXPECTED['queue_time_ms']


def build_egress_control_filter(target_ipv4=None, frozen_local_ipv4=None):
    """Build the reviewed filter without broadening disabled-mode capture."""
    base = 'outbound and (ip or ipv6)'
    if target_ipv4 is None and frozen_local_ipv4 is None:
        return base
    try:
        target = ipaddress.ip_address(str(target_ipv4))
        local = ipaddress.ip_address(str(frozen_local_ipv4))
    except ValueError as exc:
        raise PolicyConfigError(
            'process redirect filter contains an invalid IPv4') from exc
    if (target.version != 4 or local.version != 4 or
            str(target) != str(target_ipv4) or
            str(local) != str(frozen_local_ipv4)):
        raise PolicyConfigError(
            'process redirect filter requires canonical IPv4 addresses')
    return (
        '(%s) or (inbound and ip and ip.SrcAddr == %s and '
        'ip.DstAddr == %s and ip.Protocol == 6)' %
        (base, target, local))


def classify_process_redirect_ipv4_fragment(
        raw, is_outbound, original_ipv4, target_ipv4, frozen_local_ipv4):
    """Recognize all TCP-protocol IPv4 fragments before TCP parsing."""
    if not raw or len(raw) < 20 or ((raw[0] & 0xf0) >> 4) != 4:
        return False
    header_length = (raw[0] & 0x0f) * 4
    if header_length < 20 or len(raw) < header_length or raw[9] != 6:
        return False
    fragment_bits = struct.unpack('!H', raw[6:8])[0]
    if not fragment_bits & 0x3fff:
        return False
    source_ipv4 = socket.inet_ntoa(raw[12:16])
    destination_ipv4 = socket.inet_ntoa(raw[16:20])
    if is_outbound:
        return destination_ipv4 == str(original_ipv4)
    return bool(
        source_ipv4 == str(target_ipv4) and
        destination_ipv4 == str(frozen_local_ipv4))


class ProcessRedirectRouteGuard(object):
    """Freeze A/B route identity and expose a bounded engine adapter."""

    def __init__(self, expected_snapshots, reader):
        self._expected = self._freeze(expected_snapshots)
        if len(self._expected) != 2:
            raise PolicyConfigError(
                'process redirect requires exactly two route snapshots')
        decoded = [dict(item) for item in self._expected]
        sources = {item['source_ipv4'] for item in decoded}
        interfaces = {int(item['interface_index']) for item in decoded}
        if len(sources) != 1 or len(interfaces) != 1:
            raise PolicyConfigError(
                'process redirect A/B routes must share source and interface')
        self.frozen_local_ipv4 = next(iter(sources))
        self.frozen_interface_index = next(iter(interfaces))
        self._reader = reader
        self._lock = threading.RLock()
        self._available = True
        self._first_validated = False
        self.failure_reason = None
        self.failure_error = None
        self.failure_detail = None

    @staticmethod
    def _freeze(snapshots):
        normalized = []
        for item in snapshots:
            normalized.append(tuple(sorted(dict(item).items())))
        return tuple(sorted(normalized))

    def refresh(self):
        # Run the route-checker subprocess BEFORE acquiring the lock. The
        # receiver thread's is_current() takes this same lock on every new
        # target SYN; if the subprocess (a PowerShell cold start, often
        # multi-second) ran under the lock it would stall the receiver,
        # overflow WinDivert's queue, and leak target traffic to the
        # original address. Only the in-memory state swap is lock-protected.
        try:
            current = self._freeze(self._reader())
        except Exception as exc:
            with self._lock:
                self._available = False
                self.failure_reason = 'route_query_failed'
                cause = exc
                while cause is not None:
                    if isinstance(cause, subprocess.TimeoutExpired):
                        self.failure_reason = 'route_query_timeout'
                        break
                    cause = cause.__cause__ or cause.__context__
                self.failure_error = type(exc).__name__
                self.failure_detail = str(exc)
            return False
        with self._lock:
            self._available = current == self._expected
            self._first_validated = True
            if self._available:
                self.failure_reason = None
                self.failure_error = None
                self.failure_detail = None
            else:
                self.failure_reason = 'route_snapshot_changed'
                self.failure_error = None
                self.failure_detail = None
            return self._available

    def is_current(self, packet):
        with self._lock:
            if not self._first_validated and not self.refresh():
                return False
            return bool(
                self._available and
                packet.source_ipv4 == self.frozen_local_ipv4 and
                int(packet.interface_index) == self.frozen_interface_index)

    def validate_resume(self):
        return self.refresh()


class ReviewedIpFlowAudit(object):
    MAX_ENTRIES = 4096
    FLOW_TTL_SECONDS = 60
    SUMMARY_SECONDS = 60
    PRESSURE_SECONDS = 60

    def __init__(self, clock=None, rule_ids=()):
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._rule_ids = frozenset(rule_ids)
        self._flows = OrderedDict()
        self._packets = Counter()
        self._new_flows = Counter()
        self._evictions = Counter()
        self._last_summary = self._clock()
        self._last_pressure = -self.PRESSURE_SECONDS

    def observe(self, rule, packet):
        now = self._clock()
        key = (rule.rule_id, packet.protocol, packet.source_ipv4,
               packet.source_port, packet.target_ipv4, packet.target_port)
        with self._lock:
            self._packets[rule.rule_id] += 1
            while self._flows:
                oldest_key, oldest_seen = next(iter(self._flows.items()))
                if now - oldest_seen < self.FLOW_TTL_SECONDS:
                    break
                self._flows.pop(oldest_key, None)
            previous = self._flows.get(key)
            first = previous is None or now - previous >= self.FLOW_TTL_SECONDS
            pressure = False
            if first:
                if key in self._flows:
                    self._flows.pop(key, None)
                while len(self._flows) >= self.MAX_ENTRIES:
                    evicted_key, unused = self._flows.popitem(last=False)
                    self._evictions[evicted_key[0]] += 1
                    if now - self._last_pressure >= self.PRESSURE_SECONDS:
                        pressure = True
                        self._last_pressure = now
                self._flows[key] = now
                self._new_flows[rule.rule_id] += 1
            return first, pressure, len(self._flows)

    def summaries(self, force=False):
        now = self._clock()
        with self._lock:
            if not force and now - self._last_summary < self.SUMMARY_SECONDS:
                return ()
            rule_ids = set(self._rule_ids).union(self._packets).union(
                self._new_flows, self._evictions)
            result = tuple(
                (rule_id, self._packets[rule_id],
                 self._new_flows[rule_id], self._evictions[rule_id])
                for rule_id in sorted(rule_ids))
            self._packets.clear()
            self._new_flows.clear()
            self._evictions.clear()
            self._last_summary = now
            return result


class WindowsPacketCtx(fnpacket.PacketCtx):
    def __init__(self, lbl, wdpkt):
        self.wdpkt = wdpkt
        interface = getattr(wdpkt, 'interface', (-1, -1))
        try:
            self.interface_index = int(interface[0])
            self.subinterface_index = int(interface[1])
        except (TypeError, ValueError, IndexError):
            self.interface_index = -1
            self.subinterface_index = -1
        self.is_outbound = bool(getattr(wdpkt, 'is_outbound', False))
        # Loopback TSO/LSO segments arrive from WinDivert with the IPv4
        # total-length field still covering the whole offloaded send, i.e.
        # field > capture buffer. pydivert patches headers in place and never
        # rewrites that field, so WinDivertSend would reject the
        # self-inconsistent packet with ERROR_INVALID_PARAMETER. Shrink the
        # field to the actual buffer length before both the dpkt view and the
        # pydivert send view are built; the segment is otherwise complete and
        # valid, and consistent packets are left untouched.
        self.tso_length_fix = None
        view = wdpkt.raw
        head = bytes(view[:4]) if len(view) >= 20 else b''
        if head and (head[0] >> 4) == 4:
            declared = int.from_bytes(head[2:4], 'big')
            if declared > len(view):
                struct.pack_into('>H', view, 2, len(view))
                self.tso_length_fix = (declared, len(view))
        raw = view.tobytes()

        super(WindowsPacketCtx, self).__init__(lbl, raw)

    # Packet mangling properties are extended here to also write the data to
    # the pydivert.Packet object. This is because there appears to be no way to
    # populate the pydivert.Packet object with plain octets unless you can also
    # provide @interface and @direction arguments which do not appear at a
    # glance to be directly available as attributes of pydivert.Packet,
    # according to https://ffalcinelli.github.io/pydivert/
    #
    # Perhaps we can get these from wd_addr?

    # src_ip overrides

    @property
    def src_ip(self):
        return self._src_ip

    @src_ip.setter
    def src_ip(self, new_srcip):
        super(self.__class__, self.__class__).src_ip.fset(self, new_srcip)
        self.wdpkt.src_addr = new_srcip

    # dst_ip overrides

    @property
    def dst_ip(self):
        return self._dst_ip

    @dst_ip.setter
    def dst_ip(self, new_dstip):
        super(self.__class__, self.__class__).dst_ip.fset(self, new_dstip)
        self.wdpkt.dst_addr = new_dstip

    # sport overrides

    @property
    def sport(self):
        return self._sport

    @sport.setter
    def sport(self, new_sport):
        super(self.__class__, self.__class__).sport.fset(self, new_sport)
        if self.proto:
            self.wdpkt.src_port = new_sport

    # dport overrides

    @property
    def dport(self):
        return self._dport

    @dport.setter
    def dport(self, new_dport):
        super(self.__class__, self.__class__).dport.fset(self, new_dport)
        if self.proto:
            self.wdpkt.dst_port = new_dport


def probe_dns_resolver(resolver, timeout=1.0, port=53):
    """Return True when `resolver` answers a minimal DNS query.

    Auto upstream selection previously returned the first syntactically
    valid candidate; on multi-NIC hosts a dead resolver (e.g. a NIC whose
    DNS address serves nothing) was selected and every allowed-domain
    resolution failed (v1.25 §12.28).  Any well-formed DNS reply — even
    REFUSED — proves the resolver is alive; connection resets and
    timeouts prove it is not.
    """
    from dnslib import DNSHeader, DNSQuestion, DNSRecord, QTYPE
    import secrets

    query = DNSRecord(
        DNSHeader(id=secrets.randbelow(65536), rd=1),
        q=DNSQuestion('probe.fakenet.invalid', getattr(QTYPE, 'SOA', 6)),
    ).pack()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(max(0.1, float(timeout)))
        sock.sendto(query, (str(resolver), int(port)))
        response = sock.recv(512)
        return len(response) >= 12
    except OSError:
        return False
    finally:
        sock.close()


class Diverter(DiverterBase, WinUtilMixin):

    def __init__(self, diverter_config, listeners_config, ip_addrs,
                 logging_level=logging.INFO):

        # Populated by winutil and used to restore modified Interfaces back to
        # DHCP
        self.adapters_dhcp_restore = list()
        self.adapters_dns_restore = list()

        super(Diverter, self).__init__(diverter_config, listeners_config,
                                       ip_addrs, logging_level)

        self.running_on_windows = True
        self._capture_queue_required = True

        if not self.single_host_mode:
            self.logger.critical('Windows diverter currently only supports '
                                 'SingleHost mode')
            sys.exit(1)

        # Used (by winutil) for caching of DNS server names prior to changing
        self.adapters_dns_server_backup = dict()

        # Configure external and loopback IP addresses
        self.external_ip = self.get_best_ipaddress()
        if not self.external_ip:
            self.external_ip = self.get_ip_with_gateway()
        if not self.external_ip:
            self.external_ip = socket.gethostbyname(socket.gethostname())

        self.logger.debug('External IP: %s Loopback IP: %s' %
                          (self.external_ip, self.loopback_ip))

        #######################################################################
        # Initialize filter and WinDivert driver

        self.egress_control_mode = (
            self.external_access_policy in ('egresscontrol',
                                            'domainallowlist'))
        self.handle = None
        self._stopping = threading.Event()
        self._diverter_exited = threading.Event()
        self._network_restore_lock = threading.Lock()
        self._network_restored = False
        self._dns_modified = False
        self._dns_service_stopped = False
        self._drop_log_state = {}
        self._flow_audit = {}
        self._flow_audit_suspended = False
        self._flow_audit_last_cleanup = 0.0
        self._policy_listeners = []
        self._takeover_route_snapshot = None
        # Flows whose SYN was observed by this diverter instance. A TCP
        # data packet whose flow key is absent here was established before
        # WinDivert started capturing (startup race): redirecting it
        # mid-stream breaks the connection and fabricates a reset that
        # never came from the real peer (discovery100-04 sst-006 conn-1).
        self._syn_observed_flows = set()
        self._midstream_bypass_flows = set()
        # An observed SYN can be rewritten before reinjection. Remember the
        # wire tuple and its reverse so later packets on either side of the
        # base NAT cannot be mistaken for startup-race midstream traffic.
        self._observed_nat_tuples = {}
        self._observed_nat_forward = set()
        self._observed_nat_owners = {}
        self._reviewed_route_snapshots = ()
        self._reviewed_target_protocols = frozenset()
        self._reviewed_ip_audit = ReviewedIpFlowAudit()
        self._process_identity_api = None
        self.process_redirect_engine = None
        self._process_redirect_route_guard = None
        self._process_redirect_route_snapshots = ()
        # Inbound-only capture handle mirroring the outbound dual pcap
        # (plan 2026.08.21-01 I7): records C2->sample direction packets.
        self._inbound_capture_handle = None
        self.inbound_capture_thread = None

        # EgressControl expands capture to IPv6 and delays opening WinDivert
        # until every listener and callback is ready.  Disabled mode preserves
        # the legacy constructor-time open behavior.
        self.filter = ('outbound and (ip or ipv6)'
                       if self.egress_control_mode else 'outbound and ip')

        if self.egress_control_mode:
            dns_server = self._select_external_dns_server()
            if self.is_set('ExternalProcessRedirectEnabled'):
                self._process_identity_api = WindowsProcessIdentityApi()
            try:
                self.egress_policy = EgressPolicy(
                    self._dict,
                    set(self.ip_addrs.get(4, [])).union([self.external_ip]),
                    self.ip_addrs.get(6, []),
                    dns_server,
                    process_rule_reviewer=self._process_identity_api,
                    platform_name='windows')
                self._initialize_domain_policy_runtime()
            except (PolicyConfigError, ValueError) as exc:
                if self._process_identity_api is not None:
                    self._process_identity_api.close()
                self.logger.critical('Invalid EgressControl configuration: %s', exc)
                raise
            except BaseException:
                if self._process_identity_api is not None:
                    self._process_identity_api.close()
                raise
        else:
            self._open_windivert_handle()

    def _initialize_domain_policy_runtime(self):
        """Build all reviewed runtime state before WinDivert or DNS changes."""
        self._validate_policy_listeners()
        reviewed = self.egress_policy.reviewed_ip_settings()
        self._reviewed_ip_audit = ReviewedIpFlowAudit(
            rule_ids=(rule.rule_id for rule in reviewed['rules']))
        self._reviewed_target_protocols = reviewed['target_protocols']
        if reviewed['enabled']:
            self._reviewed_route_snapshots = (
                self._read_reviewed_ip_route_snapshots())
            self.egress_policy.activate_reviewed_ip_routes(
                self._reviewed_route_snapshots)
            for snapshot in self._reviewed_route_snapshots:
                self.log_egress_event('IP_ALLOW_ROUTE_OK', **snapshot)
            for rule in reviewed['rules']:
                if rule.port_scope == 'all':
                    self.log_egress_event(
                        'IP_ALLOW_RISK_ACK', rule_id=rule.rule_id,
                        risk='all_ports_includes_dns_proxy_tunnel')
            self.log_egress_event(
                'IP_ALLOW_READY', rule_count=len(reviewed['rules']),
                ip_count=len(reviewed['rule_ids_by_ip']),
                config_sha256=reviewed['config_sha256'])
        if self.egress_policy.takeover_enabled:
            self._takeover_route_snapshot = (
                self._read_takeover_route_snapshot())
            self.log_egress_event(
                'TAKEOVER_ROUTE_OK', **self._takeover_route_snapshot)
        if not self.egress_policy.process_redirect_enabled:
            return
        self._process_redirect_route_snapshots = (
            self._read_process_redirect_route_snapshots())
        self._process_redirect_route_guard = ProcessRedirectRouteGuard(
            self._process_redirect_route_snapshots,
            self._read_process_redirect_route_snapshots)
        self._validate_process_redirect_quiescence()
        instrumented_api = InstrumentedProcessIdentityApi(
            self._process_identity_api,
            on_slow_query=self._log_owner_query_latency)
        self._instrumented_owner_api = instrumented_api
        resolver = StrictTcpOwnerResolver(
            instrumented_api,
            reviewed_file_identity=(
                self.egress_policy.process_redirect_rule.file_identity))
        self.process_redirect_engine = ProcessRedirectEngine(
            self.egress_policy.process_redirect_rule,
            resolver, self._process_redirect_route_guard)
        self.filter = build_egress_control_filter(
            self.egress_policy.process_redirect_rule.target_ipv4,
            self._process_redirect_route_guard.frozen_local_ipv4)
        for snapshot in self._process_redirect_route_snapshots:
            self.log_egress_event(
                'PROCESS_REDIRECT_ROUTE_OK', **snapshot)
        self.log_egress_event(
            'PROCESS_REDIRECT_RULE_READY',
            original_ipv4=(
                self.egress_policy.process_redirect_rule.original_ipv4),
            target_ipv4=(
                self.egress_policy.process_redirect_rule.target_ipv4),
            image_sha256=(
                self.egress_policy.process_redirect_rule.image_sha256))

    def _active_process_redirect_a_rows(self, rule):
        """Rows a takeover could capture mid-stream; TIME_WAIT is excluded.

        MIB state 11 (TIME_WAIT) is kernel-owned aging: the owner socket
        is closed and the row can carry no traffic, so it is not a live
        flow takeover could capture mid-stream.  Blocking on it rejected the
        product's own restart lifecycle, where the predecessor run's
        probe connections age through TIME_WAIT past the restart settle
        (fakenet100 r09-run-18 sst-038: PolicyConfigError on run-02 start
        ~100s after the restart's stop killed the probe).  Every genuinely
        live state (3..10, 12) still blocks.
        """
        return [
            row for row in self._process_identity_api.get_tcp_owner_rows()
            if (row.remote_ipv4 == rule.original_ipv4 and
                3 <= int(row.state) <= 12 and int(row.state) != 11)]

    def _validate_process_redirect_quiescence(self):
        """Reject stale owners before READY and before opening WinDivert."""
        rule = self.egress_policy.process_redirect_rule
        # The supervisor's restart path alone injects this marker as a real
        # boolean through the runtime payload; a configuration file can only
        # supply strings, so a fresh start never enters the adopt branch
        # (user-approved restart-window adoption, 2026-09-28 option A).
        restart_adopt = self.getconfigval(
            '_runtime_process_redirect_restart_adopt') is True
        running = self._process_identity_api.find_reviewed_processes(
            rule.file_identity)
        adopted = 0
        if running and restart_adopt:
            # A match/restart-window acceptance interleave legitimately holds
            # the reviewed image across the stop->start transition.  Wait
            # bounded for it to exit, fail fast on any live A row (that
            # process already escaped the previous teardown into the redirect
            # target), and adopt a clean hold once the budget is spent.  The
            # engine gates the adopted process's future connections exactly
            # like any process started after READY.
            deadline = time.monotonic() + PROCESS_REDIRECT_RESTART_ADOPT_SECONDS
            while running and time.monotonic() < deadline:
                if self._active_process_redirect_a_rows(rule):
                    raise PolicyConfigError(
                        'an existing TCP row already targets process redirect A')
                time.sleep(PROCESS_REDIRECT_RESTART_ADOPT_POLL_SECONDS)
                running = self._process_identity_api.find_reviewed_processes(
                    rule.file_identity)
            adopted = len(running)
        elif running:
            raise PolicyConfigError(
                'reviewed process image is already running before READY')
        if self._active_process_redirect_a_rows(rule):
            raise PolicyConfigError(
                'an existing TCP row already targets process redirect A')
        if adopted:
            self.log_egress_event(
                'PROCESS_REDIRECT_RESTART_ADOPT',
                running_reviewed_processes=adopted,
                wait_seconds=PROCESS_REDIRECT_RESTART_ADOPT_SECONDS)
        self.log_egress_event(
            'PROCESS_REDIRECT_QUIESCENCE_OK',
            running_reviewed_processes=adopted, existing_a_rows=0)

    def _select_external_dns_server(self):
        configured = str(self.getconfigval('ExternalDnsServer', 'Auto')).strip()
        candidates = []
        if configured.lower() == 'auto':
            for value in self.get_dns_servers() or []:
                if isinstance(value, bytes):
                    value = value.split(b'\x00', 1)[0].decode('ascii', 'ignore')
                candidates.append(str(value))
        else:
            candidates.append(configured)

        local = set(self.ip_addrs.get(4, [])).union(
            [self.external_ip, self.loopback_ip, '0.0.0.0'])
        valid = []
        for candidate in candidates:
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if (address.version == 4 and str(address) not in local and
                    not address.is_loopback and not address.is_link_local and
                    not address.is_multicast and not address.is_unspecified and
                    not address.is_reserved):
                valid.append(str(address))
        if not valid:
            raise PolicyConfigError(
                'ExternalDnsServer=Auto found no usable non-local IPv4 '
                'resolver')
        if configured.lower() != 'auto':
            return valid[0]
        # Probe candidates so a dead resolver (common on multi-NIC hosts)
        # is not selected just because it is first (v1.25 §12.28).
        for candidate in valid[:3]:
            if probe_dns_resolver(candidate):
                if candidate != valid[0]:
                    self.logger.warning(
                        'Auto upstream DNS: first candidate %s did not '
                        'answer; selected %s after probe',
                        valid[0], candidate)
                return candidate
        raise PolicyConfigError(
            'ExternalDnsServer=Auto: no configured resolver answered a '
            'probe (%s)' % ', '.join(valid[:3]))

    def _validate_policy_listeners(self):
        relay_port = self.egress_policy.relay_port
        relay_sections = [
            cfg for cfg in self.listeners_config.values()
            if cfg.get('listener', '').lower() == 'domainegressrelay'
        ]
        if len(relay_sections) != 1:
            raise PolicyConfigError(
                'EgressControl requires exactly one DomainEgressRelay listener')
        relay = relay_sections[0]
        if relay.get('protocol', '').lower() != 'tcp' or int(relay['port']) != relay_port:
            raise PolicyConfigError('DomainEgressRelay protocol/port mismatch')
        dns_sections = [
            cfg for cfg in self.listeners_config.values()
            if (cfg.get('listener', '').lower() == 'dnslistener' and
                int(cfg.get('port', 0)) == 53)
        ]
        dns_protocols = {
            cfg.get('protocol', '').lower() for cfg in dns_sections
        }
        if dns_protocols != {'udp', 'tcp'} or len(dns_sections) != 2:
            raise PolicyConfigError(
                'EgressControl requires one UDP/53 and one TCP/53 DNS listener')
        if self.egress_policy.takeover_enabled:
            for cfg in dns_sections:
                if str(cfg.get('responsea', '')).strip() != (
                        self.egress_policy.takeover_ipv4):
                    raise PolicyConfigError(
                        'takeover DNS ResponseA must match ExternalTakeoverIPv4')
        for cfg in self.listeners_config.values():
            if (int(cfg.get('port', 0)) == relay_port and
                    cfg.get('listener', '').lower() != 'domainegressrelay'):
                raise PolicyConfigError('ExternalRelayPort conflicts with another listener')

    def _read_takeover_route_snapshot(self):
        if not self.egress_policy.takeover_enabled:
            return None
        script = _TAKEOVER_ROUTE_SCRIPT.replace(
            '__TARGET__', self.egress_policy.takeover_ipv4)
        # A transient PowerShell startup failure returns a nonzero code with
        # no stdout/stderr at all; treating it as fatal aborted an otherwise
        # healthy start (fakenet100 r09-run-21 sst-018: 'PowerShell returned
        # no diagnostic' once under probe load, same binary passed in earlier
        # roots). Retry bounded on exactly the no-diagnostic shape; a real
        # diagnostic still fails immediately.
        completed = None
        for attempt in range(3):
            completed = subprocess.run(
                ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive',
                 '-ExecutionPolicy', 'Bypass', '-Command', script],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=10,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            if completed.returncode == 0 or (completed.stderr or '').strip() or (
                    completed.stdout or '').strip():
                break
            time.sleep(1)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout).strip()
            raise PolicyConfigError(
                'takeover route preflight failed: %s' % (
                    detail or 'PowerShell returned no diagnostic'))
        lines = [line for line in completed.stdout.splitlines() if line.strip()]
        if not lines:
            raise PolicyConfigError(
                'takeover route preflight returned no route snapshot')
        try:
            snapshot = json.loads(lines[-1])
        except (TypeError, ValueError) as exc:
            raise PolicyConfigError(
                'takeover route preflight returned invalid JSON') from exc
        required = {
            'interface_index', 'interface_alias', 'source_ipv4',
            'destination_prefix', 'next_hop', 'route_metric',
            'interface_metric'}
        if set(snapshot) != required:
            raise PolicyConfigError(
                'takeover route snapshot fields do not match the contract')
        if (str(snapshot['next_hop']) != '0.0.0.0' or
                str(snapshot['destination_prefix']) == '0.0.0.0/0' or
                not self.egress_policy.is_exact_local_ipv4(
                    snapshot['source_ipv4']) or
                str(snapshot['source_ipv4']) ==
                self.egress_policy.takeover_ipv4):
            raise PolicyConfigError(
                'takeover route snapshot failed final validation')
        snapshot['interface_index'] = int(snapshot['interface_index'])
        snapshot['route_metric'] = int(snapshot['route_metric'])
        snapshot['interface_metric'] = int(snapshot['interface_metric'])
        return snapshot

    def _read_reviewed_ip_route_snapshots(self):
        settings = self.egress_policy.reviewed_ip_settings()
        targets = sorted({rule.ipv4 for rule in settings['rules']})
        if not targets:
            return ()
        try:
            returncode, stdout, stderr = (
                self._run_reviewed_route_checker(targets))
        except subprocess.TimeoutExpired as exc:
            raise PolicyConfigError(
                'reviewed IPv4 route query exceeded 2 seconds') from exc
        if returncode != 0:
            detail = (stderr or stdout).strip()
            raise PolicyConfigError(
                'reviewed IPv4 route preflight failed: %s' % (
                    detail or 'PowerShell returned no diagnostic'))
        lines = [line for line in stdout.splitlines()
                 if line.strip()]
        if not lines:
            raise PolicyConfigError(
                'reviewed IPv4 route preflight returned no snapshot')
        try:
            decoded = json.loads(lines[-1])
        except (TypeError, ValueError) as exc:
            raise PolicyConfigError(
                'reviewed IPv4 route preflight returned invalid JSON') from exc
        if isinstance(decoded, dict):
            decoded = [decoded]
        if not isinstance(decoded, list):
            raise PolicyConfigError(
                'reviewed IPv4 route preflight returned an invalid collection')
        required = {
            'target_ipv4', 'interface_index', 'interface_alias',
            'source_ipv4', 'destination_prefix', 'next_hop',
            'route_metric', 'interface_metric'}
        normalized = []
        for snapshot in decoded:
            if not isinstance(snapshot, dict) or set(snapshot) != required:
                raise PolicyConfigError(
                    'reviewed IPv4 route snapshot fields do not match')
            item = dict(snapshot)
            item['target_ipv4'] = str(item['target_ipv4'])
            item['source_ipv4'] = str(item['source_ipv4'])
            item['interface_alias'] = str(item['interface_alias'])
            item['destination_prefix'] = str(item['destination_prefix'])
            item['next_hop'] = str(item['next_hop'])
            try:
                item['interface_index'] = int(item['interface_index'])
                item['route_metric'] = int(item['route_metric'])
                item['interface_metric'] = int(item['interface_metric'])
            except (TypeError, ValueError) as exc:
                raise PolicyConfigError(
                    'reviewed IPv4 route snapshot has invalid numbers') from exc
            if (item['target_ipv4'] not in targets or
                    item['interface_index'] <= 0 or
                    item['route_metric'] < 0 or
                    item['interface_metric'] < 0 or
                    not self.egress_policy.is_exact_local_ipv4(
                        item['source_ipv4'])):
                raise PolicyConfigError(
                    'reviewed IPv4 route snapshot failed validation')
            normalized.append(item)
        normalized.sort(key=lambda item: item['target_ipv4'])
        if ([item['target_ipv4'] for item in normalized] != targets or
                len({item['target_ipv4'] for item in normalized}) !=
                len(targets)):
            raise PolicyConfigError(
                'reviewed IPv4 route snapshots do not match configured targets')
        return tuple(normalized)

    def _read_process_redirect_route_snapshots(self):
        rule = self.egress_policy.process_redirect_rule
        targets = sorted((rule.original_ipv4, rule.target_ipv4))
        try:
            returncode, stdout, stderr = (
                self._run_process_redirect_route_checker(targets))
        except subprocess.TimeoutExpired as exc:
            raise PolicyConfigError(
                'process redirect route query exceeded %d seconds' %
                _PROCESS_REDIRECT_ROUTE_QUERY_TIMEOUT_SECONDS) from exc
        if returncode != 0:
            detail = (stderr or stdout).strip()
            raise PolicyConfigError(
                'process redirect route preflight failed: %s' %
                (detail or 'PowerShell returned no diagnostic'))
        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            raise PolicyConfigError(
                'process redirect route preflight returned no snapshot')
        try:
            decoded = json.loads(lines[-1])
        except (TypeError, ValueError) as exc:
            raise PolicyConfigError(
                'process redirect route preflight returned invalid JSON') from exc
        if isinstance(decoded, dict):
            decoded = [decoded]
        required = {
            'target_ipv4', 'interface_index', 'interface_alias',
            'source_ipv4', 'destination_prefix', 'next_hop',
            'route_metric', 'interface_metric', 'weak_host_send',
            'weak_host_receive', 'address_state', 'skip_as_source'}
        normalized = []
        for snapshot in decoded if isinstance(decoded, list) else ():
            if not isinstance(snapshot, dict) or set(snapshot) != required:
                raise PolicyConfigError(
                    'process redirect route snapshot fields do not match')
            item = dict(snapshot)
            for key in ('target_ipv4', 'source_ipv4', 'interface_alias',
                        'destination_prefix', 'next_hop', 'weak_host_send',
                        'weak_host_receive', 'address_state'):
                item[key] = str(item[key])
            try:
                for key in ('interface_index', 'route_metric',
                            'interface_metric'):
                    item[key] = int(item[key])
            except (TypeError, ValueError) as exc:
                raise PolicyConfigError(
                    'process redirect route snapshot has invalid numbers') from exc
            if (item['target_ipv4'] not in targets or
                    item['interface_index'] <= 0 or
                    item['route_metric'] < 0 or
                    item['interface_metric'] < 0 or
                    not self.egress_policy.is_exact_local_ipv4(
                        item['source_ipv4'])):
                raise PolicyConfigError(
                    'process redirect route snapshot failed validation')
            if (item['weak_host_send'].lower() != 'disabled' or
                    item['weak_host_receive'].lower() != 'disabled' or
                    item['address_state'].lower() != 'preferred' or
                    item['skip_as_source'] is not False):
                raise PolicyConfigError(
                    'process redirect route requires disabled weak-host and '
                    'one preferred non-skip source address')
            normalized.append(item)
        normalized.sort(key=lambda item: item['target_ipv4'])
        if ([item['target_ipv4'] for item in normalized] != targets or
                len(normalized) != 2):
            raise PolicyConfigError(
                'process redirect route snapshots do not match A/B')
        if (len({item['source_ipv4'] for item in normalized}) != 1 or
                len({item['interface_index'] for item in normalized}) != 1):
            raise PolicyConfigError(
                'process redirect A/B routes must share source and interface')
        target_snapshot = next(
            item for item in normalized
            if item['target_ipv4'] == rule.target_ipv4)
        if (target_snapshot['next_hop'] != '0.0.0.0' or
                target_snapshot['destination_prefix'] == '0.0.0.0/0'):
            raise PolicyConfigError(
                'process redirect B route must be specific and on-link')
        return tuple(normalized)

    def _run_reviewed_route_checker(self, targets):
        return self._run_route_checker(
            targets, 'Test-ReviewedIPv4Routes.ps1',
            _REVIEWED_ROUTE_QUERY_TIMEOUT_SECONDS)

    def _run_process_redirect_route_checker(self, targets):
        return self._run_route_checker(
            targets, 'Test-ProcessRedirectRoutes.ps1',
            _PROCESS_REDIRECT_ROUTE_QUERY_TIMEOUT_SECONDS)

    def _run_route_checker(self, targets, checker_name, query_timeout):
        candidates = [os.path.abspath(os.path.join(
            os.path.dirname(__file__), '..', '..',
            checker_name))]
        if getattr(sys, 'frozen', False) and getattr(sys, '_MEIPASS', None):
            # Frozen onedir runs resolve module __file__ under the extracted
            # tree; the bundle also ships the checkers as datas at its root.
            candidates.insert(0, os.path.join(sys._MEIPASS, checker_name))
        checker = next(
            (path for path in candidates if os.path.isfile(path)), None)
        if checker is None:
            raise PolicyConfigError(
                'reviewed IPv4 route checker is missing')
        encoded = base64.b64encode(json.dumps(
            list(targets), separators=(',', ':')).encode('utf-8')).decode(
                'ascii')
        with tempfile.TemporaryDirectory(
                prefix='fakenet-reviewed-route-') as handshake:
            ready_file = os.path.join(handshake, 'ready')
            go_file = os.path.join(handshake, 'go')
            process = subprocess.Popen(
                ['powershell.exe', '-NoLogo', '-NoProfile',
                 '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                 '-File', checker, '-TargetsBase64', encoded,
                 '-ReadyFile', ready_file, '-GoFile', go_file],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            startup_deadline = time.monotonic() + 15
            while not os.path.isfile(ready_file):
                if process.poll() is not None:
                    stdout, stderr = process.communicate()
                    raise PolicyConfigError(
                        'reviewed IPv4 route checker exited during startup: '
                        '%s' % ((stderr or stdout).strip() or 'no output'))
                if time.monotonic() >= startup_deadline:
                    process.kill()
                    process.communicate()
                    raise PolicyConfigError(
                        'reviewed IPv4 route checker startup exceeded '
                        '15 seconds')
                time.sleep(0.01)
            with open(go_file, 'wb') as go_handle:
                go_handle.write(b'go')
            try:
                stdout, stderr = process.communicate(
                    timeout=query_timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                raise
            return process.returncode, stdout, stderr

    def _apply_control_link_exclusion(self):
        """P03/DEC-008: apply the MCP control-link exclusion and the loopback
        exemption to the FINAL main filter right before the handle opens, so
        both filter construction paths (base assignment and the
        egress-control rebuild) are covered; exclusion params present but
        unverifiable => fail closed."""
        control_ip = self._dict.get('controllinkexcludeip')
        control_port = self._dict.get('controllinkexcludeport')
        if control_ip is None and control_port is None:
            # No MCP control link is configured, so this is an independent
            # GUI/CLI run: the module's exclusion policy, including the
            # DEC-008 loopback exemption, must not change its filter.
            return
        try:
            self.filter = apply_control_link_exclusion(
                self.filter, control_ip, control_port)
            # DEC-008: loopback never leaves the machine; diverting it
            # hijacks local IPC to fake services. Applied after the
            # control-link fold (which recognizes the base shapes) and
            # validated by the same fail-closed check_filter below. The
            # record-only inbound capture handle keeps recording loopback.
            self.filter = apply_loopback_exclusion(self.filter)
            self.filter = apply_local_control_exclusion(
                self.filter, self.external_ip, control_port)
        except ControlFilterError as exc:
            raise PolicyConfigError(str(exc)) from exc
        if self.filter is None:
            return
        try:
            valid, position, message = WinDivert.check_filter(self.filter)
        except Exception as exc:
            cause = getattr(exc, '__cause__', None)
            raise PolicyConfigError(
                'control-link exclusion filter validation failed to load '
                'the WinDivert DLL: %r (cause=%r, dll=%s)' % (
                    exc, cause, getattr(windivert_dll, 'DLL_PATH', '?'))) \
                from exc
        if not valid:
            raise PolicyConfigError(
                'WinDivert rejected control-link excluded filter at %s: %s'
                % (position, message or 'unknown filter error'))

    def _open_windivert_handle(self):
        if self.handle is not None:
            return
        self._apply_control_link_exclusion()
        if getattr(self, 'process_redirect_engine', None) is not None:
            self._validate_process_redirect_windivert_runtime()
        try:
            self.handle = WinDivert(filter=self.filter)
            self.handle.open()
            self._configure_windivert_queue(self.handle, 'main')
        except PcapWriteError as exc:
            if self.handle is not None:
                try:
                    self.handle.close()
                except Exception:
                    pass
            self.handle = None
            self._record_capture_failure(exc)
            raise
        except WindowsError as e:
            if e.winerror == 5:
                self.logger.critical('ERROR: Insufficient privileges to run '
                                     'windows diverter.')
                self.logger.critical('       Please restart with '
                                     'Administrator privileges.')
            elif e.winerror == 3:
                self.logger.critical('ERROR: Could not locate WinDivert DLL '
                                     'or one of its components.')
                self.logger.critical('       Please make sure you have copied '
                                     'FakeNet-NG to the C: drive.')
            else:
                self.logger.critical('ERROR: Failed to open a handle to the '
                                     'WinDivert driver: %s', e)
            self.handle = None
            raise

    def _configure_windivert_queue(self, handle, role):
        """Set and verify all queue parameters for one capture handle."""
        from pydivert import Param

        expected = (
            ('queue_len', Param.QUEUE_LEN, WINDIVERT_QUEUE_LENGTH),
            ('queue_time_ms', Param.QUEUE_TIME, WINDIVERT_QUEUE_TIME_MS),
        )
        readback = {}
        for field, param, value in expected:
            try:
                result = handle.set_param(param, value)
            except Exception as exc:
                raise PcapWriteError(
                    '%s WinDivert %s set value=%d failed: %s' %
                    (role, field, value, exc)) from exc
            if result is False:
                raise PcapWriteError(
                    '%s WinDivert %s set returned false' % (role, field))
            try:
                actual = int(handle.get_param(param))
            except Exception as exc:
                raise PcapWriteError(
                    '%s WinDivert %s readback after value=%d failed: %s' %
                    (role, field, value, exc)) from exc
            if actual != value:
                raise PcapWriteError(
                    '%s WinDivert %s readback %d != %d' %
                    (role, field, actual, value))
            readback[field] = actual
        self._capture_queue_bindings[role] = readback
        if role == 'main':
            self._windivert_queue_time_ms = readback['queue_time_ms']
        self.log_egress_event(
            'WINDIVERT_QUEUE_PARAM', handle_role=role,
            queue_time_ms=readback['queue_time_ms'],
            queue_len=readback['queue_len'])

    def _validate_process_redirect_windivert_runtime(self):
        """Validate the exact enabled filter against the DLL about to load."""
        try:
            valid, position, message = WinDivert.check_filter(self.filter)
        except Exception as exc:
            raise PolicyConfigError(
                'WinDivert filter validation could not load the bundled DLL') from exc
        if not valid:
            raise PolicyConfigError(
                'WinDivert rejected process redirect filter at %s: %s' %
                (position, message or 'unknown filter error'))
        dll_path = os.path.abspath(str(windivert_dll.DLL_PATH))
        if not os.path.isfile(dll_path):
            raise PolicyConfigError(
                'the exact WinDivert DLL path is not a regular file')
        digest = hashlib.sha256()
        with open(dll_path, 'rb') as dll_handle:
            while True:
                chunk = dll_handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        self.log_egress_event(
            'PROCESS_REDIRECT_WINDIVERT_BASELINE',
            expected_version='1.3.0',
            expected_service='WinDivert1.3',
            dll_path=dll_path,
            dll_sha256=digest.hexdigest(),
            filter_sha256=hashlib.sha256(
                self.filter.encode('utf-8')).hexdigest())

    def _close_windivert_handle(self):
        """Close WinDivert without inheriting a stale Windows last-error.

        PyDivert 2.1.0 checks GetLastError after WinDivertClose even when the
        close succeeds. Clear the previous error first so only a close error
        can be reported.
        """
        if self.handle is None:
            return
        handle = self.handle
        def close_handle():
            # The diagnostic clock itself may change last-error.
            ctypes.windll.kernel32.SetLastError(0)
            handle.close()
        faulttrace.call('PyDivert.close', close_handle,
                        fields={'handle': getattr(handle, '_handle', None)})
        self.handle = None

    def _inbound_capture_filter(self):
        capture_filter = ('inbound and (ip or ipv6)'
                          if self.egress_control_mode else 'inbound and ip')
        if getattr(self, '_dict', {}).get('controllinkexcludeip'):
            # WinDivert reports loopback as outbound only. Observe the
            # addresses excluded from MCP takeover on this existing SNIFF
            # handle; neither widen the main filter nor intercept delivery.
            capture_filter = (
                '(%s) or (outbound and '
                '((ip and ip.DstAddr >= 127.0.0.0 and '
                'ip.DstAddr <= 127.255.255.255) or '
                '(ipv6 and ipv6.DstAddr == ::1)))' % capture_filter)
        return capture_filter

    def _open_inbound_capture(self):
        """Open the record-only inbound WinDivert handle (plan I7).

        Only active when the dual pcap writer exists (DumpPackets on). Open
        failure is a capture failure (controlled shutdown); there is no
        degrade-to-outbound-only path.
        """
        if (getattr(self, '_inbound_capture_handle', None) is not None or
                not self.dump_packets or self.dual_pcap is None):
            return
        capture_filter = self._inbound_capture_filter()
        try:
            # This handle is observational only.  WinDivert's default mode
            # removes matching packets from the stack until userspace sends
            # them again; doing that here made an otherwise record-only seam
            # participate in delivery and broke local DNS on the real VM.
            # SNIFF copies packets to our queue while the originals continue
            # through the stack, so this receiver cannot alter delivery.
            handle = WinDivert(filter=capture_filter, priority=1,
                               flags=Flag.SNIFF)
            handle.open()
            self._configure_windivert_queue(handle, 'inbound')
        except WindowsError as exc:
            try:
                if 'handle' in locals():
                    handle.close()
            except Exception:
                pass
            self._record_capture_failure(PcapWriteError(
                'inbound capture handle open failed: %s' % exc))
            return
        except Exception as exc:
            try:
                if 'handle' in locals():
                    handle.close()
            except Exception:
                pass
            self._record_capture_failure(PcapWriteError(
                'inbound capture handle queue setup failed: %s' % exc))
            return
        self._inbound_capture_handle = handle
        self.inbound_capture_thread = threading.Thread(
            target=self._inbound_capture_loop, name='InboundCapture',
            daemon=True)
        self.inbound_capture_thread.start()
        self.log_egress_event(
            'PCAP_INBOUND_CAPTURE_READY', filter=capture_filter,
            capture_mode='sniff')

    def _inbound_capture_loop(self):
        prev_recv_return = None
        try:
            while not self._stopping.is_set():
                loop_top = time.monotonic()
                if not self._check_recv_cycle_gap(
                        'inbound', prev_recv_return, loop_top):
                    return
                try:
                    # pydivert 2.1.0 defaults to 1500 bytes, which truncates
                    # loopback/large-MTU IP packets before either PCAP writer.
                    wdpkt = self._inbound_capture_handle.recv(bufsize=65575)
                except WindowsError as exc:
                    if exc.winerror in (4, 6, 995):
                        return
                    self.logger.error(
                        'Inbound capture recv failed: %s', exc)
                    self._record_capture_failure(PcapWriteError(
                        'inbound capture recv failed: %s' % exc))
                    return
                except Exception as exc:
                    self.logger.error('Inbound capture recv failed: %s', exc)
                    self._record_capture_failure(PcapWriteError(
                        'inbound capture recv failed: %s' % exc))
                    return
                prev_recv_return = time.monotonic()
                if wdpkt is None:
                    continue
                raw = wdpkt.raw
                if raw is None:
                    continue
                try:
                    if self.record_raw_capture(bytes(raw),
                                               observation_role='inbound',
                                               direction=('outbound' if getattr(
                                                   wdpkt, 'is_outbound', False)
                                                   else 'inbound')) is False:
                        self._record_capture_failure(PcapWriteError(
                            'inbound capture writer rejected packet'))
                        return
                except PcapWriteError as exc:
                    if not getattr(self, '_capture_failure_already_reported', False):
                        self._record_capture_failure(exc)
                    return
                except Exception as exc:
                    if not getattr(self, '_capture_failure_already_reported', False):
                        self._record_capture_failure(PcapWriteError(
                            'inbound capture dispatch failed: %s' % exc))
                    return
        except Exception as exc:
            self.logger.exception(
                'Inbound capture thread terminated unexpectedly')
            if not self._stopping.is_set():
                self._record_capture_failure(PcapWriteError(
                    'inbound capture thread terminated unexpectedly: %s' % exc))

    def _check_recv_cycle_gap(self, role, previous_return, now=None):
        """Fail closed when one receiver cycle reaches the queue-age limit."""
        if previous_return is None:
            return True
        now = time.monotonic() if now is None else now
        binding = getattr(self, '_capture_queue_bindings', {}).get(role, {})
        queue_time_ms = binding.get('queue_time_ms')
        if queue_time_ms is None and role == 'main':
            queue_time_ms = getattr(self, '_windivert_queue_time_ms', None)
        if queue_time_ms is None:
            if not getattr(self, '_capture_queue_required', False):
                return True
            self._record_capture_failure(PcapWriteError(
                '%s WinDivert queue time is not verified' % role))
            return False
        gap_ms = (now - previous_return) * 1000.0
        if gap_ms >= float(queue_time_ms):
            try:
                self.log_egress_event(
                    'WINDIVERT_RECV_CYCLE_GAP', handle_role=role,
                    gap_ms=int(gap_ms), queue_time_ms=int(queue_time_ms),
                    epoch_ms=int(time.time() * 1000))
            except Exception:
                pass
            self._record_capture_failure(PcapWriteError(
                '%s WinDivert recv cycle gap %.3f ms reached queue time %d ms' %
                (role, gap_ms, int(queue_time_ms))))
            return False
        return True

    def _close_inbound_capture_handle(self):
        if self._inbound_capture_handle is None:
            return
        ctypes.windll.kernel32.SetLastError(0)
        self._inbound_capture_handle.close()
        self._inbound_capture_handle = None

    def configure_policy_runtime(self, listeners):
        if self.egress_control_mode:
            self._policy_listeners = list(listeners)

    def suspend_policy(self):
        if self.egress_control_mode:
            # FakeNet calls this at the beginning of an orderly stop, before
            # listeners are drained.  Mark the whole diverter as stopping so
            # watchdog/refresh workers cannot misclassify that drain window.
            self._stopping.set()
            process_engine = getattr(
                self, 'process_redirect_engine', None)
            if process_engine is not None:
                process_engine.suspend('orderly_stop')
            if self.egress_policy:
                self.egress_policy.suspend()

    ###########################################################################
    # Diverter controller functions

    def startCallback(self):
        if self.egress_control_mode:
            self._open_windivert_handle()

        self.logger.debug('Diverting ports: ')
        self._stopping.clear()

        # Open and fully configure the record-only handle before starting the
        # main receiver.  A queue setup failure must stop startup before any
        # receiver can process its first packet.
        self._open_inbound_capture()
        if self.capture_failure is not None:
            raise self.capture_failure

        self._diverter_exited.clear()
        self.diverter_thread = threading.Thread(
            target=self.divert_thread, name='WinDivert')
        self.diverter_thread.daemon = True
        self.diverter_thread.start()

        if self.egress_control_mode:
            # Fail before changing DNS if the receiver did not become live.
            self.diverter_thread.join(0.05)
            if not self.diverter_thread.is_alive():
                if self.handle:
                    self._close_windivert_handle()
                raise RuntimeError('WinDivert receiver thread failed to start')

        try:
            # Set local DNS only after policy listeners and WinDivert are
            # ready. Mark it first so a partial registry update is restored.
            if self.is_set('modifylocaldns'):
                self._dns_modified = True
                self.set_dns_server(self.external_ip)
                if self.egress_control_mode:
                    observed = set()
                    for value in self.get_dns_servers() or []:
                        if isinstance(value, bytes):
                            value = value.split(b'\x00', 1)[0].decode(
                                'ascii', 'ignore')
                        observed.add(str(value))
                    if self.external_ip not in observed:
                        raise RuntimeError(
                            'local DNS redirection could not be verified')

            if self.is_set('stopdnsservice'):
                self._dns_service_stopped = True
                self.stop_service_helper('Dnscache')

            self.flush_dns()
        except Exception:
            if self.egress_control_mode:
                self.egress_policy.suspend()
                if self.process_redirect_engine is not None:
                    self.process_redirect_engine.close('startup_rollback')
            self._stopping.set()
            try:
                self._restore_network_settings()
            except Exception:
                self.logger.exception(
                    'Network restoration failed during startup rollback')
            finally:
                if self.handle:
                    self._close_windivert_handle()
            self.diverter_thread.join(5)
            raise

        if self.egress_control_mode:
            self.watchdog_thread = threading.Thread(
                target=self._watch_diverter_thread,
                name='WinDivertWatchdog', daemon=True)
            self.watchdog_thread.start()
            self.address_refresh_thread = threading.Thread(
                target=self._refresh_local_addresses,
                name='LocalAddressSnapshot', daemon=True)
            self.address_refresh_thread.start()
            if self.egress_policy.takeover_enabled:
                takeover_domains = sorted(
                    self.egress_policy.allowed_domains |
                    self.egress_policy.allowed_wildcards)
                # no spaces inside the value: log_egress_event separates
                # fields with spaces, so the list must stay one token
                summary = ','.join(takeover_domains)
                if len(summary) > 240:
                    summary = summary[:237] + '...'
                self.log_egress_event(
                    'DOMAIN_TAKEOVER_READY',
                    allowed_domains=summary,
                    domain_count=len(takeover_domains),
                    takeover_ip=self.egress_policy.takeover_ipv4,
                    ttl=self.egress_policy.takeover_dns_ttl)
            else:
                self.log_egress_event(
                    'EGRESS_CONTROL_READY',
                    dns=self.egress_policy.external_dns_server,
                    relay_port=self.egress_policy.relay_port)
            if self.egress_policy.process_redirect_enabled:
                self.log_egress_event(
                    'PROCESS_REDIRECT_READY',
                    original_ipv4=(
                        self.egress_policy.process_redirect_rule.original_ipv4),
                    target_ipv4=(
                        self.egress_policy.process_redirect_rule.target_ipv4),
                    port_scope='all_tcp_ports')

        return True

    def divert_thread(self):
        prev_recv_return = None
        self._hp_stats = {
            'cycle': [0.0, 0, 0.0],
            'pcap': [0.0, 0, 0.0],
            'send': [0.0, 0, 0.0]}
        self._hp_last_flush = time.monotonic()
        try:
            while not self._stopping.is_set():
                loop_top = time.monotonic()
                if prev_recv_return is not None:
                    stall_ms = (loop_top - prev_recv_return) * 1000.0
                    self._hp_accumulate('cycle', stall_ms)
                    if not self._check_recv_cycle_gap(
                            'main', prev_recv_return, loop_top):
                        return
                if loop_top - self._hp_last_flush >= 10.0:
                    self._hp_last_flush = loop_top
                    self._hp_flush()
                handle = self.handle
                if handle is None:
                    # Abrupt handle removal (injected handle loss or a
                    # concurrent close): exit through the same clean path as
                    # recv() on a closed handle.  Raising AttributeError here
                    # instead races the watchdog teardown with a spurious
                    # capture failure (candidate12 sst-002 rerun: three
                    # run.log tracebacks and a failed stop cascade).
                    return
                # Full standard IPv4/IPv6 packet, including the IPv6 header.
                # Never inherit pydivert's Ethernet-MTU-sized default.
                wdpkt = handle.recv(bufsize=65575)
                prev_recv_return = time.monotonic()

                if wdpkt is None:
                    self.logger.error('ERROR: Can\'t handle packet.')
                    continue

                if self.egress_control_mode:
                    self._handle_policy_packet(wdpkt)
                else:
                    self._handle_legacy_packet(wdpkt)

        except WindowsError as e:
            if e.winerror in [4, 6, 995]:
                return
            self.logger.error(
                'WinDivert receiver recv failed: %s', e)
            if not self._stopping.is_set():
                self._record_capture_failure(PcapWriteError(
                    'WinDivert receiver recv failed: %s' % e))
        except PcapWriteError:
            # write_pcap has already registered the fatal condition and
            # signalled the main thread. Do not reinject the current packet.
            return
        except Exception:
            self.logger.exception('WinDivert receiver terminated unexpectedly')
            if not self._stopping.is_set():
                self._record_capture_failure(PcapWriteError(
                    'WinDivert receiver terminated unexpectedly'))
        finally:
            self._diverter_exited.set()

    def _callbacks(self):
        return ([self.check_log_icmp, self.redirIcmpIpUnconditionally],
                [self.maybe_redir_port, self.maybe_fixup_sport,
                 self.maybe_redir_ip, self.maybe_fixup_srcip])

    def _handle_legacy_packet(self, wdpkt):
        pkt = WindowsPacketCtx('divert_thread', wdpkt)
        try:
            pkt._capture_direction = (
                'outbound' if getattr(pkt, 'is_outbound', False) else 'inbound')
        except AttributeError:
            pass
        # The default (policy-disabled) path must provide the same fixed
        # benign probe provenance as the policy path. Capture identity before
        # NAT callbacks and log only a successfully reinjected local rewrite.
        nonce = (_probe_nonce_from_packet(pkt)
                 if getattr(pkt, 'is_outbound', False) else None)
        producer = self.get_pid_comm(pkt) if nonce else (None, None)
        creation = _process_creation_ticks(producer[0]) if nonce else None
        cb3, cb4 = self._callbacks()
        self.handle_pkt(pkt, cb3, cb4)
        sent = self._send_packet(pkt)
        if (nonce and sent and pkt.proto in ('TCP', 'UDP') and
                pkt.dst_ip0 != pkt.dst_ip and
                pkt.dst_ip in self.ip_addrs.get(pkt.ipver, ())):
            pid, comm = producer
            self.log_egress_event(
                'DIVERT_FAKE_PROBE', original_ip=pkt.dst_ip0,
                original_port=pkt.dport0, dst=pkt.dst_ip0,
                dport=pkt.dport0, src=pkt.src_ip0, sport=pkt.sport0,
                proto=pkt.proto,
                pid=(pid if pid is not None else 'unknown'),
                process=(str(comm).replace(' ', '_') if comm else 'unknown'),
                creation=(creation if creation is not None else 'unknown'),
                probe_nonce=nonce, epoch=int(time.time()))

    def _handle_policy_packet(self, wdpkt):
        raw = wdpkt.raw.tobytes()
        if not raw:
            self.log_egress_event('DROP_EXTERNAL', reason='empty_packet')
            return
        version = (raw[0] & 0xf0) >> 4
        ipv6_verdict = self.classify_ipv6_preparse(
            raw, bool(getattr(wdpkt, 'is_loopback', False)))
        if ipv6_verdict is not None:
            if ipv6_verdict == Verdict.REINJECT_LOCAL:
                self._send_windivert_packet(
                    wdpkt, 'IPv6 loopback reinjection')
            else:
                self.log_egress_event('DROP_EXTERNAL',
                                      reason='external_ipv6')
            return
        if version != 4:
            self.log_egress_event('DROP_EXTERNAL', reason='unknown_ip_version')
            return
        if getattr(self, 'process_redirect_engine', None) is not None:
            rule = self.egress_policy.process_redirect_rule
            if classify_process_redirect_ipv4_fragment(
                    raw, bool(getattr(wdpkt, 'is_outbound', False)),
                    rule.original_ipv4, rule.target_ipv4,
                    self._process_redirect_route_guard.frozen_local_ipv4):
                self.log_egress_event(
                    'PROCESS_REDIRECT_DENY',
                    reason='process_redirect_fragment')
                return
        fragment = self.classify_reviewed_ipv4_fragment(
            raw, self._reviewed_target_protocols)
        if fragment:
            protocol, target_ipv4 = fragment
            self.log_egress_event(
                'DROP_EXTERNAL', reason='reviewed_ip_fragment',
                proto=protocol, ip=target_ipv4)
            return

        new_mapping_generation = None
        try:
            pkt = WindowsPacketCtx('egress_control', wdpkt)
            try:
                pkt._capture_direction = (
                    'outbound' if getattr(pkt, 'is_outbound', False) else 'inbound')
            except AttributeError:
                pass
            self._timed_write_pcap(pkt)
            original = (pkt.proto, pkt.src_ip0, pkt.sport0,
                        pkt.dst_ip0, pkt.dport0)
            self._log_a_teardown_seen(pkt)

            if not pkt.is_outbound:
                if getattr(self, 'process_redirect_engine', None) is not None:
                    if self._apply_process_redirect(pkt):
                        return
                self.log_egress_event(
                    'DROP_EXTERNAL', reason='unexpected_policy_inbound')
                return

            if pkt.proto:
                permit = self.egress_policy.match_control_flow(*original)
                if permit:
                    verdict = self.finalize_egress_verdict(
                        pkt, permit=permit)
                    if verdict == Verdict.ALLOW_INTERNAL_UPSTREAM:
                        self.log_egress_event(
                            'ALLOW_INTERNAL_UPSTREAM', kind=permit.kind,
                            ip=pkt.dst_ip0, port=pkt.dport0,
                            sport=pkt.sport0)
                        self._send_packet(pkt)
                    return

            if self._matches_takeover_sink_route(pkt):
                verdict = self.finalize_egress_verdict(pkt)
                if verdict != Verdict.ALLOW_TAKEOVER_SINK:
                    self.log_egress_event(
                        'DROP_EXTERNAL', reason='takeover_revalidation_failed',
                        ip=pkt.dst_ip0, proto=pkt.proto,
                        dport=pkt.dport0)
                    return
                self.log_egress_event(
                    'ALLOW_TAKEOVER_SINK', ip=pkt.dst_ip0,
                    proto=pkt.proto, sport=pkt.sport0,
                    dport=pkt.dport0)
                self._send_packet(pkt)
                return

            mapping = self.apply_domain_relay_return_fixup(pkt, original)
            if mapping:
                verdict = self.finalize_egress_verdict(
                    pkt, relay_return_fixed=True)
                if verdict != Verdict.REINJECT_LOCAL:
                    self.log_egress_event(
                        'DROP_EXTERNAL', reason='stale_relay_return',
                        original_ip=pkt.dst_ip0,
                        original_port=pkt.dport0)
                    self.egress_policy.close_relay_mapping(
                        mapping.generation)
                    return
                self._timed_write_pcap(pkt)
                if not self._send_packet(pkt):
                    self.egress_policy.close_relay_mapping(
                        mapping.generation)
                return

            if (getattr(self, 'process_redirect_engine', None) is not None and
                    self._apply_process_redirect(pkt)):
                return

            redirected = False
            if pkt.proto:
                mapping = self.apply_domain_relay_forward_redirect(
                    pkt, original)
                if mapping:
                    redirected = True
                elif self._is_new_tcp_syn(pkt):
                    try:
                        mapping, lease = self.redirect_domain_tls_syn(pkt)
                    except RelayMappingQuotaExceeded as exc:
                        # A full reservation table is an expected deny, not
                        # an internal failure. Do not fall through to another
                        # route or reinterpret unrelated RuntimeErrors.
                        self.log_egress_event(
                            'DROP_EXTERNAL', reason='relay_mapping_pending_quota',
                            quota_scope=exc.scope, src=pkt.src_ip0,
                            sport=pkt.sport0, original_ip=pkt.dst_ip0,
                            original_port=pkt.dport0)
                        return
                    if mapping:
                        new_mapping_generation = mapping.generation
                        redirected = True
                        self.log_egress_event(
                            'REDIRECT_TLS_RELAY', domain=lease.domain,
                            original_ip=pkt.dst_ip0,
                            relay_port=self.egress_policy.relay_port)

            if not redirected and pkt.proto:
                reviewed_packet = self._reviewed_packet_tuple(pkt)
                reviewed_rule = self.egress_policy.match_reviewed_ip(
                    reviewed_packet)
                if reviewed_rule:
                    verdict = self.finalize_egress_verdict(
                        pkt, reviewed_rule=reviewed_rule)
                    if verdict != Verdict.ALLOW_REVIEWED_IP:
                        self.log_egress_event(
                            'DROP_EXTERNAL',
                            reason='reviewed_ip_revalidation_failed',
                            ip=pkt.dst_ip0, proto=pkt.proto,
                            dport=pkt.dport0)
                        return
                    if self._send_packet(pkt):
                        self._record_reviewed_ip_allow(
                            pkt, reviewed_packet, reviewed_rule)
                    return

            handled_by_base = False
            if (not redirected and
                    (self.egress_policy.non_allowed_action == 'divert' or
                     self._is_external_dns_query(pkt) or
                     self._is_local_dns_sink_reply(pkt))):
                if self._is_midstream_tcp_flow(pkt):
                    # Startup-race flow established before capture: the
                    # divert path rewrites its destination mid-stream and
                    # breaks the connection.  Pass it through untouched.
                    # Emit the same tuple fields as PROCESS_FLOW so the
                    # traffic oracle can bind the bypassed flow's policy.
                    pid, comm = self.get_pid_comm(pkt)
                    self.log_egress_event(
                        'ESTABLISHED_BYPASS',
                        disposition='ESTABLISHED_BYPASS',
                        original_ip=pkt.dst_ip0, original_port=pkt.dport0,
                        proto=pkt.proto, dst=pkt.dst_ip0, dport=pkt.dport0,
                        src=pkt.src_ip0, sport=pkt.sport0,
                        pid=(pid if pid is not None else 'unknown'),
                        process=(str(comm).replace(' ', '_') if comm else 'unknown'))
                    # The handler-entry capture already wrote this packet;
                    # the bypass passes it through unmodified, and writing it
                    # again would record a duplicate initial observation for
                    # one logical packet (discovery100-51 sst-038).
                    self._send_packet(pkt)
                    return
                cb3, cb4 = self._callbacks()
                if (pkt.proto == 'TCP' and
                        (pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0)
                        in self._observed_nat_forward):
                    # This packet is already on the translated local leg.
                    # Re-running forward NAT would delete the original
                    # endpoint's mapping as "stale", so the later listener
                    # reply would lose its source fixup.
                    cb4 = [cb for cb in cb4 if cb not in (
                        self.maybe_redir_port, self.maybe_redir_ip)]
                self.handle_pkt(pkt, cb3, cb4,
                                raw_already_captured=True)
                handled_by_base = True

            verdict = self.finalize_egress_verdict(
                pkt, relay_redirected=redirected)
            if verdict == Verdict.DROP_EXTERNAL:
                self.log_egress_event(
                    'DROP_EXTERNAL', reason='no_authorized_route',
                    original_ip=pkt.dst_ip0, original_port=pkt.dport0)
                if mapping:
                    self.egress_policy.close_relay_mapping(
                        mapping.generation)
                return
            if pkt.mangled and not handled_by_base:
                self._timed_write_pcap(pkt)
            probe_nonce = (_probe_nonce_from_packet(pkt)
                           if verdict == Verdict.DIVERT_FAKE else None)
            sent = self._send_packet(pkt)
            if sent and verdict == Verdict.DIVERT_FAKE:
                if probe_nonce:
                    pid, comm = self.get_pid_comm(pkt)
                    creation = _process_creation_ticks(pid)
                    self.log_egress_event(
                        'DIVERT_FAKE_PROBE', original_ip=pkt.dst_ip0,
                        original_port=pkt.dport0, dst=pkt.dst_ip0,
                        dport=pkt.dport0, src=pkt.src_ip0,
                        sport=pkt.sport0,
                        proto=str(pkt.proto or 'unknown').upper(),
                        pid=(pid if pid is not None else 'unknown'),
                        process=(str(comm).replace(' ', '_') if comm else
                                 'unknown'),
                        creation=(creation if creation is not None else
                                  'unknown'),
                        probe_nonce=probe_nonce,
                        epoch=int(time.time()))
                else:
                    self.log_egress_event(
                        'DIVERT_FAKE', original_ip=pkt.dst_ip0,
                        original_port=pkt.dport0)
            if sent and handled_by_base:
                self._remember_observed_nat_syn(pkt)
            if not sent and mapping:
                self.egress_policy.close_relay_mapping(mapping.generation)
        except PcapWriteError:
            if new_mapping_generation:
                self.egress_policy.close_relay_mapping(
                    new_mapping_generation)
            raise
        except Exception as exc:
            if new_mapping_generation:
                self.egress_policy.close_relay_mapping(
                    new_mapping_generation)
            self.log_egress_event('DROP_EXTERNAL', reason='policy_exception',
                                  error=type(exc).__name__)
            self.logger.exception('EgressControl packet failed closed')

    def _is_new_tcp_syn(self, pkt):
        is_syn = bool(pkt.proto == 'TCP' and
                    (pkt.hdr.data.flags & dpkt.tcp.TH_SYN) and
                     not (pkt.hdr.data.flags & dpkt.tcp.TH_ACK))
        if is_syn:
            key = (pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0)
            # A new connection may reuse a tuple previously classified as
            # startup midstream, or one with a completed NAT relationship.
            # The current SYN owns the new generation of that exact tuple.
            owner = self._observed_nat_owners.get(key)
            if owner is not None:
                self._forget_observed_nat(owner)
            self._forget_observed_nat(key)
            self._midstream_bypass_flows.discard(key)
            self._syn_observed_flows.add(key)
        return is_syn

    def _forget_observed_nat(self, original):
        keys = self._observed_nat_tuples.pop(original, ())
        if keys:
            self._syn_observed_flows.discard(original)
        for key in keys:
            if self._observed_nat_owners.get(key) == original:
                del self._observed_nat_owners[key]
                self._syn_observed_flows.discard(key)
                self._observed_nat_forward.discard(key)

    def _remember_observed_nat_syn(self, pkt):
        if (pkt.proto != 'TCP' or
                not (pkt.hdr.data.flags & dpkt.tcp.TH_SYN) or
                (pkt.hdr.data.flags & dpkt.tcp.TH_ACK)):
            return
        original = (pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0)
        translated = (pkt.src_ip, pkt.sport, pkt.dst_ip, pkt.dport)
        if translated == original:
            return
        reverse = (translated[2], translated[3],
                   translated[0], translated[1])
        keys = {translated, reverse}
        for key in keys:
            owner = self._observed_nat_owners.get(key)
            if owner is not None and owner != original:
                self._forget_observed_nat(owner)
        self._observed_nat_tuples[original] = keys
        for key in keys:
            self._observed_nat_owners[key] = original
        self._observed_nat_forward.add(translated)
        self._syn_observed_flows.update(keys)
        self._midstream_bypass_flows.difference_update(keys)

    def _is_midstream_tcp_flow(self, pkt):
        """True when this TCP packet belongs to a flow whose SYN we never saw.

        Established flows predate the WinDivert session's first capture; the
        egress-control divert path must pass them through untouched instead of
        rewriting the destination mid-stream.  Keyed by the original tuple so
        that the flow is tracked once and every subsequent packet matches.

        Any SYN-bearing packet (SYN or SYN-ACK) is connection establishment,
        not mid-stream data: bypassing a local listener's SYN-ACK skips the
        source-IP fixup that redirected connections need to complete their
        handshake (deny direct-IP targets never established — discovery100-26
        sst-089: DIVERT_FAKE redirect succeeded, but the probe's TCP stack
        rejected the SYN-ACK because it arrived from the local listener IP
        instead of the original destination).
        """
        if pkt.proto != 'TCP':
            return False
        flags = pkt.hdr.data.flags
        if flags & dpkt.tcp.TH_SYN:
            return False
        key = (pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0)
        if key in self._syn_observed_flows:
            return False
        if key in self._midstream_bypass_flows:
            return True
        # First non-SYN packet for a flow with no SYN on record: the flow
        # was established before this diverter started capturing.
        self._midstream_bypass_flows.add(key)
        return True

    @staticmethod
    def _process_redirect_packet_tuple(pkt):
        flags = 0
        if pkt.proto == 'TCP':
            flags = int(pkt.hdr.data.flags)
        raw = getattr(pkt, 'raw', b'')
        packet_size = len(raw) if isinstance(raw, (bytes, bytearray)) else 0
        return PacketTuple(
            direction=('outbound' if pkt.is_outbound else 'inbound'),
            ipv4_version=int(pkt.ipver or 0), fragmented=False,
            protocol=str(pkt.proto or ''), tcp_flags=flags,
            source_ipv4=str(pkt.src_ip0), source_port=int(pkt.sport0 or 0),
            target_ipv4=str(pkt.dst_ip0), target_port=int(pkt.dport0 or 0),
            interface_index=int(pkt.interface_index),
            subinterface_index=int(pkt.subinterface_index),
            packet_size=packet_size)

    def _log_owner_query_latency(self, method, elapsed_ms):
        """Sink for InstrumentedProcessIdentityApi slow-query reports."""
        try:
            self.log_egress_event(
                'OWNER_QUERY_LATENCY', method=method, ms=int(elapsed_ms),
                epoch_ms=int(time.time() * 1000))
        except Exception:
            pass

    def _is_a_outbound_teardown(self, pkt):
        """True for outbound TCP FIN/RST to the reviewed original address A.

        Decisive v22 probe: logs at receive-time and at decision-time let us
        tell whether a leaked teardown packet was seen by this diverter (so the
        leak is a decision/path bug here) or never captured by WinDivert.
        """
        try:
            rule = self.egress_policy.process_redirect_rule
            return bool(
                pkt.is_outbound and pkt.proto == 'TCP'
                and pkt.dst_ip0 == rule.original_ipv4
                and int(pkt.hdr.data.flags) & 0x05)
        except Exception:
            return False

    def _log_a_teardown_seen(self, pkt):
        if self._is_a_outbound_teardown(pkt):
            try:
                self.log_egress_event(
                    'PROCESS_REDIRECT_A_TEARDOWN', sport=pkt.sport0,
                    flags=int(pkt.hdr.data.flags),
                    epoch_ms=int(time.time() * 1000))
            except Exception:
                pass

    def _hp_accumulate(self, key, ms):
        stats = getattr(self, '_hp_stats', None)
        if stats is None:
            return
        bucket = stats[key]
        bucket[0] += ms
        bucket[1] += 1
        if ms > bucket[2]:
            bucket[2] = ms

    def _hp_flush(self):
        stats = getattr(self, '_hp_stats', None)
        if stats is None:
            return
        fields = {}
        for key in ('cycle', 'pcap', 'send'):
            total, count, max_ms = stats[key]
            avg = (total / count) if count else 0.0
            fields[key + '_count'] = count
            fields[key + '_avg_ms'] = round(avg, 3)
            fields[key + '_max_ms'] = round(max_ms, 3)
            stats[key][0] = 0.0
            stats[key][1] = 0
            stats[key][2] = 0.0
        owner_api = getattr(self, '_instrumented_owner_api', None)
        if owner_api is not None:
            try:
                o_count, o_avg, o_max = owner_api.drain_latency_stats()
                fields['owner_count'] = o_count
                fields['owner_avg_ms'] = round(o_avg, 3)
                fields['owner_max_ms'] = round(o_max, 3)
            except Exception:
                pass
        try:
            self.log_egress_event('PROCESS_REDIRECT_HOTPATH_STATS', **fields)
        except Exception:
            pass

    def _timed_write_pcap(self, pkt):
        """write_pcap is per-packet disk I/O on the receiver thread; time it
        so a stall here can be attributed as the WinDivert queue-overflow
        cause. Delegates verbatim; instrumentation never blocks the path."""
        pcap_start = time.monotonic()
        try:
            return self.write_pcap(pkt)
        finally:
            try:
                elapsed_ms = (time.monotonic() - pcap_start) * 1000.0
                self._hp_accumulate('pcap', elapsed_ms)
                if elapsed_ms > 250.0:
                    self.log_egress_event(
                        'PCAP_WRITE_LATENCY', ms=int(elapsed_ms),
                        epoch_ms=int(time.time() * 1000))
            except Exception:
                pass

    def _apply_process_redirect(self, pkt):
        """Apply one engine decision; return True when the packet is final."""
        prepared = self.process_redirect_engine.prepare(
            self._process_redirect_packet_tuple(pkt))
        decision = prepared.decision
        if self._is_a_outbound_teardown(pkt):
            try:
                self.log_egress_event(
                    'PROCESS_REDIRECT_A_DECISION', sport=pkt.sport0,
                    flags=int(pkt.hdr.data.flags),
                    action=decision.action.value, reason=decision.reason,
                    epoch_ms=int(time.time() * 1000))
            except Exception:
                pass
        if decision.action == ProcessRedirectAction.NOT_APPLICABLE:
            return False
        if decision.action == ProcessRedirectAction.PASS_UNCHANGED:
            if pkt.is_outbound:
                return False
            sent = self._send_packet(pkt)
            if not sent:
                self.log_egress_event(
                    'PROCESS_REDIRECT_B_COMPATIBILITY_DENY',
                    reason='inject_call_failed')
            return True
        if decision.action == ProcessRedirectAction.DROP:
            self.log_egress_event(
                'PROCESS_REDIRECT_DENY', reason=decision.reason,
                original_ip=pkt.dst_ip0, original_port=pkt.dport0)
            return True

        token = prepared.token
        try:
            if decision.action == ProcessRedirectAction.REWRITE_OUTBOUND:
                pkt.dst_ip = decision.rewrite_target_ipv4
                pkt.dport = decision.rewrite_target_port
            elif decision.action == ProcessRedirectAction.REWRITE_INBOUND:
                pkt.src_ip = decision.rewrite_source_ipv4
                pkt.sport = decision.rewrite_source_port
            else:
                raise RuntimeError('unknown process redirect action')
            self._timed_write_pcap(pkt)
            sent = self._send_packet(pkt)
        except BaseException as exc:
            self.process_redirect_engine.abort(
                token, reason=type(exc).__name__)
            raise

        try:
            self.process_redirect_engine.commit(token, sent)
        except Exception as exc:
            self.process_redirect_engine.suspend('commit_failed')
            self.log_egress_event(
                'PROCESS_REDIRECT_COMMIT_FAILED',
                error=type(exc).__name__, generation=decision.generation)
            return True

        if decision.reason == 'new_mapping' and sent:
            self.log_egress_event(
                'PROCESS_REDIRECT_MAPPING_CREATED',
                generation=decision.generation,
                protocol='TCP', original_ipv4=pkt.dst_ip0,
                original_port=pkt.dport0,
                target_ipv4=decision.rewrite_target_ipv4,
                target_port=decision.rewrite_target_port,
                source_ipv4=pkt.src_ip0, source_port=pkt.sport0,
                pid=decision.pid,
                process_creation_time=decision.process_creation_time,
                process_file_id=decision.process_file_id,
                process_image_sha256=(
                    self.egress_policy.process_redirect_rule.image_sha256),
                interface_index=pkt.interface_index,
                subinterface_index=pkt.subinterface_index)
        if not sent or decision.reason == 'new_mapping':
            self.log_egress_event(
                ('PROCESS_REDIRECT_INJECT_CALL_SUCCEEDED' if sent else
                 'PROCESS_REDIRECT_INJECT_CALL_FAILED'),
                action=decision.action.value,
                generation=decision.generation)
        return True

    def _flush_process_redirect_audit(self, force=False):
        engine = getattr(self, 'process_redirect_engine', None)
        if engine is None:
            return
        summary = engine.drain_audit_summary(force=force)
        if summary is not None:
            self.log_egress_event(
                'PROCESS_REDIRECT_AUDIT_SUMMARY', **summary)

    @staticmethod
    def classify_ipv6_preparse(raw, is_loopback):
        if raw and ((raw[0] & 0xf0) >> 4) == 6:
            return (Verdict.REINJECT_LOCAL if is_loopback else
                    Verdict.DROP_EXTERNAL)
        return None

    @staticmethod
    def classify_reviewed_ipv4_fragment(raw, target_protocols):
        if not raw or len(raw) < 20 or ((raw[0] & 0xf0) >> 4) != 4:
            return None
        header_length = (raw[0] & 0x0f) * 4
        if header_length < 20 or len(raw) < header_length:
            return None
        protocol = {6: 'TCP', 17: 'UDP'}.get(raw[9])
        if not protocol:
            return None
        target_ipv4 = socket.inet_ntoa(raw[16:20])
        fragment_bits = struct.unpack('!H', raw[6:8])[0]
        if (fragment_bits & 0x3fff and
                (protocol, target_ipv4) in target_protocols):
            return protocol, target_ipv4
        return None

    @staticmethod
    def _reviewed_packet_tuple(pkt):
        return ReviewedPacketTuple(
            protocol=pkt.proto,
            source_ipv4=pkt.src_ip,
            source_port=pkt.sport,
            target_ipv4=pkt.dst_ip,
            target_port=pkt.dport,
            interface_index=getattr(pkt, 'interface_index', -1),
            subinterface_index=getattr(pkt, 'subinterface_index', -1),
            outbound=bool(getattr(pkt, 'is_outbound', False)))

    def _record_reviewed_ip_allow(self, pkt, packet, rule):
        try:
            first, pressure, entries = self._reviewed_ip_audit.observe(
                rule, packet)
            if first:
                pid = None
                process = None
                try:
                    pid, process = self.get_pid_comm(pkt)
                except Exception:
                    pid = None
                    process = None
                self.log_egress_event(
                    'ALLOW_REVIEWED_IP_FIRST_FLOW',
                    rule_id=rule.rule_id, src=packet.source_ipv4,
                    sport=packet.source_port, ip=packet.target_ipv4,
                    proto=packet.protocol, dport=packet.target_port,
                    port_scope=rule.port_scope,
                    interface_index=packet.interface_index,
                    subinterface_index=packet.subinterface_index,
                    pid=pid if pid is not None else 'unknown',
                    process=(str(process).replace(' ', '_')
                             if process else 'unknown'))
            if pressure:
                self.log_egress_event(
                    'IP_ALLOW_AUDIT_PRESSURE', entries=entries,
                    evictions=1)
            self._flush_reviewed_ip_audit()
        except Exception:
            self.logger.exception(
                'Reviewed IPv4 observability failed without changing verdict')

    def _flush_reviewed_ip_audit(self, force=False):
        for rule_id, packets, flows, evictions in (
                self._reviewed_ip_audit.summaries(force=force)):
            self.log_egress_event(
                'IP_ALLOW_AUDIT_SUMMARY', rule_id=rule_id,
                allowed_packets=packets, observed_flows=flows,
                evictions=evictions)

    def apply_domain_relay_return_fixup(self, pkt, original):
        if not pkt.proto:
            return None
        mapping = self.egress_policy.match_relay_reverse(*original)
        if mapping:
            pkt.src_ip = mapping.server_ip
            pkt.sport = mapping.server_port
        return mapping

    def apply_domain_relay_forward_redirect(self, pkt, original):
        if not pkt.proto:
            return None
        mapping = self.egress_policy.match_relay_forward(*original)
        if mapping:
            pkt.dst_ip = mapping.relay_ip
            pkt.dport = mapping.relay_port
        return mapping

    def redirect_domain_tls_syn(self, pkt):
        lease = self.egress_policy.lease_for(pkt.dst_ip0, pkt.dport0)
        if not lease:
            return None, None
        # The relay listens on the IPv4 wildcard address. Target the exact
        # local address that originated this flow, not Diverter.external_ip:
        # on a multi-homed VM the latter may belong to another adapter and a
        # reinjected SYN can be captured and diverted a second time.
        relay_ip = pkt.src_ip0
        mapping = self.egress_policy.create_relay_mapping(
            pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0,
            relay_ip, self.egress_policy.relay_port)
        pkt.dst_ip = relay_ip
        pkt.dport = self.egress_policy.relay_port
        return mapping, lease

    FLOW_AUDIT_IDLE_SECONDS = 120.0
    FLOW_AUDIT_MAX_ENTRIES = 4096

    def _audit_flow(self, pkt, verdict):
        """Emit one PROCESS_FLOW event per outbound flow (plan v1.32 12.32.2).

        Attribution happens on the first packet of a flow only; later
        packets refresh the idle timestamp and TCP teardown evicts the
        entry. Owner resolution is best-effort: any failure degrades to
        pid/process=unknown and repeated failures suspend auditing so the
        packet path is never disturbed.
        """
        try:
            audit = getattr(self, '_flow_audit', None)
            if (audit is None or self._flow_audit_suspended or
                    not pkt.is_outbound or not pkt.proto):
                return
            now = time.monotonic()
            key = (pkt.proto, str(pkt.src_ip0), pkt.sport0,
                   str(pkt.dst_ip0), pkt.dport0)
            if pkt.proto == 'TCP':
                try:
                    teardown = bool(int(pkt.hdr.data.flags) & 0x05)
                except Exception:
                    teardown = False
                if teardown:
                    audit.pop(key, None)
                    return
            entry = audit.get(key)
            if entry is not None:
                entry[0] = now
                return
            if now - getattr(self, '_flow_audit_last_cleanup', 0.0) >= 60.0:
                self._flow_audit_last_cleanup = now
                for stale in [k for k, v in audit.items()
                              if now - v[0] > self.FLOW_AUDIT_IDLE_SECONDS]:
                    del audit[stale]
            if len(audit) >= self.FLOW_AUDIT_MAX_ENTRIES:
                audit.clear()
            try:
                pid, process = self.get_pid_comm(pkt)
            except Exception:
                pid, process = None, None
            if pid is None and process is None:
                # unresolved owner on a first packet: keep the flow but do
                # not retry per-packet; see degradation note above
                pass
            domain = ''
            try:
                lease = self.egress_policy.lease_for(pkt.dst_ip0, pkt.dport0)
                if lease is not None:
                    domain = lease.domain
            except Exception:
                domain = ''
            flow_id = getattr(pkt, '_capture_flow_id', None)
            registry = getattr(self, '_capture_flow_registry', None)
            if flow_id is not None and registry is not None:
                registry.update(
                    flow_id, owner=(process or 'unknown'), pid=pid,
                    process=(process or 'unknown'),
                    disposition=(verdict.value if hasattr(verdict, 'value')
                                 else str(verdict)),
                    domain=(domain or 'unknown'))
            audit[key] = [now]
            self.log_egress_event(
                'PROCESS_FLOW',
                proto=pkt.proto, src=pkt.src_ip0, sport=pkt.sport0,
                dst=pkt.dst_ip0, dport=pkt.dport0,
                disposition=(verdict.value if hasattr(verdict, 'value')
                             else str(verdict)),
                pid=(pid if pid is not None else 'unknown'),
                process=(str(process).replace(' ', '_')
                         if process else 'unknown'),
                domain=(domain or '-'))
        except Exception:
            # Observability must never break the packet path; a repeated
            # failure pattern suspends auditing entirely.
            self._flow_audit_suspended = True
            try:
                self.logger.debug('PROCESS_FLOW audit suspended', exc_info=True)
            except Exception:
                pass

    def finalize_egress_verdict(self, pkt, **kwargs):
        verdict = self._compute_egress_verdict(pkt, **kwargs)
        if getattr(self, 'egress_control_mode', False):
            self._audit_flow(pkt, verdict)
        return verdict

    def _matches_takeover_sink_route(self, pkt):
        """Match the exact sink only on the frozen on-link route identity."""
        policy = getattr(self, 'egress_policy', None)
        predicate = getattr(policy, 'matches_takeover_sink', None)
        snapshot = getattr(self, '_takeover_route_snapshot', None)
        if predicate is None or not snapshot:
            return False
        try:
            route_matches = (
                str(pkt.src_ip0) == str(snapshot['source_ipv4']) and
                int(pkt.interface_index) == int(snapshot['interface_index']))
        except (KeyError, TypeError, ValueError, AttributeError):
            return False
        return bool(route_matches and predicate(
            pkt.proto, pkt.src_ip0, pkt.sport0, pkt.dst_ip0, pkt.dport0))

    def _compute_egress_verdict(self, pkt, relay_redirected=False,
                                permit=None, relay_return_fixed=False,
                                reviewed_rule=None):
        if permit is not None:
            return Verdict.ALLOW_INTERNAL_UPSTREAM
        if self._matches_takeover_sink_route(pkt):
            return Verdict.ALLOW_TAKEOVER_SINK
        if relay_return_fixed:
            return (Verdict.REINJECT_LOCAL
                    if self.egress_policy.is_exact_local_ipv4(pkt.dst_ip)
                    else Verdict.DROP_EXTERNAL)
        if relay_redirected:
            if (pkt.proto == 'TCP' and
                    pkt.dport == self.egress_policy.relay_port and
                    self.egress_policy.is_exact_local_ipv4(pkt.dst_ip) and
                    self.listener_ports.isListener(pkt.proto, pkt.dport)):
                return Verdict.REDIRECT_TLS_RELAY
            return Verdict.DROP_EXTERNAL
        if reviewed_rule is not None:
            current = self.egress_policy.match_reviewed_ip(
                self._reviewed_packet_tuple(pkt))
            return (Verdict.ALLOW_REVIEWED_IP
                    if current and current.rule_id == reviewed_rule.rule_id
                    else Verdict.DROP_EXTERNAL)
        if self.egress_policy.is_exact_local_ipv4(pkt.dst_ip):
            if pkt.proto and self.listener_ports.isListener(pkt.proto,
                                                            pkt.dport):
                return Verdict.DIVERT_FAKE
            return Verdict.REINJECT_LOCAL
        return Verdict.DROP_EXTERNAL

    def _is_local_dns_sink_reply(self, pkt):
        """A sink DNS answer to a local client needs the base reverse NAT.

        The listener replies from its own local ``:53`` socket, but the
        client asked the *original* resolver address; without the base
        divert NAT rewriting the source back, the kernel drops the answer
        as an unsolicited datagram from the wrong address (discovery100-53
        sst-058/063: five query rounds, only the first even produced a
        REINJECT_LOCAL record and resolution never completed).
        """
        return (pkt.proto in ('UDP', 'TCP') and
                pkt.sport0 == 53 and
                self.egress_policy.is_exact_local_ipv4(pkt.dst_ip0))

    def _is_external_dns_query(self, pkt):
        """A resolver query is always sinkholed by the local DNS listener.

        Under ``ExternalNonAllowedAction: Drop`` the query would otherwise
        be silently dropped and name resolution breaks entirely: answering
        resolver queries locally is the product's core premise regardless
        of the non-allowed action (discovery100-52 sst-058: svchost
        queries to the external resolver were dropped, so every hostname
        lookup failed and the positive curl could never run).
        """
        return (pkt.proto in ('UDP', 'TCP') and
                pkt.dport == 53 and
                str(pkt.dst_ip0) == self.egress_policy.external_dns_server)

    def _send_packet(self, pkt):
        fix = getattr(pkt, 'tso_length_fix', None)
        if fix is not None:
            stats = getattr(self, '_tso_length_stats', None)
            if stats is None:
                stats = self._tso_length_stats = {'count': 0, 'last': 0.0}
            stats['count'] += 1
            now = time.monotonic()
            if now - stats['last'] >= 30.0:
                stats['last'] = now
                self.log_egress_event(
                    'TSO_LENGTH_FIX', declared=fix[0], buffer=fix[1],
                    total=stats['count'])
        send_start = time.monotonic()
        try:
            if self._send_windivert_packet(pkt.wdpkt, 'packet reinjection'):
                return True
            protocol = pkt.proto or ('ICMP' if pkt.is_icmp else 'Unknown')
            self.logger.error('ERROR: Failed to send %s %s %s packet',
                              self.pktDirectionStr(pkt),
                              self.pktInterfaceStr(pkt), protocol)
            self.logger.error('  %s', pkt.hdrToStr())
            return False
        finally:
            try:
                elapsed_ms = (time.monotonic() - send_start) * 1000.0
                self._hp_accumulate('send', elapsed_ms)
                if elapsed_ms > 250.0:
                    self.log_egress_event(
                        'WINDIVERT_SEND_LATENCY', ms=int(elapsed_ms),
                        epoch_ms=int(time.time() * 1000))
            except Exception:
                pass

    def _send_windivert_packet(self, wdpkt, description):
        self.setLastErrorNull()
        try:
            self.handle.send(wdpkt)
            return True
        except Exception as exc:
            self.logger.error('ERROR: %s failed: %s', description, exc)
            return False

    def select_source_ipv4(self, target_ip, target_port):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((str(target_ip), int(target_port)))
            source_ip = probe.getsockname()[0]
        finally:
            probe.close()
        if not self.egress_policy.is_exact_local_ipv4(source_ip):
            raise RuntimeError('route selected a non-local source address')
        return source_ip

    def log_egress_event(self, event, **fields):
        now = time.monotonic()
        signature = (event, tuple(sorted(fields.items())))
        if (event == 'DROP_EXTERNAL' or event.endswith('_DENY') or
                event == 'DNS_SERVFAIL'):
            previous = self._drop_log_state.get(signature, 0)
            if now - previous < 1:
                return
            self._drop_log_state[signature] = now
            if len(self._drop_log_state) > 1024:
                self._drop_log_state = {
                    key: stamp for key, stamp in self._drop_log_state.items()
                    if now - stamp < 60}
        if event == 'ALLOW_TAKEOVER_SINK':
            order = ('ip', 'proto', 'sport', 'dport')
            ordered = [(key, fields[key]) for key in order if key in fields]
            ordered.extend(sorted(
                (key, value) for key, value in fields.items()
                if key not in order))
        else:
            ordered = sorted(fields.items())
        suffix = ' '.join('%s=%s' % item for item in ordered)
        self.logger.info('%s%s', event, (' ' + suffix) if suffix else '')

    # Grace period between an abrupt receiver exit and the teardown cascade.
    # The injected handle loss (diverter_stop) kills the receiver while relay
    # sessions are live; tearing the policy and listeners down within
    # milliseconds makes every session terminal land inside the fault
    # action's own conservative margin pair and the action interval can no
    # longer sit inside any session (candidate13-16 sst-002: peer close 3-10ms
    # after the action against a 2x15,625,000ns bound).  The filter is already
    # gone; a short stable window before teardown only lets in-flight kernel
    # observations close.  Normal stops skip this path entirely.
    RECEIVER_LOSS_TEARDOWN_GRACE_SECONDS = 0.25

    def _watch_diverter_thread(self):
        self._diverter_exited.wait()
        if not self._stopping.is_set():
            self.logger.critical(
                'WinDivert receiver exited; closing capture and restoring network')
            time.sleep(self.RECEIVER_LOSS_TEARDOWN_GRACE_SECONDS)
            try:
                process_engine = getattr(
                    self, 'process_redirect_engine', None)
                if process_engine is not None:
                    process_engine.close('windivert_receiver_exit')
                self.egress_policy.suspend()
                for listener in reversed(self._policy_listeners):
                    try:
                        listener.stop()
                        listener._policy_stopped = True
                    except Exception:
                        self.logger.exception(
                            'Failed stopping listener after WinDivert exit')
            finally:
                try:
                    self._restore_network_settings()
                except Exception:
                    self.logger.exception(
                        'Network restoration failed after receiver exit')
                finally:
                    if self.handle:
                        self._close_windivert_handle()
                    identity_api = getattr(
                        self, '_process_identity_api', None)
                    if identity_api is not None:
                        identity_api.close()

    def _refresh_local_addresses(self):
        while not self._stopping.wait(5):
            try:
                addresses = set()
                for adapter in self.get_adapters_info():
                    addresses.update(self.get_ipaddresses(adapter))
                if self.external_ip:
                    addresses.add(self.external_ip)
                # An orderly stop may begin while this worker is already
                # between its timed wait and snapshot update.  Do not report
                # that deliberate suspension as an unsafe address change.
                if self._stopping.is_set():
                    return
                takeover_was_available = (
                    self.egress_policy.takeover_available())
                if not self.egress_policy.update_local_ipv4(addresses):
                    if self._stopping.is_set():
                        return
                    self.logger.critical(
                        'EgressControl suspended after unsafe address change')
                    return
                if (takeover_was_available and
                        not self.egress_policy.takeover_available()):
                    settings = self.egress_policy.takeover_settings()
                    self.log_egress_event(
                        'TAKEOVER_SUSPEND',
                        reason=settings['suspend_reason'] or
                        'address_snapshot_changed')
                if self.egress_policy.takeover_available():
                    try:
                        route = self._read_takeover_route_snapshot()
                        if route != self._takeover_route_snapshot:
                            raise RuntimeError(
                                'takeover route snapshot changed')
                    except Exception as exc:
                        if self.egress_policy.suspend_takeover(
                                'route_snapshot_changed'):
                            self.log_egress_event(
                                'TAKEOVER_SUSPEND',
                                reason='route_snapshot_changed',
                                error=type(exc).__name__)
                process_engine = getattr(
                    self, 'process_redirect_engine', None)
                if process_engine is not None:
                    rule = self.egress_policy.process_redirect_rule
                    if (rule.original_ipv4 in addresses or
                            rule.target_ipv4 in addresses):
                        if process_engine.suspend(
                                'process_redirect_address_became_local'):
                            self.log_egress_event(
                                'PROCESS_REDIRECT_SUSPEND',
                                reason='address_became_local')
                    elif not self._process_redirect_route_guard.refresh():
                        reason = (
                            self._process_redirect_route_guard.failure_reason or
                            'route_query_failed')
                        if process_engine.suspend(
                                reason):
                            fields = {'reason': reason}
                            error = (
                                self._process_redirect_route_guard.failure_error)
                            detail = (
                                self._process_redirect_route_guard.failure_detail)
                            if error:
                                fields['error'] = error
                            if detail:
                                fields['detail'] = detail
                            self.log_egress_event(
                                'PROCESS_REDIRECT_SUSPEND', **fields)
                    elif not process_engine.settings()['available']:
                        if process_engine.resume():
                            self.log_egress_event(
                                'PROCESS_REDIRECT_RESUME',
                                reason='full_snapshot_revalidated')
                if self.egress_policy.reviewed_ipv4_enabled:
                    try:
                        routes = self._read_reviewed_ip_route_snapshots()
                        if routes != self._reviewed_route_snapshots:
                            raise RuntimeError(
                                'reviewed IPv4 route snapshot changed')
                    except Exception as exc:
                        self.egress_policy.suspend()
                        if isinstance(
                                getattr(exc, '__cause__', None),
                                subprocess.TimeoutExpired):
                            reason = 'route_query_timeout'
                        elif isinstance(exc, RuntimeError):
                            reason = 'route_snapshot_changed'
                        else:
                            reason = 'route_query_failed'
                        self.log_egress_event(
                            'IP_ALLOW_ROUTE_SUSPEND',
                            reason=reason, error=type(exc).__name__,
                            detail=str(exc).replace(' ', '_')[:160])
                        self.logger.critical(
                            'EgressControl suspended after reviewed IPv4 '
                            'route failure')
                        return
                for domain, ip in self.egress_policy.drain_expired_leases():
                    self.log_egress_event(
                        'DNS_LEASE_EXPIRE', domain=domain, ip=ip)
                self._flush_reviewed_ip_audit()
                self._flush_process_redirect_audit()
            except Exception:
                self.logger.exception('Failed refreshing local address snapshot')
                self.egress_policy.suspend()
                self.logger.critical(
                    'EgressControl suspended after address refresh failure')
                return

    def stopCallback(self):
        self._stopping.set()
        healthy = True
        process_engine = getattr(self, 'process_redirect_engine', None)
        if process_engine is not None:
            try:
                process_engine.close('orderly_stop')
            except Exception:
                healthy = False
                self.logger.exception(
                    'Failed closing process redirect engine')
        try:
            self._flush_reviewed_ip_audit(force=True)
        except Exception:
            healthy = False
            self.logger.exception(
                'Failed flushing reviewed IPv4 audit summary during stop')
        try:
            self._flush_process_redirect_audit(force=True)
        except Exception:
            healthy = False
            self.logger.exception(
                'Failed flushing process redirect audit summary during stop')

        if self.egress_policy:
            try:
                self.egress_policy.suspend()
            except Exception:
                healthy = False
                self.logger.exception('Failed suspending egress policy')

        # Inbound capture shutdown (plan I7): close its handle and join its
        # thread BEFORE the main receiver so the paired pcap writer never
        # outlives a producer thread; the writer-gate flag mirrors the main
        # thread timeout handling below.
        if getattr(self, '_inbound_capture_handle', None) is not None:
            try:
                self._close_inbound_capture_handle()
            except Exception:
                healthy = False
                self.logger.exception(
                    'Failed closing inbound capture handle')
        capture_worker = getattr(self, 'inbound_capture_thread', None)
        if capture_worker and capture_worker is not threading.current_thread():
            capture_worker.join(5)
            if capture_worker.is_alive():
                healthy = False
                self._capture_writers_safe_to_close = False
                self.logger.critical(
                    'PCAP_DUAL_THREAD_STOP_TIMEOUT thread=inbound_capture_thread')

        # Closing WinDivert wakes a receiver blocked in recv(). Network state
        # restoration remains independent of handle and thread cleanup.
        if self.handle:
            try:
                self._close_windivert_handle()
            except Exception:
                healthy = False
                self.logger.exception('Failed closing WinDivert handle')

        for name in ('diverter_thread', 'address_refresh_thread',
                     'watchdog_thread'):
            worker = getattr(self, name, None)
            if worker and worker is not threading.current_thread():
                worker.join(5)
                if worker.is_alive():
                    healthy = False
                    self._capture_writers_safe_to_close = False
                    self.logger.critical(
                        'PCAP_DUAL_THREAD_STOP_TIMEOUT thread=%s', name)

        try:
            self._restore_network_settings()
        except Exception:
            healthy = False
            self.logger.exception('Network restoration failed during stop')

        if self.egress_policy:
            try:
                self.egress_policy.close()
            except Exception:
                healthy = False
                self.logger.exception('Failed closing egress policy')
        identity_api = getattr(self, '_process_identity_api', None)
        if identity_api is not None:
            try:
                identity_api.close()
            except Exception:
                healthy = False
                self.logger.exception(
                    'Failed closing reviewed process image handle')
        return healthy

    def _restore_network_settings(self):
        with self._network_restore_lock:
            if self._network_restored:
                return
            self._network_restored = True
        # Restore DHCP adapter settings
        for interface_name in self.adapters_dhcp_restore:

            cmd_set_dhcp = ('netsh interface ip set address name="%s" dhcp' %
                            interface_name)

            # Restore DHCP on interface
            try:
                subprocess.check_call(cmd_set_dhcp, shell=True,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as e:
                self.logger.error('Failed to restore DHCP on interface %s.' %
                                  interface_name)
            else:
                self.logger.info('Restored DHCP on interface %s' %
                                 interface_name)

        # Restore DHCP adapter settings
        for interface_name in self.adapters_dns_restore:

            cmd_del_dns = ('netsh interface ip delete dns name="%s" all' %
                           interface_name)
            cmd_set_dns_dhcp = ('netsh interface ip set dns "%s" dhcp' %
                                interface_name)

            # Restore DNS on interface
            try:
                subprocess.check_call(cmd_del_dns, shell=True,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
                subprocess.check_call(cmd_set_dns_dhcp, shell=True,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as e:
                self.logger.error("Failed to restore DNS on interface %s." %
                                  interface_name)
            else:
                self.logger.info("Restored DNS on interface %s" %
                                 interface_name)

        # Restore DNS server
        if self._dns_modified:
            self.restore_dns_server()
            self._dns_modified = False

        # Restart DNS service
        if self._dns_service_stopped:
            self.start_service_helper('Dnscache')
            self._dns_service_stopped = False

        self.flush_dns()

    def pktInterfaceStr(self, pkt):
        """WinDivert provides is_loopback which Windows Diverter uses to
        display information about the disposition of packets it is
        processing during error and other cases.
        """
        return 'loopback' if pkt.wdpkt.is_loopback else 'external'

    def pktDirectionStr(self, pkt):
        """WinDivert provides is_inbound which Windows Diverter uses to
        display information about the disposition of packets it is
        processing during error and other cases.
        """
        return 'inbound' if pkt.wdpkt.is_inbound else 'outbound'

    def redirIcmpIpUnconditionally(self, crit, pkt):
        """Redirect ICMP to loopback or external IP if necessary.

        On Windows, we can't conveniently use an iptables REDIRECT rule to get
        ICMP packets sent back home for free, so here is some code.
        """
        if (pkt.is_icmp and
                pkt.icmp_id not in self.blacklist_ids["ICMP"] and
                pkt.dst_ip not in [self.loopback_ip, self.external_ip]):
            self.logger.info('Modifying ICMP packet (type %d, code %d):' %
                             (pkt.icmp_type, pkt.icmp_code))
            self.logger.info('  from: %s' % (pkt.hdrToStr()))
            pkt.dst_ip = self.getNewDestinationIp(pkt.src_ip)
            self.logger.info('  to:   %s' % (pkt.hdrToStr()))

        return pkt


def main():

    diverter_config = {'redirectalltraffic': 'no',
                       'defaultlistener': 'DefaultListener',
                       'dumppackets': 'no'}
    listeners_config = {'DefaultListener': {'port': '1337', 'protocol': 'TCP'}}

    diverter = Diverter(diverter_config, listeners_config)
    diverter.start()

    ###########################################################################
    # Run processing
    import time

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        diverter.stop()

    ###########################################################################
    # Run tests
    # TODO

if __name__ == '__main__':
    main()
