# Copyright 2026 Google LLC
"""Bounded nonce receipts from the existing successful packet-writer callback.

These are live packet observations, not finished PCAPs or a second capture.
Only a fixed benign marker opens a short-lived, bounded TCP flow observation.
The original paired PCAP and its seal remain authoritative after producer stop.
"""
import base64
import hashlib
import os
import re
import struct
import time
import uuid

MARKER = b'MALTRACE-C2-'
TOKEN = re.compile(rb'MALTRACE-C2-([0-9a-f]{32})(?=$|[^0-9A-Za-z])')


def native_recorder():
    if os.name != 'nt':
        return None
    from fakenet.mcp.service_stop import process_identity
    return Recorder(process_identity())


def _tcp(raw):
    if len(raw) < 40 or raw[0] >> 4 != 4:
        return None
    ihl = (raw[0] & 15) * 4
    if (ihl < 20 or ihl + 20 > len(raw) or raw[9] != 6
            or struct.unpack_from('!H', raw, 2)[0] != len(raw)
            or struct.unpack_from('!H', raw, 6)[0] & 0x3fff):
        return None
    size = (raw[ihl + 12] >> 4) * 4
    if size < 20 or ihl + size >= len(raw):
        return None
    ports = struct.unpack_from('!HH', raw, ihl)
    key = tuple(sorted(((raw[12:16], ports[0]), (raw[16:20], ports[1]))))
    return key, raw[ihl + size:]


class Recorder:
    def __init__(self, producer, clock=time.monotonic, max_flows=16,
                 max_packets=64, max_bytes=131072, window_seconds=30):
        if (set(producer) != {'pid', 'creation_time'} or type(producer['pid']) is not int
                or not 0 < producer['pid'] <= 0xffffffff or not isinstance(producer['creation_time'], str)
                or not producer['creation_time'].isascii() or not producer['creation_time'].isdecimal()
                or not 1 <= len(producer['creation_time']) <= 20 or not 0 < int(producer['creation_time']) <= 0xffffffffffffffff):
            raise ValueError('native probe producer identity required')
        if (not 1 <= max_flows <= 16 or not 1 <= max_packets <= 64
                or not 1 <= max_bytes <= 131072 or not 0 < window_seconds <= 30):
            raise ValueError('bounded probe observation required')
        self.producer = dict(producer)
        self.clock, self.window = clock, window_seconds
        self.max_flows, self.max_packets, self.max_bytes = max_flows, max_packets, max_bytes
        self.flows = {}

    def observe(self, raw, observation, capture_id, pair_basename):
        raw = bytes(raw)
        if not self.flows and MARKER not in raw:
            return None
        now = self.clock()
        self.flows = {k:v for k,v in self.flows.items() if now < v['deadline']}
        parsed = _tcp(raw)
        if parsed is None or len(raw) > 65535:
            return None
        key, payload = parsed
        nonces = set(TOKEN.findall(payload))
        if len(nonces) > 1:
            return None
        if nonces:
            nonce = next(iter(nonces)).decode('ascii')
            if key in self.flows and self.flows[key]['nonce'] != nonce:
                return None
            if key not in self.flows:
                if len(self.flows) >= self.max_flows:
                    return None
                self.flows[key] = dict(nonce=nonce, deadline=now+self.window, packets=0, size=0)
        flow = self.flows.get(key)
        if flow is None or flow['packets'] >= self.max_packets or flow['size'] + len(raw) > self.max_bytes:
            return None
        if (observation.get('length') != len(raw)
                or observation.get('sha256') != hashlib.sha256(raw).hexdigest()):
            raise ValueError('probe packet observation identity mismatch')
        if str(uuid.UUID(capture_id)) != capture_id or not pair_basename or any(x in pair_basename for x in ('/', '\\')):
            raise ValueError('probe capture identity mismatch')
        flow['packets'] += 1
        flow['size'] += len(raw)
        return dict(schema='fakenet.c2-packet-probe.v1', nonce=flow['nonce'],
            producer=dict(self.producer), capture_id=capture_id, pair_basename=pair_basename,
            observation=dict(observation), packet_b64=base64.b64encode(raw).decode('ascii'))
