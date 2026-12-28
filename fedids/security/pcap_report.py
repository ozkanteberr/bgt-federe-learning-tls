"""Summarise a SuperLink capture: bytes on the wire, TLS handshake facts and leaked plaintext."""

import argparse
import ipaddress
import json
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

LINKTYPE_HEADER_LENGTHS = {1: 14, 113: 16, 276: 20}
LINKTYPE_PROTOCOL_OFFSETS = {1: 12, 113: 14, 276: 0}
IPV4, IPV6, TCP = 0x0800, 0x86DD, 6
TLS_CONTENT_TYPES = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}
TLS_VERSIONS = {0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
}
FLEET_CALL = re.compile(rb"POST (/v1/fleet/[a-z-]+) HTTP")
PLAINTEXT_MARKERS = [
    b"POST /v1/fleet/",
    b"application/protobuf",
    b"flwr-public-key",
    b"partition-id",
    b"num-examples",
    b"train-loss",
    b"learning-rate",
]


def read_packets(path: Path):
    data = path.read_bytes()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    offset = 24
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        yield linktype, data[offset:offset + captured]
        offset += captured


def tcp_segment(linktype: int, frame: bytes):
    header = LINKTYPE_HEADER_LENGTHS[linktype]
    protocol_at = LINKTYPE_PROTOCOL_OFFSETS[linktype]
    protocol = struct.unpack(">H", frame[protocol_at:protocol_at + 2])[0]
    packet = frame[header:]
    if protocol == IPV4 and packet[9] == TCP:
        ip_length = (packet[0] & 0x0F) * 4
        src, dst = packet[12:16], packet[16:20]
        total = struct.unpack(">H", packet[2:4])[0]
        segment = packet[ip_length:total]
    elif protocol == IPV6 and packet[6] == TCP:
        src, dst = packet[8:24], packet[24:40]
        segment = packet[40:]
    else:
        return None
    src_port, dst_port, seq = struct.unpack(">HHI", segment[:8])
    payload = segment[(segment[12] >> 4) * 4:]
    return (src, src_port, dst, dst_port), seq, payload


def reassemble(path: Path, server_port: int):
    segments = defaultdict(dict)
    directions = {direction: Counter() for direction in ("to_server", "from_server")}
    peers = defaultdict(Counter)
    for linktype, frame in read_packets(path):
        parsed = tcp_segment(linktype, frame)
        if parsed is None:
            continue
        flow, seq, payload = parsed
        if server_port not in (flow[1], flow[3]):
            continue
        way = "to_server" if flow[3] == server_port else "from_server"
        direction, peer = directions[way], peers[peer_group(flow[0] if way == "to_server" else flow[2])]
        peer.update({"tcp_packets": 1, "wire_bytes": len(frame), f"{way}_wire_bytes": len(frame)})
        direction["packets"] += 1
        direction["wire_bytes"] += len(frame)
        direction["payload_bytes"] += len(payload)
        if payload:
            segments[flow].setdefault(seq, payload)
    streams = {
        flow: b"".join(chunks[seq] for seq in sorted(chunks))
        for flow, chunks in segments.items()
    }
    return streams, {direction: dict(counts) for direction, counts in directions.items()}, peers


def endpoint(address: bytes, port: int) -> str:
    return f"{ipaddress.ip_address(address)}:{port}"


def peer_group(address: bytes) -> str:
    """Who talks to the SuperLink: only `clients` is client-server traffic.

    The capture runs inside the SuperLink container, so it also sees the ServerApp process of that container (loopback)
    and the flwr CLI of the host, which arrives from the gateway of the Docker bridge (its first address).
    """
    ip = ipaddress.ip_address(address)
    if ip.is_loopback:
        return "superlink_internal"
    return "host_cli" if ip.version == 4 and address[-1] == 1 else "clients"


def tls_records(stream: bytes):
    offset = 0
    while offset + 5 <= len(stream) and stream[offset] in TLS_CONTENT_TYPES:
        length = struct.unpack(">H", stream[offset + 3:offset + 5])[0]
        yield stream[offset], stream[offset + 5:offset + 5 + length]
        offset += 5 + length


def hello_extensions(body: bytes, is_client: bool) -> dict[int, bytes]:
    position = 4 + 2 + 32
    position += 1 + body[position]
    if is_client:
        position += 2 + struct.unpack(">H", body[position:position + 2])[0]
        position += 1 + body[position]
    else:
        position += 3
    extensions = {}
    end = position + 2 + struct.unpack(">H", body[position:position + 2])[0]
    position += 2
    while position + 4 <= end:
        kind, length = struct.unpack(">HH", body[position:position + 4])
        extensions[kind] = body[position + 4:position + 4 + length]
        position += 4 + length
    return extensions


def server_hello_facts(body: bytes) -> dict:
    session_id_end = 4 + 2 + 32 + 1 + body[4 + 2 + 32]
    cipher = struct.unpack(">H", body[session_id_end:session_id_end + 2])[0]
    extensions = hello_extensions(body, is_client=False)
    version = struct.unpack(">H", extensions.get(0x002B, body[4:6])[:2])[0]
    return {
        "version": TLS_VERSIONS.get(version, hex(version)),
        "cipher_suite": CIPHER_SUITES.get(cipher, hex(cipher)),
    }


def client_hello_sni(body: bytes) -> str | None:
    server_name = hello_extensions(body, is_client=True).get(0x0000)
    if not server_name:
        return None
    return server_name[5:5 + struct.unpack(">H", server_name[3:5])[0]].decode("ascii")


def summarize(path: Path, server_port: int = 8000) -> dict:
    streams, directions, peers = reassemble(path, server_port)
    servers = {endpoint(*flow[2:]) for flow in streams if flow[3] == server_port}
    clients = {str(ipaddress.ip_address(flow[0])) for flow in streams if flow[3] == server_port}
    record_counts = Counter()
    handshakes = Counter()
    server_names = Counter()
    encrypted_bytes = 0
    markers = Counter()
    fleet_calls = Counter()
    for flow, stream in streams.items():
        peer = peers[peer_group(flow[0] if flow[3] == server_port else flow[2])]
        for marker in PLAINTEXT_MARKERS:
            markers[marker.decode()] += stream.count(marker)
            peer["plaintext_markers"] += stream.count(marker)
        fleet_calls.update(call.decode() for call in FLEET_CALL.findall(stream))
        for content_type, body in tls_records(stream):
            record_counts[TLS_CONTENT_TYPES[content_type]] += 1
            if content_type == 23:
                encrypted_bytes += len(body)
                peer["tls_application_records"] += 1
            elif content_type == 22 and body[:1] == b"\x02" and flow[1] == server_port:
                handshakes[tuple(server_hello_facts(body).items())] += 1
                peer["tls_handshakes"] += 1
            elif content_type == 22 and body[:1] == b"\x01":
                server_names[client_hello_sni(body)] += 1
    return {
        "capture": path.name,
        "tcp_packets": sum(d.get("packets", 0) for d in directions.values()),
        "wire_bytes": sum(d.get("wire_bytes", 0) for d in directions.values()),
        "directions": directions,
        "peers": {group: dict(counts) for group, counts in sorted(peers.items())},
        "server_endpoints": sorted(servers),
        "client_addresses": sorted(clients),
        "tcp_payload_bytes": sum(len(s) for s in streams.values()),
        "tls_records": dict(record_counts),
        "tls_application_data_bytes": encrypted_bytes,
        "tls_server_hellos": [dict(facts) | {"count": n} for facts, n in handshakes.items()],
        "tls_client_sni": {str(name): n for name, n in server_names.items()},
        "plaintext_markers": dict(markers),
        "plaintext_fleet_calls": dict(fleet_calls.most_common()),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", type=Path, nargs="+")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = [summarize(path, args.port) for path in args.captures]
    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
