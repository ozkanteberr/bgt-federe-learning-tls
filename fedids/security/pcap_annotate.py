"""Turn a SuperLink capture into an annotated pcapng: Wireshark shows the comments as packet comments.

Comments mark the TCP connection set-up, TLS ClientHello / ServerHello, the first encrypted records, and in a
plaintext capture the readable HTTP/1.1 request lines and protobuf field names. Open the result in Wireshark and
filter with `frame.comment` (Wireshark 4.x) or `pkt_comment` (3.x), or see Statistics > Capture File Properties.
"""

import argparse
import ipaddress
import json
import struct
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from fedids.security.pcap_report import (FLEET_CALL, LINKTYPE_HEADER_LENGTHS, LINKTYPE_PROTOCOL_OFFSETS, IPV4, IPV6, TCP,
                                         client_hello_sni, server_hello_facts)

SYN, ACK = 0x02, 0x10
PER_KIND = 3
PROTOBUF_FIELDS = (b"train-loss", b"num-examples", b"partition-id", b"learning-rate")


@dataclass
class Packet:
    seconds: int
    micros: int
    original_length: int
    frame: bytes
    comments: list[str] = field(default_factory=list)


def read_pcap(path: Path) -> tuple[int, list[Packet]]:
    data = path.read_bytes()
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nanos = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    packets, offset = [], 24
    while offset + 16 <= len(data):
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        packets.append(Packet(seconds, fraction // 1000 if nanos else fraction, original, data[offset:offset + captured]))
        offset += captured
    return linktype, packets


def tcp_view(linktype: int, frame: bytes):
    """(source, destination, flags, payload) of a TCP frame, or None."""
    if linktype not in LINKTYPE_HEADER_LENGTHS or len(frame) < LINKTYPE_HEADER_LENGTHS[linktype] + 20:
        return None
    protocol_at = LINKTYPE_PROTOCOL_OFFSETS[linktype]
    protocol = struct.unpack(">H", frame[protocol_at:protocol_at + 2])[0]
    packet = frame[LINKTYPE_HEADER_LENGTHS[linktype]:]
    if protocol == IPV4 and packet[9] == TCP:
        src, dst = packet[12:16], packet[16:20]
        segment = packet[(packet[0] & 0x0F) * 4:struct.unpack(">H", packet[2:4])[0]]
    elif protocol == IPV6 and packet[6] == TCP:
        src, dst, segment = packet[8:24], packet[24:40], packet[40:]
    else:
        return None
    sport, dport = struct.unpack(">HH", segment[:4])
    flags = segment[13]
    payload = segment[(segment[12] >> 4) * 4:]
    return (f"{ipaddress.ip_address(src)}:{sport}", f"{ipaddress.ip_address(dst)}:{dport}", flags, payload)


def annotate(linktype: int, packets: list[Packet], server_port: int) -> Counter:
    seen = Counter()

    def add(packet: Packet, kind: str, text: str) -> None:
        if seen[kind] < PER_KIND:
            packet.comments.append(text)
        seen[kind] += 1

    for packet in packets:
        view = tcp_view(linktype, packet.frame)
        if view is None:
            continue
        src, dst, flags, payload = view
        to_server = dst.endswith(f":{server_port}")
        if flags & SYN and not flags & ACK and to_server:
            add(packet, "syn", f"TCP SYN: {src} opens a connection to the SuperLink at {dst} (destination IP/port stay visible "
                               "even with TLS)")
        if not payload:
            continue
        if payload[0] == 22 and payload[1:2] == b"\x03" and len(payload) > 9:
            body = payload[5:5 + struct.unpack(">H", payload[3:5])[0]]
            if body[:1] == b"\x01":
                sni = client_hello_sni(body)
                add(packet, f"client_hello_{sni}", f"TLS ClientHello from {src}: offers TLS 1.3 key share; SNI = {sni or 'none (connected by IP)'}"
                                            " - sent in clear")
            elif body[:1] == b"\x02" and not to_server:
                facts = server_hello_facts(body)
                add(packet, "server_hello", f"TLS ServerHello from {src}: {facts['version']}, {facts['cipher_suite']}. Everything after "
                                            "this (incl. the server certificate) is encrypted")
        elif payload[0] == 23 and payload[1:3] == b"\x03\x03":
            if to_server:
                add(packet, "app_to_server", f"TLS application_data {src} -> {dst}: the HTTP request and protobuf model update are "
                                             "inside this AEAD-encrypted record; only its length is visible")
            else:
                add(packet, "app_from_server", f"TLS application_data from the SuperLink to {dst}: encrypted (in TLS 1.3 the first "
                                               "ones carry EncryptedExtensions, Certificate, CertificateVerify, Finished)")
        elif payload[0] == 21 and payload[1:3] == b"\x03\x03":
            add(packet, "alert", f"TLS alert {src} -> {dst}")
        else:
            call = FLEET_CALL.search(payload)
            if call:
                add(packet, f"http_{call.group(1).decode()}", f"PLAINTEXT HTTP/1.1 request from {src}: POST {call.group(1).decode()} "
                                                             "- method, path and headers readable without any key")
            fields = [f.decode() for f in PROTOBUF_FIELDS if f in payload]
            if fields:
                add(packet, "protobuf_fields", "PLAINTEXT protobuf body: field names " + ", ".join(fields) + " and the float32 values "
                                               "next to them are readable. Protobuf is an encoding, not encryption")
    return seen


def option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * (-len(value) % 4)


def block(kind: int, body: bytes) -> bytes:
    length = 12 + len(body)
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def write_pcapng(path: Path, linktype: int, packets: list[Packet], description: str) -> None:
    end = struct.pack("<HH", 0, 0)
    section = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + option(1, description.encode()) + option(4, b"fedids pcap_annotate") + end
    interface = struct.pack("<HHI", linktype, 0, 262144) + option(2, b"SuperLink tcp port 8000") + end
    out = [block(0x0A0D0D0A, section), block(1, interface)]
    for packet in packets:
        stamp = packet.seconds * 1_000_000 + packet.micros
        data = packet.frame + b"\x00" * (-len(packet.frame) % 4)
        options = b"".join(option(1, c.encode()) for c in packet.comments)
        body = struct.pack("<IIIII", 0, stamp >> 32, stamp & 0xFFFFFFFF, len(packet.frame), packet.original_length) + data
        out.append(block(6, body + (options + end if options else b"")))
    path.write_bytes(b"".join(out))


def convert(source: Path, target: Path, description: str, server_port: int = 8000) -> dict:
    linktype, packets = read_pcap(source)
    counts = annotate(linktype, packets, server_port)
    write_pcapng(target, linktype, packets, description)
    comments = [{"frame": i, "comment": c} for i, p in enumerate(packets, start=1) for c in p.comments]
    events = Counter()
    for kind, n in counts.items():
        events["client_hello" if kind.startswith("client_hello_") else kind] += n
    return {"source": source.name, "annotated": target.name, "packets": len(packets),
            "events": dict(events), "comments": comments}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("captures", type=Path, nargs="+", help="pcap files written by the capture service")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--index", type=Path, help="Write the list of comments (frame numbers) as JSON")
    args = parser.parse_args()
    index = []
    for source in args.captures:
        encrypted = "tls" in source.stem.lower() or source.stem.startswith("E3")
        description = (f"{source.name}: Flower 1.44 SuperLink traffic on TCP {args.port}, "
                       + ("TLS 1.3 run (E3-style), SuperNode auth on." if encrypted else "plaintext run (E2, isolated lab only)."))
        result = convert(source, source.with_suffix(".annotated.pcapng"), description, args.port)
        index.append(result)
        print(f"{result['annotated']}: {result['packets']} packets, {len(result['comments'])} comments")
    if args.index:
        args.index.write_text(json.dumps(index, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
