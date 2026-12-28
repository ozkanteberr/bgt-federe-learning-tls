import struct

from fedids.security.pcap_report import summarize

SERVER, CLIENT = bytes([10, 0, 0, 2]), bytes([10, 0, 0, 3])


def sll2_tcp_frame(src, sport, dst, dport, seq, payload):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, src, dst) + tcp
    return struct.pack(">HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"") + ip


def write_pcap(path, frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276)
    for frame in frames:
        data += struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame
    path.write_bytes(data)


def server_hello():
    extensions = struct.pack(">HHH", 0x002B, 2, 0x0304)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 0x1302) + b"\x00"
            + struct.pack(">H", len(extensions)) + extensions)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(handshake)) + handshake


def test_plaintext_request_is_visible(tmp_path):
    request = b"POST /v1/fleet/push-messages HTTP/1.1\r\n\r\ntrain-loss num-examples"
    write_pcap(tmp_path / "plain.pcap", [sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, 1, request)])

    report = summarize(tmp_path / "plain.pcap")

    assert report["plaintext_fleet_calls"] == {"/v1/fleet/push-messages": 1}
    assert report["plaintext_markers"]["train-loss"] == 1
    assert report["tls_records"] == {}


def test_tls_server_hello_reports_version_and_cipher(tmp_path):
    application_data = b"\x17\x03\x03\x00\x04" + b"\xaa" * 4
    frames = [
        sll2_tcp_frame(SERVER, 8000, CLIENT, 40000, 1, server_hello()),
        sll2_tcp_frame(SERVER, 8000, CLIENT, 40000, 1 + len(server_hello()), application_data),
    ]
    write_pcap(tmp_path / "tls.pcap", frames)

    report = summarize(tmp_path / "tls.pcap")

    assert report["tls_server_hellos"] == [
        {"version": "TLS 1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "count": 1}
    ]
    assert report["tls_application_data_bytes"] == 4
    assert sum(report["plaintext_markers"].values()) == 0


def test_traffic_is_split_by_direction_with_endpoints(tmp_path):
    request, reply = b"x" * 10, b"y" * 30
    frames = [
        sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, 1, request),
        sll2_tcp_frame(SERVER, 8000, CLIENT, 40000, 1, reply),
    ]
    write_pcap(tmp_path / "split.pcap", frames)

    report = summarize(tmp_path / "split.pcap")

    assert report["directions"]["to_server"]["payload_bytes"] == 10
    assert report["directions"]["from_server"]["payload_bytes"] == 30
    assert report["wire_bytes"] == sum(len(frame) for frame in frames)
    assert report["server_endpoints"] == ["10.0.0.2:8000"]
    assert report["client_addresses"] == ["10.0.0.3"]


def test_loopback_and_host_cli_are_not_counted_as_client_traffic(tmp_path):
    loopback, gateway = bytes([127, 0, 0, 1]), bytes([10, 0, 0, 1])
    sizes = {CLIENT: 10, loopback: 200, gateway: 3000}
    frames = [sll2_tcp_frame(address, 40000, loopback if address == loopback else SERVER, 8000, 1, b"train-loss".ljust(size, b"x"))
              for address, size in sizes.items()]
    frames.append(sll2_tcp_frame(SERVER, 8000, CLIENT, 40000, 1, b"y" * 30))
    write_pcap(tmp_path / "peers.pcap", frames)

    report = summarize(tmp_path / "peers.pcap")

    assert report["peers"]["clients"] == {"tcp_packets": 2, "wire_bytes": len(frames[0]) + len(frames[3]), "plaintext_markers": 1,
                                          "to_server_wire_bytes": len(frames[0]), "from_server_wire_bytes": len(frames[3])}
    assert report["peers"]["superlink_internal"]["wire_bytes"] == len(frames[1])
    assert report["peers"]["host_cli"]["wire_bytes"] == len(frames[2])
    assert sum(peer["wire_bytes"] for peer in report["peers"].values()) == report["wire_bytes"]
