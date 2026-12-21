import struct

from fedids.security.pcap_annotate import convert

SERVER, CLIENT = bytes([10, 0, 0, 2]), bytes([10, 0, 0, 3])


def sll2_tcp_frame(src, sport, dst, dport, payload, flags=0x18):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, src, dst) + tcp
    return struct.pack(">HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"") + ip


def write_pcap(path, frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 276)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1_700_000_000 + i, 250, len(frame), len(frame)) + frame
    path.write_bytes(data)


def server_hello():
    extensions = struct.pack(">HHH", 0x002B, 2, 0x0304)
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack(">H", 0x1302) + b"\x00"
            + struct.pack(">H", len(extensions)) + extensions)
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(handshake)) + handshake


def pcapng_blocks(path):
    data, offset, blocks = path.read_bytes(), 0, []
    while offset < len(data):
        kind, length = struct.unpack("<II", data[offset:offset + 8])
        assert struct.unpack("<I", data[offset + length - 4:offset + length])[0] == length
        blocks.append((kind, data[offset + 8:offset + length - 4]))
        offset += length
    return blocks


def test_plaintext_capture_gets_comments_on_syn_request_and_protobuf_fields(tmp_path):
    frames = [sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, b"", flags=0x02),
              sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, b"POST /v1/fleet/push-object HTTP/1.1\r\n\r\n"),
              sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, b"\x0a\x0atrain-loss\x15\x00\x00\x80\x3f")]
    write_pcap(tmp_path / "plain.pcap", frames)

    result = convert(tmp_path / "plain.pcap", tmp_path / "plain.pcapng", "test")

    assert [c["frame"] for c in result["comments"]] == [1, 2, 3]
    assert "SYN" in result["comments"][0]["comment"]
    assert "/v1/fleet/push-object" in result["comments"][1]["comment"]
    assert "train-loss" in result["comments"][2]["comment"]


def test_pcapng_is_well_formed_and_keeps_every_packet_with_its_timestamp(tmp_path):
    frames = [sll2_tcp_frame(SERVER, 8000, CLIENT, 40000, server_hello()),
              sll2_tcp_frame(CLIENT, 40000, SERVER, 8000, b"\x17\x03\x03\x00\x04abcd")]
    write_pcap(tmp_path / "tls.pcap", frames)

    result = convert(tmp_path / "tls.pcap", tmp_path / "tls.pcapng", "TLS test")
    blocks = pcapng_blocks(tmp_path / "tls.pcapng")

    assert [kind for kind, _ in blocks] == [0x0A0D0D0A, 1, 6, 6]
    assert struct.unpack("<I", blocks[0][1][:4])[0] == 0x1A2B3C4D
    first = blocks[2][1]
    stamp = (struct.unpack("<I", first[4:8])[0] << 32) | struct.unpack("<I", first[8:12])[0]
    assert stamp == 1_700_000_000 * 1_000_000 + 250
    assert first[20:20 + len(frames[0])] == frames[0]
    assert b"TLS 1.3, TLS_AES_256_GCM_SHA384" in first
    assert result["events"] == {"server_hello": 1, "app_to_server": 1}
