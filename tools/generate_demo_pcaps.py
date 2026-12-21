#!/usr/bin/env python3
"""Generate small, deterministic PCAP fixtures for WireScope demos."""
from __future__ import annotations
import argparse
import ipaddress
import struct
from pathlib import Path

CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")

def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF

def ethernet_ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    src_ip, dst_ip = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0x4000, 64, proto, 0, src_ip, dst_ip)
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    src_mac, dst_mac = (CLIENT_MAC, SERVER_MAC) if src.endswith(".10") else (SERVER_MAC, CLIENT_MAC)
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + hdr + payload

def ethernet_ipv6(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    src_ip, dst_ip = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), proto, 64, src_ip, dst_ip)
    return SERVER_MAC + CLIENT_MAC + struct.pack("!H", 0x86DD) + header + payload

def udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload

def tcp(src_port: int, dst_port: int, seq: int, payload: bytes) -> bytes:
    off_flags = (5 << 12) | 0x18  # data offset=5, PSH+ACK
    hdr = struct.pack("!HHIIHHHH", src_port, dst_port, seq, 0, off_flags, 65535, 0, 0)
    return hdr + payload

def write_pcap(
    path: Path,
    frames: list[tuple[int, bytes]],
    link_type: int = 1,
    wire_lengths: list[int] | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, link_type))
        for index, (ts, frame) in enumerate(frames):
            wire_length = len(frame) if wire_lengths is None else wire_lengths[index]
            f.write(struct.pack("<IIII", ts, 0, len(frame), wire_length))
            f.write(frame)

def dns_query() -> bytes:
    name = b"\x07example\x03com\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 1, 1)

def dns_answer() -> bytes:
    q = dns_query()[12:]
    rr = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes((93, 184, 216, 34))
    return struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + q + rr

def make_dns(path: Path) -> None:
    frames = [
        (1, ethernet_ipv4("192.0.2.10", "192.0.2.53", 17, udp(53000, 53, dns_query()))),
        (2, ethernet_ipv4("192.0.2.53", "192.0.2.10", 17, udp(53, 53000, dns_answer()))),
    ]
    write_pcap(path, frames)

def make_http(path: Path) -> None:
    request = b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello"
    frames = [
        (1, ethernet_ipv4("192.0.2.10", "192.0.2.80", 6, tcp(40000, 80, 1001, request))),
        (2, ethernet_ipv4("192.0.2.80", "192.0.2.10", 6, tcp(80, 40000, 9001, response))),
    ]
    write_pcap(path, frames)

def make_tls(path: Path) -> None:
    host = b"example.test"
    sni_data = struct.pack("!H", 1 + 2 + len(host)) + b"\x00" + struct.pack("!H", len(host)) + host
    extensions = struct.pack("!HH", 0, len(sni_data)) + sni_data
    alpn = b"\x00\x03\x02h2"
    extensions += struct.pack("!HH", 16, len(alpn)) + alpn
    versions = b"\x02\x03\x04"
    extensions += struct.pack("!HH", 43, len(versions)) + versions
    body = b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    frame = ethernet_ipv4("198.51.100.10", "198.51.100.20", 6, tcp(50000, 443, 1001, record))
    write_pcap(path, [(1, frame)])

def make_wireless(path: Path) -> None:
    # Radiotap v0: Channel (field 3) is 2-byte aligned at offset 8;
    # dBm antenna signal (field 5) follows at offset 12. Header length is 13.
    radiotap = struct.pack("<BBHI", 0, 0, 13, (1 << 3) | (1 << 5))
    radiotap += struct.pack("<HHb", 2412, 0x00A0, -42)

    broadcast = bytes.fromhex("ffffffffffff")
    access_point = bytes.fromhex("0200000000aa")
    # Beacon frame control, duration, receiver, transmitter, BSSID,
    # sequence control, timestamp, beacon interval and capability.
    beacon_header = struct.pack("<HH", 0x0080, 0)
    beacon_header += broadcast + access_point + access_point
    beacon_header += struct.pack("<H", 0x0010)
    beacon_fixed = struct.pack("<QHH", 1_000_000, 100, 0x0001)
    ssid = b"\x00\x09WireScope"
    supported_rates = b"\x01\x04\x82\x84\x8b\x96"
    beacon = radiotap + beacon_header + beacon_fixed + ssid + supported_rates

    # Present bit 31 requires another bitmap word, which is absent from the
    # declared and captured eight-byte header. The wire packet is longer.
    truncated_radiotap = bytes.fromhex("0000080000000080")
    write_pcap(
        path,
        [(1, beacon), (2, truncated_radiotap)],
        link_type=127,
        wire_lengths=[len(beacon), 12],
    )

def make_wireless_raw(path: Path) -> None:
    broadcast = bytes.fromhex("ffffffffffff")
    access_point = bytes.fromhex("0200000000aa")
    station = bytes.fromhex("020000000010")
    beacon_header = struct.pack("<HH", 0x0080, 0)
    beacon_header += broadcast + access_point + access_point + struct.pack("<H", 0x0010)
    beacon = beacon_header + struct.pack("<QHH", 1_000_000, 100, 0x0001)
    beacon += b"\x00\x09WireScope\x01\x04\x82\x84\x8b\x96"

    def data_frame(to_ds: bool, sequence: int, ip_packet: bytes,
                   ether_type: int = 0x0800) -> bytes:
        frame_control = 0x0108 if to_ds else 0x0208
        if to_ds:
            addresses = access_point + station + access_point
        else:
            addresses = station + access_point + access_point
        header = struct.pack("<HH", frame_control, 0) + addresses
        header += struct.pack("<H", sequence << 4)
        snap = bytes.fromhex("aaaa03000000") + struct.pack("!H", ether_type)
        return header + snap + ip_packet

    dns_ethernet = ethernet_ipv4(
        "192.0.2.10", "192.0.2.53", 17, udp(53000, 53, dns_query()))
    wireless_dns = data_frame(True, 2, dns_ethernet[14:])
    dns_ipv6 = ethernet_ipv6(
        "2001:db8::10", "2001:db8::53", 17, udp(53001, 53, dns_query()))
    wireless_dns_ipv6 = data_frame(True, 3, dns_ipv6[14:], 0x86DD)
    request = b"GET /wireless HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    wireless_http_request = data_frame(True, 3, ethernet_ipv4(
        "192.0.2.10", "192.0.2.80", 6, tcp(41000, 80, 2001, request))[14:])
    wireless_http_response = data_frame(False, 4, ethernet_ipv4(
        "192.0.2.80", "192.0.2.10", 6, tcp(80, 41000, 9001, response))[14:])

    # A malformed LLC/SNAP prefix is retained as an 802.11 packet with an error.
    malformed_header = struct.pack("<HH", 0x0108, 0)
    malformed_header += access_point + station + access_point + struct.pack("<H", 6 << 4)
    malformed_data = malformed_header + b"\xaa\xaa\x03"
    write_pcap(path, [(1, beacon), (2, wireless_dns), (3, wireless_dns_ipv6),
                      (4, wireless_http_request), (5, wireless_http_response),
                      (6, malformed_data)],
                link_type=105)

def make_wireless_relationships(path: Path) -> None:
    broadcast = bytes.fromhex("ffffffffffff")
    ap = bytes.fromhex("0200000000b0")
    station = bytes.fromhex("060000000010")
    second_station = bytes.fromhex("060000000011")

    def management(subtype: int, receiver: bytes, transmitter: bytes,
                   bssid: bytes, sequence: int, body: bytes = b"",
                   retry: bool = False) -> bytes:
        control = (subtype << 4) | (0x0800 if retry else 0)
        header = struct.pack("<HH", control, 0) + receiver + transmitter + bssid
        return header + struct.pack("<H", sequence << 4) + body

    ssid = b"Lab\x00\xff"
    beacon = management(8, broadcast, ap, ap, 1,
                        struct.pack("<QHH", 1_000_000, 100, 1) +
                        b"\x00" + bytes([len(ssid)]) + ssid)
    probe = management(4, broadcast, station, broadcast, 2,
                       b"\x00" + bytes([len(ssid)]) + ssid)
    probe_response = management(5, station, ap, ap, 3,
                                struct.pack("<QHH", 1_000_100, 100, 1) +
                                b"\x00" + bytes([len(ssid)]) + ssid)
    association_body = struct.pack("<HH", 1, 10) + b"\x00" + bytes([len(ssid)]) + ssid
    association_request = management(0, ap, station, ap, 4, association_body)
    retry = management(0, ap, station, ap, 4, association_body, retry=True)
    accepted = management(1, station, ap, ap, 5, struct.pack("<HHH", 1, 0, 0xc001))
    pending = management(0, ap, second_station, ap, 6, association_body)
    write_pcap(path, [(1, beacon), (2, probe), (3, probe_response),
                      (4, association_request), (5, retry), (6, accepted), (7, pending)],
               link_type=105)

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="fixtures")
    parser.add_argument(
        "--wireless-only",
        action="store_true",
        help="write only the synthetic Radiotap/802.11 fixture",
    )
    parser.add_argument(
        "--wireless-raw-only",
        action="store_true",
        help="write only the synthetic raw 802.11 fixture",
    )
    args = parser.parse_args()
    out = Path(args.output_dir)
    if args.wireless_only:
        make_wireless(out / "wireless-radiotap-demo.pcap")
        print(f"Wrote wireless demo capture to {out.resolve()}")
        return
    if args.wireless_raw_only:
        make_wireless_raw(out / "wireless-raw-80211-demo.pcap")
        print(f"Wrote raw 802.11 demo capture to {out.resolve()}")
        return
    make_wireless_relationships(out / "wireless-relationships-demo.pcap")
    make_dns(out / "dns-demo.pcap")
    make_http(out / "http-demo.pcap")
    make_tls(out / "tls-clienthello-demo.pcap")
    print(f"Wrote demo captures to {out.resolve()}")

if __name__ == "__main__":
    main()
