#!/usr/bin/env python3
"""Generate one tiny, synthetic wireless-integrity PCAP; never capture traffic.

Protected bodies are intentionally plaintext-shaped test bytes, NOT encrypted
traffic or a claim that decryption is supported. FCS bytes are illustrative;
the fixture tests capture metadata, not CRC validation.
"""

from __future__ import annotations

import argparse
import ipaddress
import struct
from pathlib import Path


AP = bytes.fromhex("0200000000a1")
STATION = bytes.fromhex("020000000010")
BAD_AP = bytes.fromhex("0200000000b2")
BROADCAST = b"\xff" * 6
SSID = b"Integrity"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def dns_msdu() -> bytes:
    name = b"\x09integrity\x04test\x00"
    dns = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
    dns += name + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 53000, 53, 8 + len(dns), 0) + dns
    source = ipaddress.IPv4Address("192.0.2.10").packed
    destination = ipaddress.IPv4Address("192.0.2.53").packed
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 7,
                     0x4000, 64, 17, 0, source, destination)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("aaaa030000000800") + ip + udp


def management(subtype: int, sequence: int, body: bytes,
               *, protected: bool = False, ap: bytes = AP) -> bytes:
    control = (subtype << 4) | (0x4000 if protected else 0)
    receiver = BROADCAST if subtype == 8 else STATION
    return (struct.pack("<HH", control, 0) + receiver + ap + ap
            + struct.pack("<H", sequence << 4) + body)


def beacon(sequence: int, ssid: bytes, *, protected: bool = False,
           ap: bytes = AP) -> bytes:
    body = struct.pack("<QHH", 1_000_000, 100, 1)
    body += b"\0" + bytes([len(ssid)]) + ssid
    return management(8, sequence, body, protected=protected, ap=ap)


def data(sequence: int, fragment: int, more: bool, body: bytes,
         *, padded_qos: bool = False) -> bytes:
    control = (0x0188 if padded_qos else 0x0108) | (0x0400 if more else 0)
    frame = struct.pack("<HH", control, 0) + AP + STATION + AP
    frame += struct.pack("<H", (sequence << 4) | fragment)
    if padded_qos:
        frame += struct.pack("<H", 3) + b"\xa5\x5a"
    return frame + body


def radiotap(frame: bytes, flags: int = 0) -> bytes:
    # Flags is explicitly present, including flags=0 (FCS known absent).
    # The odd nine-byte header also detects absolute-offset padding mistakes.
    return struct.pack("<BBHIB", 0, 0, 9, 1 << 1, flags) + frame


def fixture_bytes() -> bytes:
    msdu = dns_msdu()
    partial_fcs = radiotap(beacon(31, SSID), 0x10) + b"\x00\x00"
    records: list[tuple[bytes, int]] = []

    def add(frame: bytes, missing_bytes: int = 0) -> None:
        records.append((frame, len(frame) + missing_bytes))

    add(radiotap(beacon(1, b"OPAQUE", protected=True)))
    add(radiotap(management(1, 2, struct.pack("<HHH", 1, 0, 0xC001),
                           protected=True)))
    add(radiotap(data(30, 0, False, msdu, padded_qos=True), 0x20))
    add(partial_fcs, missing_bytes=2)
    add(radiotap(beacon(32, b"BAD-FCS", ap=BAD_AP), 0x50)
        + b"\xde\xad\xbe\xef")
    # Deliberately reordered; reconstruction packet provenance is [6, 8, 7].
    add(radiotap(data(40, 0, True, msdu[:11])))
    add(radiotap(data(40, 2, False, msdu[31:])))
    add(radiotap(data(40, 1, True, msdu[11:31])))
    add(radiotap(data(41, 0, True, msdu[:20])))

    result = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4,
                                   0, 0, 65535, 127))
    for index, (captured, wire_length) in enumerate(records):
        result += struct.pack("<IIII", 1, index * 1000, len(captured), wire_length)
        result += captured
    return bytes(result)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=Path(__file__).resolve().parents[1] / "fixtures")
    parser.add_argument("--force", action="store_true",
                        help="replace only wireless-integrity-demo.pcap if it exists")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    path = args.output_dir / "wireless-integrity-demo.pcap"
    try:
        with path.open("wb" if args.force else "xb") as output:
            output.write(fixture_bytes())
    except FileExistsError:
        parser.error(f"{path} exists; use --force to regenerate this fixture only")
    print(f"Wrote 9 synthetic records to {path}")


if __name__ == "__main__":
    main()
