#!/usr/bin/env python3
"""Offline process regressions: EXECUTABLE FIXTURE_DIRECTORY (standard library only).

JSON packet rows and CSV rows describe original captures. Fragment observations
are ingestion-time snapshots; final derived MSDUs live in wireless_reassembly.
Temporary captures below modify only bundled synthetic bytes, never live traffic.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import struct
import subprocess
import tempfile


WIRELESS_COLUMNS = (
    "wireless_interpretation", "wireless_interpretation_reason",
    "ieee80211_header_complete", "ieee80211_body_status", "ieee80211_body_reason",
    "sequence_number", "fragment_number", "more_fragments", "retry",
    "protected_frame", "qos_tid", "amsdu_present", "mesh_control_present",
    "data_padding", "wireless_frame_offset", "wireless_body_offset",
    "wireless_body_end", "wireless_body_complete", "wireless_evidence_eligible",
    "fcs_presence", "fcs_validation", "fcs_source", "captured_fcs_bytes",
    "management_status_code", "management_reason_code", "authentication_algorithm",
    "authentication_transaction", "wireless_reassembly_id",
    "wireless_fragment_status", "wireless_fragment_reason",
    "ieee80211_payload_offset", "ssid_present", "network_payload_offset",
)


def read_records(path):
    """Read only the classic PCAP envelope to independently check capture totals."""
    data = path.read_bytes()
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1),
        b"\xa1\xb2\xc3\xd4": (">", 1),
        b"\x4d\x3c\xb2\xa1": ("<", 1000),
        b"\xa1\xb2\x3c\x4d": (">", 1000),
    }
    assert len(data) >= 24, path
    endian, fraction_divisor = formats[data[:4]]
    records = []
    offset = 24
    while offset < len(data):
        assert offset + 16 <= len(data), path
        seconds, fraction, captured, wire = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        assert captured <= len(data) - offset, path
        records.append({
            "bytes": data[offset:offset + captured],
            "captured_length": captured,
            "wire_length": wire,
            "timestamp_us": seconds * 1_000_000 + fraction // fraction_divisor,
        })
        offset += captured
    return records


def csv_value(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def check_wireless_columns(packet, row):
    wireless = packet["wireless"]
    if wireless is None:
        assert all(row[name] == "" for name in WIRELESS_COLUMNS), row
        assert packet["wireless_fragment"] is None
        return
    mapping = {
        "wireless_interpretation": "interpretation",
        "wireless_interpretation_reason": "interpretation_reason",
        "wireless_frame_offset": "frame_offset",
        "wireless_body_offset": "body_offset",
        "wireless_body_end": "body_end",
        "wireless_body_complete": "body_complete",
        "wireless_evidence_eligible": "evidence_eligible",
    }
    for name in ("data_padding", "fcs_presence", "fcs_validation", "fcs_source",
                 "captured_fcs_bytes", "network_payload_offset"):
        mapping[name] = name
    for column, field in mapping.items():
        assert row[column] == csv_value(wireless[field]), (column, packet)

    frame = wireless["ieee80211"]
    frame_mapping = {
        "ieee80211_header_complete": "header_complete",
        "ieee80211_body_status": "body_status",
        "ieee80211_body_reason": "body_reason",
        "ieee80211_payload_offset": "payload_offset",
    }
    for name in ("sequence_number", "fragment_number", "more_fragments", "retry",
                 "protected_frame", "qos_tid", "amsdu_present", "mesh_control_present",
                 "management_status_code", "management_reason_code",
                 "authentication_algorithm", "authentication_transaction"):
        frame_mapping[name] = name
    for column, field in frame_mapping.items():
        assert row[column] == csv_value(frame[field] if frame else None), (column, packet)
    assert row["ssid_present"] == csv_value(frame["ssid_hex"] is not None if frame else None)

    observation = packet["wireless_fragment"]
    for column, field in (("wireless_reassembly_id", "reassembly_id"),
                          ("wireless_fragment_status", "status"),
                          ("wireless_fragment_reason", "reason")):
        assert row[column] == csv_value(observation[field] if observation else None)


def export_capture(executable, capture, directory, label, extra=()):
    json_path = directory / (label + ".json")
    csv_path = directory / (label + ".csv")
    command = [str(executable), str(capture), "--quiet", "--export-json", str(json_path),
               "--export-csv", str(csv_path), *extra]
    process = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=20)
    assert process.returncode == 0, (command, process.returncode, process.stdout, process.stderr)
    report = json.loads(json_path.read_text(encoding="utf-8"))
    with csv_path.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
    assert rows, csv_path
    header = rows[0]
    assert len(set(header)) == len(header), header
    assert tuple(header[-len(WIRELESS_COLUMNS):]) == WIRELESS_COLUMNS
    assert all(len(row) == len(header) for row in rows[1:]), rows
    csv_rows = [dict(zip(header, row)) for row in rows[1:]]
    assert len(report["packets"]) == len(csv_rows)
    for packet, row in zip(report["packets"], csv_rows):
        for key in ("number", "timestamp_us", "captured_length", "wire_length"):
            assert int(row[key]) == packet[key]
        check_wireless_columns(packet, row)
    assert "Wireless MSDU reassembly (derived results; not additional captured packets):" in process.stdout
    reassembly = report["wireless_reassembly"]
    assert reassembly["scope"] == "accepted_original_packets"
    assert reassembly["transport_analysis_included"] is False
    assert reassembly["summary"]["results_retained"] == len(reassembly["results"])
    for result in reassembly["results"]:
        assert result["kind"] == "derived_msdu"
        assert "captured_length" not in result and "wire_length" not in result
        assert len(result["packet_numbers"]) <= 16
        assert len(result["fragment_numbers"]) == len(result["packet_numbers"])
        assert result["fragment_numbers"] == sorted(set(result["fragment_numbers"]))
        assert all(0 <= number <= 15 for number in result["fragment_numbers"])
        assert len(result["missing_fragments"]) <= 16
        assert len(bytes.fromhex(result["payload_hex"])) <= 2304
        assert "trigger_packet_number" in result and "trigger_fragment_number" in result
    return report, csv_rows


def check_originals(report, records):
    summary = report["capture_summary"]
    assert summary["packets_analyzed"] == len(records)
    assert summary["wire_bytes_analyzed"] == sum(record["wire_length"] for record in records)
    assert summary["packet_history_complete"] is True
    assert summary["packet_summaries_retained"] == len(records)
    assert summary["packet_summaries_evicted"] == 0
    assert summary["packet_summaries_not_retained"] == 0
    assert [packet["number"] for packet in report["packets"]] == list(range(1, len(records) + 1))
    for packet, record in zip(report["packets"], records):
        for field in ("timestamp_us", "captured_length", "wire_length"):
            assert packet[field] == record[field]


def check_integrity(report, records):
    # These positions are the documented nine-record synthetic integrity fixture.
    assert len(records) == 9
    packets = report["packets"]
    for packet in packets[:2]:
        wireless = packet["wireless"]
        frame = wireless["ieee80211"]
        assert frame["header_complete"] is True
        assert frame["protected_frame"] is True
        assert wireless["interpretation"] == "protected"
        assert frame["body_status"] == "protected"
        assert frame["body_reason"]
        assert frame["ssid_hex"] is None
        for field in ("management_status_code", "management_reason_code",
                      "authentication_algorithm", "authentication_transaction"):
            assert frame[field] is None
        assert packet["network_layer"]["version"] is None

    padded = packets[2]["wireless"]
    assert padded["data_padding"] is True
    assert padded["ieee80211"]["header_length"] == 26
    assert padded["ieee80211"]["payload_offset"] == 28
    assert padded["ieee80211"]["qos_tid"] == 3
    assert padded["body_offset"] == 37
    assert padded["network_payload_offset"] == 45
    assert packets[2]["network_layer"]["source"] == "192.0.2.10"

    partial_fcs = packets[3]["wireless"]
    assert partial_fcs["fcs_presence"] == "present"
    assert partial_fcs["fcs_validation"] == "not_checked"
    assert partial_fcs["fcs_source"] == "radiotap"
    assert partial_fcs["captured_fcs_bytes"] == 2
    assert partial_fcs["body_end"] == records[3]["captured_length"] - 2
    assert partial_fcs["body_complete"] is True
    assert partial_fcs["ieee80211"]["ssid_hex"] == b"Integrity".hex()

    bad_fcs = packets[4]["wireless"]
    assert bad_fcs["fcs_validation"] == "reported_bad"
    assert bad_fcs["captured_fcs_bytes"] == 4
    assert bad_fcs["evidence_eligible"] is False
    assert bad_fcs["ieee80211"]["ssid_hex"] is None
    assert packets[4]["network_layer"]["version"] is None

    for packet in packets[5:]:
        assert packet["network_layer"]["version"] is None
        assert packet["wireless"]["network_payload_offset"] is None
        assert packet["wireless_fragment"] is not None
    assert [packet["wireless"]["ieee80211"]["fragment_number"]
            for packet in packets[5:]] == [0, 2, 1, 0]

    reassembly = report["wireless_reassembly"]
    summary = reassembly["summary"]
    assert summary["completed"] == 1
    assert summary["incomplete"] == 1
    assert summary["ambiguous"] == summary["resource_rejected"] == summary["duplicates"] == 0
    assert summary["results_evicted"] == 0
    assert summary["result_history_complete"] is True
    results = reassembly["results"]
    assert len(results) == 2
    completed = next(result for result in results if result["status"] == "fragment_reassembled")
    incomplete = next(result for result in results if result["status"] == "incomplete")
    expected_msdu = records[2]["bytes"][37:]
    assert expected_msdu.startswith(bytes.fromhex("aaaa030000000800"))
    assert completed["payload_hex"] == expected_msdu.hex()
    assert completed["packet_numbers"] == [6, 8, 7]
    assert completed["fragment_numbers"] == [0, 1, 2]
    assert completed["trigger_packet_number"] is None
    assert completed["trigger_fragment_number"] is None
    assert list(zip(completed["fragment_numbers"], completed["packet_numbers"])) == [(0, 6), (1, 8), (2, 7)]
    assert completed["missing_fragments"] == []
    assert completed["sequence_number"] == 40
    assert completed["qos_tid"] is None
    decoded = completed["decoded"]
    expected_decoded = {
        "protocol": "UDP", "parse_error": "",
        "network_version": 4, "source": "192.0.2.10", "destination": "192.0.2.53",
        "ip_protocol": 17, "source_port": 53000, "destination_port": 53,
    }
    for field, expected in expected_decoded.items():
        assert decoded[field] == expected, (field, decoded)
    assert decoded["info"]
    assert "captured_length" not in decoded and "wire_length" not in decoded
    for packet in packets[5:8]:
        assert packet["wireless_fragment"]["reassembly_id"] == completed["id"]
    assert packets[5]["wireless_fragment"]["status"] == "fragment_pending"
    assert packets[7]["wireless_fragment"]["status"] == "fragment_reassembled"
    assert incomplete["packet_numbers"] == [9]
    assert incomplete["fragment_numbers"] == [0]
    assert incomplete["missing_fragments"] == list(range(1, 16))
    assert incomplete["payload_hex"] == "" and incomplete["decoded"] is None
    assert "capture ended" in incomplete["reason"]
    assert packets[8]["wireless_fragment"]["reassembly_id"] == incomplete["id"]
    assert packets[8]["wireless_fragment"]["status"] == "fragment_pending"
    # Exactly the ordinary padded frame contributes DNS; reconstruction adds none.
    assert len(report["dns_messages"]) == 1
    assert report["dns_messages"][0]["questions"][0]["name"] == "integrity.test"
    assert report["tcp_connections"] == report["tcp_streams"] == report["application_analysis"] == []


def write_radiotap_capture(path, frames, link_type=127):
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
    for index, frame in enumerate(frames):
        data.extend(struct.pack("<IIII", 1, index * 1000, len(frame), len(frame)))
        data.extend(frame)
    path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("fixture_directory", type=Path)
    args = parser.parse_args()
    executable = args.executable.resolve()
    fixtures = args.fixture_directory.resolve()
    integrity_fixture = fixtures / "wireless-integrity-demo.pcap"
    assert integrity_fixture.is_file(), "Generate the bundled wireless-integrity-demo.pcap first"
    temporary_root = Path("/tmp/opencode")
    with tempfile.TemporaryDirectory(prefix="wirescope-cli-integrity-",
                                     dir=temporary_root if temporary_root.is_dir() else None) as name:
        directory = Path(name)
        for fixture in sorted(fixtures.glob("*.pcap")):
            report, _ = export_capture(executable, fixture, directory, fixture.stem)
            check_originals(report, read_records(fixture))
        records = read_records(integrity_fixture)
        report, _ = export_capture(executable, integrity_fixture, directory, "integrity")
        check_originals(report, records)
        check_integrity(report, records)

        for history in (0, 1):
            limited, _ = export_capture(executable, integrity_fixture, directory, f"history-{history}",
                                        ("--history-packets", str(history)))
            assert limited["capture_summary"]["packets_analyzed"] == len(records)
            assert limited["capture_summary"]["wire_bytes_analyzed"] == sum(
                record["wire_length"] for record in records)
            assert limited["capture_summary"]["packet_history_complete"] is False
            assert [packet["number"] for packet in limited["packets"]] == ([9] if history else [])
            assert limited["wireless_reassembly"] == report["wireless_reassembly"]

        filtered, _ = export_capture(executable, integrity_fixture, directory, "filtered", ("--filter", "tcp"))
        assert filtered["capture_summary"]["packets_analyzed"] == 0
        assert filtered["capture_summary"]["wire_bytes_analyzed"] == 0
        assert filtered["wireless_reassembly"]["results"] == []
        assert filtered["wireless_reassembly"]["summary"]["session_count"] == 0

        # A late conflicting Retry invalidates a completion even when no raw
        # packet summaries are retained. Preserve its ID separately from the
        # accepted contributors and never leave the derived bytes usable.
        conflict = bytearray(records[5]["bytes"])
        conflict[10] |= 0x08  # Retry in the MAC Frame Control high byte.
        conflict[-1] ^= 0x01
        conflict_capture = directory / "late-conflict.pcap"
        write_radiotap_capture(conflict_capture,
                               [record["bytes"] for record in records[5:8]] + [conflict])
        invalidated, _ = export_capture(executable, conflict_capture, directory, "late-conflict",
                                       ("--history-packets", "0"))
        assert invalidated["packets"] == []
        result, = invalidated["wireless_reassembly"]["results"]
        assert result["status"] == "malformed"
        assert result["packet_numbers"] == [1, 3, 2]
        assert result["fragment_numbers"] == [0, 1, 2]
        assert result["trigger_packet_number"] == 4
        assert result["trigger_fragment_number"] == 0
        assert result["payload_hex"] == "" and result["decoded"] is None

        protected = bytearray(records[2]["bytes"])
        protected[10] |= 0x40  # Protected bit in the original MAC frame control.
        bad_fcs = bytearray(records[2]["bytes"])
        bad_fcs[8] |= 0x50  # Keep padding; add FCS-present and reported-bad flags.
        bad_fcs.extend(b"\xde\xad\xbe\xef")
        radiotap_wep = bytearray(records[2]["bytes"])
        radiotap_wep[8] |= 0x04  # Metadata protection indication, preserving padding.
        radiotap_fragment = bytearray(records[2]["bytes"])
        radiotap_fragment[8] |= 0x08  # Metadata fragmentation indication.
        unsafe_capture = directory / "opaque-and-bad-data.pcap"
        write_radiotap_capture(unsafe_capture, [protected, bad_fcs, radiotap_wep, radiotap_fragment])
        unsafe, _ = export_capture(executable, unsafe_capture, directory, "unsafe-data")
        check_originals(unsafe, read_records(unsafe_capture))
        for packet in unsafe["packets"]:
            assert packet["network_layer"]["version"] is None
            assert packet["wireless"]["network_payload_offset"] is None
        assert unsafe["packets"][0]["wireless"]["interpretation"] == "protected"
        assert unsafe["packets"][1]["wireless"]["fcs_validation"] == "reported_bad"
        assert unsafe["dns_messages"] == unsafe["tcp_connections"] == unsafe["tcp_streams"] == []

        # Unknown FCS must not lend its possible final four bytes to DNS's
        # QTYPE/QCLASS. The same datagram with four extra bytes is common to
        # both boundaries and remains analyzable without guessing the trailer.
        mac_header = bytearray(records[5]["bytes"][9:33])
        mac_header[1] &= ~0x04  # Clear More Fragments, keep fragment zero.
        raw_dns = mac_header + records[2]["bytes"][37:]
        unknown_capture = directory / "unknown-fcs-data.pcap"
        write_radiotap_capture(unknown_capture, [raw_dns, raw_dns + b"\x00" * 4], 105)
        unknown, _ = export_capture(executable, unknown_capture, directory, "unknown-fcs-data")
        ambiguous, common = unknown["packets"]
        assert ambiguous["wireless"]["fcs_presence"] == "unknown"
        assert ambiguous["wireless"]["ieee80211"]["body_status"] == "metadata_unavailable"
        assert ambiguous["network_layer"]["version"] is None
        assert common["wireless"]["fcs_presence"] == "unknown"
        assert common["wireless"]["body_end"] == len(raw_dns) + 4
        assert common["network_layer"]["version"] == 4
        assert len(unknown["dns_messages"]) == 1
        assert unknown["dns_messages"][0]["questions"][0]["name"] == "integrity.test"

        repeated_capture = directory / "repeated-radiotap-flags.pcap"
        repeated_header = bytes.fromhex("00000e00020000a0020000002060")
        write_radiotap_capture(repeated_capture, [repeated_header + records[2]["bytes"][9:]])
        repeated, _ = export_capture(executable, repeated_capture, directory, "repeated-flags")
        packet, = repeated["packets"]
        assert packet["wireless"]["fcs_validation"] == "reported_bad"
        assert packet["wireless"]["evidence_eligible"] is False
        assert packet["network_layer"]["version"] is None
        assert repeated["dns_messages"] == []

        truncated = directory / "truncated-record-header.pcap"
        truncated.write_bytes(integrity_fixture.read_bytes() + b"\x00")
        failed = subprocess.run([str(executable), str(truncated), "--quiet"], cwd=directory,
                                capture_output=True, text=True, timeout=20)
        assert failed.returncode == 1, (failed.stdout, failed.stderr)
        assert "Capture error:" in failed.stderr
        assert "1 completed, 1 incomplete" in failed.stdout
    print("CLI wireless integrity exports and original/derived accounting passed")


if __name__ == "__main__":
    main()
