#include "wirescope/analysis_engine.hpp"
#include "wirescope/wireless_interpretation.hpp"
#include "wirescope/wireless_reassembler.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using wirescope::InterpretationStatus;
using wirescope::MacAddress;

constexpr MacAddress ap{0x02U, 0U, 0U, 0U, 0U, 0xa1U};
constexpr MacAddress station{0x02U, 0U, 0U, 0U, 0U, 0x10U};
constexpr MacAddress other_ap{0x02U, 0U, 0U, 0U, 0U, 0xb2U};
constexpr MacAddress other_station{0x02U, 0U, 0U, 0U, 0U, 0x11U};
constexpr MacAddress broadcast{0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU};

void append_le16(Bytes& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
}

void append_be16(Bytes& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void append(Bytes& destination, const Bytes& source) {
    destination.insert(destination.end(), source.begin(), source.end());
}

void put_address(Bytes& bytes, std::size_t offset, const MacAddress& address) {
    assert(offset <= bytes.size() && address.size() <= bytes.size() - offset);
    std::copy(address.begin(), address.end(), bytes.begin() + static_cast<std::ptrdiff_t>(offset));
}

Bytes mac_header(std::uint16_t control, std::uint16_t sequence,
                 std::uint8_t fragment, const MacAddress& receiver,
                 const MacAddress& transmitter, const MacAddress& bssid) {
    assert(sequence < 4096U && fragment < 16U);
    Bytes bytes;
    append_le16(bytes, control);
    append_le16(bytes, 0U);
    bytes.insert(bytes.end(), receiver.begin(), receiver.end());
    bytes.insert(bytes.end(), transmitter.begin(), transmitter.end());
    bytes.insert(bytes.end(), bssid.begin(), bssid.end());
    append_le16(bytes, static_cast<std::uint16_t>((sequence << 4U) | fragment));
    return bytes;
}

Bytes management(std::uint8_t subtype, Bytes body, std::uint16_t sequence = 1U,
                 bool protected_frame = false, std::uint8_t fragment = 0U,
                 bool more = false) {
    const auto control = static_cast<std::uint16_t>(
        (static_cast<unsigned int>(subtype) << 4U) |
        (protected_frame ? 0x4000U : 0U) | (more ? 0x0400U : 0U));
    const bool request = subtype == 0U || subtype == 2U || subtype == 4U;
    auto bytes = mac_header(control, sequence, fragment,
        subtype == 8U ? broadcast : (request ? ap : station),
        request ? station : ap, ap);
    append(bytes, body);
    return bytes;
}

Bytes management_body(std::uint8_t subtype, std::uint16_t status = 0U) {
    Bytes body;
    switch (subtype) {
    case 0U: body.resize(4U, 0U); break;
    case 2U: body.resize(10U, 0U); break;
    case 1U: case 3U:
        append_le16(body, 1U);
        append_le16(body, status);
        append_le16(body, 0xc001U);
        return body;
    case 5U: case 8U: body.resize(12U, 0U); break;
    case 10U: case 12U:
        append_le16(body, 7U);
        return body;
    case 11U:
        append_le16(body, 2U);
        append_le16(body, 3U);
        append_le16(body, status);
        return body;
    default: assert(subtype == 4U); break;
    }
    append(body, Bytes{0U, 4U, 'B', 0U, 0xffU, 'S'});
    return body;
}

Bytes beacon(const Bytes& ssid, std::uint16_t sequence = 1U,
             bool protected_frame = false) {
    assert(ssid.size() <= 32U);
    Bytes body(12U, 0U);
    append(body, Bytes{0U, static_cast<std::uint8_t>(ssid.size())});
    append(body, ssid);
    return management(8U, std::move(body), sequence, protected_frame);
}

Bytes data_frame(const Bytes& payload, std::uint16_t sequence = 20U,
                 std::uint8_t fragment = 0U, bool more = false,
                 bool protected_frame = false,
                 std::optional<std::uint8_t> tid = std::nullopt,
                 bool padded = false) {
    const auto control = static_cast<std::uint16_t>(
        (tid ? 0x0188U : 0x0108U) | (more ? 0x0400U : 0U) |
        (protected_frame ? 0x4000U : 0U));
    auto bytes = mac_header(control, sequence, fragment, ap, station, ap);
    if (tid) append_le16(bytes, *tid);
    if (padded && bytes.size() % 4U != 0U) {
        bytes.insert(bytes.end(), 4U - bytes.size() % 4U, 0xa5U);
    }
    append(bytes, payload);
    return bytes;
}

Bytes radiotap(const Bytes& frame, std::optional<std::uint8_t> flags = 0U) {
    // Explicit flags=0 supplies known FCS absence for reassembly. nullopt does not.
    Bytes bytes{0U, 0U, static_cast<std::uint8_t>(flags ? 9U : 8U), 0U,
                static_cast<std::uint8_t>(flags ? 2U : 0U), 0U, 0U, 0U};
    if (flags) bytes.push_back(*flags);
    append(bytes, frame);
    return bytes;
}

Bytes repeated_radiotap_flags(const Bytes& frame, const Bytes& flags) {
    assert(!flags.empty() && flags.size() <= 3U);
    const auto length = static_cast<std::uint8_t>(4U + 5U * flags.size());
    Bytes bytes{0U, 0U, length, 0U};
    for (std::size_t index = 0U; index < flags.size(); ++index) {
        append(bytes, Bytes{2U, 0U, 0U,
            static_cast<std::uint8_t>(index + 1U < flags.size() ? 0xa0U : 0U)});
    }
    append(bytes, flags);
    append(bytes, frame);
    return bytes;
}

void append_ieee80211_crc32(Bytes& frame) {
    // Test-only trailer construction: production code deliberately performs no
    // CRC verification or FCS-presence inference from checksum coincidences.
    std::uint32_t crc = 0xffffffffU;
    for (const auto byte : frame) {
        crc ^= byte;
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            crc = (crc >> 1U) ^ ((crc & 1U) != 0U ? 0xedb88320U : 0U);
        }
    }
    crc = ~crc;
    for (unsigned int shift = 0U; shift < 32U; shift += 8U) {
        frame.push_back(static_cast<std::uint8_t>(crc >> shift));
    }
}

Bytes ipv4_msdu(std::uint8_t protocol, const Bytes& transport) {
    assert(transport.size() <= 65515U);
    Bytes ip{0x45U, 0U};
    append_be16(ip, static_cast<std::uint16_t>(20U + transport.size()));
    append(ip, Bytes{0U, 7U, 0x40U, 0U, 64U, protocol, 0U, 0U,
                     192U, 0U, 2U, 10U, 192U, 0U, 2U, 53U});
    std::uint32_t sum = 0U;
    for (std::size_t i = 0U; i < ip.size(); i += 2U) {
        sum += (static_cast<std::uint32_t>(ip[i]) << 8U) | ip[i + 1U];
    }
    while ((sum >> 16U) != 0U) sum = (sum & 0xffffU) + (sum >> 16U);
    const auto checksum = static_cast<std::uint16_t>(~sum);
    ip[10U] = static_cast<std::uint8_t>(checksum >> 8U);
    ip[11U] = static_cast<std::uint8_t>(checksum & 0xffU);
    append(ip, transport);
    Bytes msdu{0xaaU, 0xaaU, 3U, 0U, 0U, 0U, 8U, 0U};
    append(msdu, ip);
    return msdu;
}

Bytes dns_msdu() {
    const Bytes dns{0x42U, 0x42U, 1U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U,
                    9U, 'i', 'n', 't', 'e', 'g', 'r', 'i', 't', 'y',
                    4U, 't', 'e', 's', 't', 0U, 0U, 1U, 0U, 1U};
    Bytes udp;
    append_be16(udp, 53000U);
    append_be16(udp, 53U);
    append_be16(udp, static_cast<std::uint16_t>(8U + dns.size()));
    append_be16(udp, 0U);
    append(udp, dns);
    return ipv4_msdu(17U, udp);
}

Bytes http_msdu() {
    Bytes tcp;
    append_be16(tcp, 41000U);
    append_be16(tcp, 80U);
    append(tcp, Bytes{0U, 0U, 3U, 0xe9U, 0U, 0U, 0U, 0U,
                      0x50U, 0x18U, 0xffU, 0xffU, 0U, 0U, 0U, 0U});
    const std::string request = "GET /integrity HTTP/1.1\r\nHost: integrity.test\r\n\r\n";
    tcp.insert(tcp.end(), request.begin(), request.end());
    return ipv4_msdu(6U, tcp);
}

wirescope::CapturedPacket captured(Bytes bytes, std::uint64_t timestamp = 1000U,
                                  std::uint32_t link_type = 127U,
                                  std::optional<std::uint32_t> wire_length = std::nullopt) {
    wirescope::CapturedPacket packet;
    packet.link_type = wirescope::pcap_link_type(link_type);
    packet.timestamp_us = timestamp;
    packet.wire_length = wire_length.value_or(static_cast<std::uint32_t>(bytes.size()));
    packet.bytes = std::move(bytes);
    return packet;
}

std::uint64_t ingest(wirescope::AnalysisEngine& engine, Bytes bytes,
                     std::uint64_t timestamp = 1000U, std::uint32_t link_type = 127U,
                     std::optional<std::uint32_t> wire_length = std::nullopt) {
    const auto number = engine.next_packet_number();
    assert(engine.ingest(captured(std::move(bytes), timestamp, link_type, wire_length)));
    return number;
}

const wirescope::WirelessPacketInfo& wireless(const wirescope::PacketSummary& summary) {
    assert(summary.wireless && summary.wireless->ieee80211);
    return *summary.wireless;
}

void assert_no_network(const wirescope::PacketSummary& summary) {
    assert(!summary.ipv4 && !summary.ipv6);
    assert(summary.wireless && !summary.wireless->network_payload_offset);
}

void assert_no_applications(const wirescope::AnalysisEngine& engine) {
    assert(engine.dns_messages().empty());
    assert(engine.tcp_connections().size() == 0U);
    assert(engine.tcp_streams().streams().empty());
    assert(engine.application_streams().empty());
}

void assert_no_body_fields(const wirescope::Ieee80211Frame& frame) {
    assert(!frame.ssid);
    assert(!frame.management_status_code && !frame.management_reason_code);
    assert(!frame.authentication_algorithm && !frame.authentication_transaction);
}

void assert_same_relationship(const wirescope::WirelessDeviceRelationship& before,
                              const wirescope::WirelessDeviceRelationship& after) {
    assert(before.station == after.station && before.bssid == after.bssid);
    assert(before.state == after.state);
    assert(before.first_packet_number == after.first_packet_number);
    assert(before.last_packet_number == after.last_packet_number);
    assert(before.evidence_packet_numbers == after.evidence_packet_numbers);
    assert(before.evidence_kinds == after.evidence_kinds);
    assert(before.evidence_sequence_numbers == after.evidence_sequence_numbers);
    assert(before.evidence_retries == after.evidence_retries);
    assert(before.observed_evidence_count == after.observed_evidence_count);
    assert(before.pending_attempt_count == after.pending_attempt_count);
    assert(before.most_recent_attempt_sequence == after.most_recent_attempt_sequence);
    assert(before.most_recent_attempt_packet == after.most_recent_attempt_packet);
}

void test_protected_management_is_opaque() {
    wirescope::AnalysisEngine engine;
    for (const std::uint8_t subtype : std::array<std::uint8_t, 10>{
             0U, 1U, 2U, 3U, 4U, 5U, 8U, 10U, 11U, 12U}) {
        const auto body = management_body(subtype, 0x1234U);
        const auto clear = wirescope::parse_ieee80211_frame(management(subtype, body));
        assert(clear.status == wirescope::Ieee80211ParseStatus::Ok);
        assert(clear.body_status == InterpretationStatus::FullyInterpreted);
        if (subtype == 1U || subtype == 3U || subtype == 11U) {
            assert(clear.management_status_code == 0x1234U);
        }
        const auto frame = management(subtype, body, 123U, true);
        const auto parsed = wirescope::parse_ieee80211_frame(frame);
        assert(parsed.status == wirescope::Ieee80211ParseStatus::Ok);
        assert(parsed.header_complete && parsed.protected_frame);
        assert(parsed.sequence_number == 123U && parsed.fragment_number == 0U);
        assert(parsed.body_status == InterpretationStatus::Protected);
        assert(!parsed.body_reason.empty());
        assert_no_body_fields(parsed);
        const auto number = ingest(engine, radiotap(frame));
        const auto* record = engine.packet_by_number(number);
        assert(record != nullptr && record->captured.bytes == radiotap(frame));
        const auto& info = wireless(record->decoded);
        assert(info.interpretation == InterpretationStatus::Protected);
        assert_no_body_fields(*info.ieee80211);
    }
    assert(engine.wireless_relationship_evidence().empty());
    assert(engine.wireless_relationships().empty());
    for (const auto& bssid : engine.wireless_statistics().bssids) {
        assert(bssid.observed_ssids.empty());
    }

    // Arbitrary protected bytes are not malformed plaintext information elements.
    for (const Bytes& body : std::array<Bytes, 4>{Bytes{}, Bytes{0U},
             Bytes{0U, 32U, 'x'}, Bytes{0U, 0U, 0U, 0U}}) {
        const auto parsed = wirescope::parse_ieee80211_frame(management(8U, body, 1U, true));
        assert(parsed.status == wirescope::Ieee80211ParseStatus::Ok);
        assert(parsed.body_status == InterpretationStatus::Protected);
        assert_no_body_fields(parsed);
    }
}

void test_protected_responses_do_not_change_association_state() {
    wirescope::AnalysisEngine engine;
    ingest(engine, radiotap(management(0U, management_body(0U), 10U)));
    assert(engine.wireless_relationships().size() == 1U);
    assert(engine.wireless_relationships().front().state ==
           wirescope::WirelessRelationshipState::AttemptIncomplete);
    const auto pending = engine.wireless_relationships().front();
    const auto evidence_before = engine.wireless_relationship_evidence().size();
    for (const std::uint16_t status : std::array<std::uint16_t, 2>{0U, 17U}) {
        ingest(engine, radiotap(management(1U, management_body(1U, status), 11U, true)));
        assert(engine.wireless_relationship_evidence().size() == evidence_before);
        assert_same_relationship(pending, engine.wireless_relationships().front());
    }
    ingest(engine, radiotap(management(1U, management_body(1U, 0U), 12U)));
    assert(engine.wireless_relationships().front().state ==
           wirescope::WirelessRelationshipState::AssociationAccepted);
    const auto accepted = engine.wireless_relationships().front();
    const auto accepted_evidence = engine.wireless_relationship_evidence().size();
    for (const std::uint8_t subtype : std::array<std::uint8_t, 2>{10U, 12U}) {
        ingest(engine, radiotap(management(subtype, management_body(subtype), 13U, true)));
        assert(engine.wireless_relationship_evidence().size() == accepted_evidence);
        assert_same_relationship(accepted, engine.wireless_relationships().front());
    }
}

void test_malformed_and_fragmented_management_do_not_leak_fields() {
    wirescope::AnalysisEngine malformed;
    auto bytes = beacon(Bytes{'P', 'A', 'R', 'T', 'I', 'A', 'L'});
    append(bytes, Bytes{1U, 2U, 0x82U}); // Valid SSID precedes a malformed IE.
    ingest(malformed, radiotap(bytes));
    const auto& frame = *wireless(malformed.packets().back().decoded).ieee80211;
    assert(frame.status == wirescope::Ieee80211ParseStatus::MalformedInformationElement);
    assert(frame.body_status == InterpretationStatus::Malformed);
    assert_no_body_fields(frame);
    assert(malformed.wireless_relationship_evidence().empty());
    assert(malformed.wireless_statistics().bssids.empty());

    wirescope::AnalysisEngine fragments;
    for (const std::uint8_t subtype : std::array<std::uint8_t, 3>{1U, 8U, 12U}) {
        for (const std::uint8_t index : std::array<std::uint8_t, 2>{0U, 2U}) {
            ingest(fragments, radiotap(management(subtype, management_body(subtype),
                static_cast<std::uint16_t>(100U + subtype), false, index, index == 0U)));
            const auto& info = wireless(fragments.packets().back().decoded);
            assert(info.ieee80211->body_status == InterpretationStatus::FragmentPending);
            assert_no_body_fields(*info.ieee80211);
        }
    }
    assert(fragments.wireless_relationship_evidence().empty());
    assert(fragments.wireless_relationships().empty());
    for (const auto& bssid : fragments.wireless_statistics().bssids) {
        assert(bssid.observed_ssids.empty());
    }
}

void test_protected_data_never_enters_network_analysis() {
    wirescope::AnalysisEngine protected_engine;
    for (const Bytes& msdu : std::array<Bytes, 2>{dns_msdu(), http_msdu()}) {
        const auto bytes = data_frame(msdu, 50U, 0U, false, true);
        ingest(protected_engine, bytes, 1000U, 105U);
        assert_no_network(protected_engine.packets().back().decoded);
        assert(wireless(protected_engine.packets().back().decoded).interpretation ==
               InterpretationStatus::Protected);
        ingest(protected_engine, radiotap(bytes));
        assert_no_network(protected_engine.packets().back().decoded);
    }
    assert_no_applications(protected_engine);

    // Positive controls ensure the bait is actually decodable cleartext traffic.
    wirescope::AnalysisEngine clear;
    ingest(clear, radiotap(data_frame(dns_msdu())));
    ingest(clear, radiotap(data_frame(http_msdu())));
    assert(clear.dns_messages().size() == 1U);
    assert(clear.dns_messages().front().message.questions.front().name == "integrity.test");
    assert(clear.tcp_connections().size() == 1U);
    assert(clear.tcp_streams().streams().size() == 1U);
}

void test_individual_fragments_never_decapsulate_plausible_complete_payloads() {
    for (const Bytes& msdu : std::array<Bytes, 2>{dns_msdu(), http_msdu()}) {
        for (const std::uint8_t fragment : std::array<std::uint8_t, 2>{0U, 2U}) {
            wirescope::AnalysisEngine engine;
            // Even a whole valid datagram inside a fragment is not an MSDU.
            const auto frame = data_frame(msdu, 44U, fragment, fragment == 0U);
            ingest(engine, radiotap(frame));
            assert_no_network(engine.packets().back().decoded);
            assert(wireless(engine.packets().back().decoded).ieee80211->fragment_number == fragment);
            assert(engine.packets().back().wireless_fragment);
            assert(engine.wireless_reassembly().results().empty());
            assert_no_applications(engine);
            engine.finish_wireless_reassembly();
            assert(engine.wireless_reassembly().results().size() == 1U);
            assert(engine.wireless_reassembly().results().front().status == InterpretationStatus::Incomplete);
            assert(engine.wireless_reassembly().results().front().payload.empty());
        }
    }
}

void test_bad_fcs_is_retained_but_excluded_from_analysis() {
    wirescope::AnalysisEngine engine;
    for (const Bytes& frame : std::array<Bytes, 3>{
             beacon(Bytes{'B', 'A', 'D'}), data_frame(dns_msdu()), data_frame(http_msdu())}) {
        auto bytes = radiotap(frame, 0x50U);
        append(bytes, Bytes{0U, 0U, 0U, 0U});
        const auto original = bytes;
        ingest(engine, std::move(bytes));
        const auto& record = engine.packets().back();
        const auto& info = wireless(record.decoded);
        assert(record.captured.bytes == original);
        assert(info.fcs_presence == wirescope::FcsPresence::Present);
        assert(info.fcs_validation == wirescope::FcsValidation::ReportedBad);
        assert(info.captured_fcs_bytes == 4U && !info.evidence_eligible);
        assert_no_network(record.decoded);
        assert_no_body_fields(*info.ieee80211);
    }
    assert(engine.packets().size() == 3U);
    assert(engine.wireless_statistics().frame_counts.empty());
    assert(engine.wireless_statistics().bssids.empty());
    assert(engine.wireless_relationship_evidence().empty());
    assert(engine.wireless_devices().empty());
    assert(engine.wireless_relationships().empty());
    assert_no_applications(engine);
}

void test_repeated_flags_cannot_create_body_evidence_or_applications() {
    for (const auto& flags : std::array<Bytes, 10>{
             Bytes{0U, 0x40U}, Bytes{0x40U, 0U}, Bytes{0U, 0x04U}, Bytes{0x04U, 0U},
             Bytes{0U, 0x10U}, Bytes{0x10U, 0U}, Bytes{0U, 0x20U}, Bytes{0x20U, 0U},
             Bytes{0U, 0U, 0x40U}, Bytes{0U, 0U, 0x04U}}) {
        wirescope::AnalysisEngine engine;
        ingest(engine, radiotap(management(0U, management_body(0U))));
        const auto pending = engine.wireless_relationships().front();
        const auto evidence_count = engine.wireless_relationship_evidence().size();
        for (const auto& frame : std::array<Bytes, 4>{
                 beacon(Bytes{'U', 'N', 'S', 'A', 'F', 'E'}),
                 management(1U, management_body(1U, 0U)),
                 data_frame(dns_msdu()), data_frame(http_msdu())}) {
            const auto bytes = repeated_radiotap_flags(frame, flags);
            ingest(engine, bytes);
            const auto& record = engine.packets().back();
            assert(record.captured.bytes == bytes);
            assert(!wireless(record.decoded).evidence_eligible);
            assert_no_body_fields(*wireless(record.decoded).ieee80211);
            assert_no_network(record.decoded);
        }
        assert(engine.wireless_relationship_evidence().size() == evidence_count);
        assert_same_relationship(pending, engine.wireless_relationships().front());
        assert(engine.wireless_statistics().bssids.size() == 1U);
        assert(engine.wireless_statistics().bssids.front().packets == 1U);
        assert_no_applications(engine);
    }

    wirescope::AnalysisEngine agreeing;
    const auto frame = data_frame(dns_msdu(), 30U, 0U, false, false, 3U, true);
    ingest(agreeing, repeated_radiotap_flags(frame, Bytes{0x20U, 0x20U}));
    assert(agreeing.dns_messages().size() == 1U);
    assert(agreeing.dns_messages().front().message.questions.front().name == "integrity.test");
}

void test_unknown_fcs_management_cannot_use_trailer_as_response_or_ssid() {
    wirescope::AnalysisEngine engine;
    ingest(engine, radiotap(management(0U, management_body(0U), 10U)));
    const auto pending = engine.wireless_relationships().front();
    const auto evidence_count = engine.wireless_relationship_evidence().size();

    // The response contains only capability=0x415a plus its actual CRC32.
    // CRC bytes 00 00 c8 d3 must not supply a successful status and AID.
    const auto response = management(1U, Bytes{0x5aU, 0x41U, 0U, 0U, 0xc8U, 0xd3U});
    auto trailer_ssid = management(8U, Bytes(12U, 0U));
    append(trailer_ssid, Bytes{0U, 2U, 'N', 'O'});
    for (const auto& frame : std::array<Bytes, 2>{response, trailer_ssid}) {
        ingest(engine, frame, 1000U, 105U);
        ingest(engine, radiotap(frame, std::nullopt));
        for (std::size_t offset = 0U; offset < 2U; ++offset) {
            const auto& info = wireless(engine.packets()[engine.packets().size() - 1U - offset].decoded);
            assert(info.fcs_presence == wirescope::FcsPresence::Unknown);
            assert(info.interpretation == InterpretationStatus::MetadataUnavailable);
            assert(info.ieee80211->body_status == InterpretationStatus::MetadataUnavailable);
            assert_no_body_fields(*info.ieee80211);
            assert(info.evidence_eligible); // Common header only, not a management transaction.
        }
    }
    assert(engine.wireless_relationship_evidence().size() == evidence_count);
    assert_same_relationship(pending, engine.wireless_relationships().front());
    assert(engine.wireless_statistics().bssids.front().packets == 5U);

    // Positive raw control: complete supported fields are identical with either
    // trailer boundary. Keep that common evidence, without claiming FCS absence.
    auto common_response = management(1U, management_body(1U, 0U), 12U);
    append(common_response, Bytes{1U, 2U, 0x82U, 0x84U});
    ingest(engine, common_response, 1000U, 105U);
    const auto& common = wireless(engine.packets().back().decoded);
    assert(common.fcs_presence == wirescope::FcsPresence::Unknown && common.evidence_eligible);
    assert(common.ieee80211->management_status_code == 0U);
    assert(engine.wireless_relationships().front().state ==
           wirescope::WirelessRelationshipState::AssociationAccepted);
    assert(engine.wireless_relationship_evidence().size() == evidence_count + 1U);
}

void test_unknown_fcs_trailer_cannot_complete_network_or_application_bytes() {
    for (const auto& msdu : std::array<Bytes, 2>{dns_msdu(), http_msdu()}) {
        auto short_frame = data_frame(Bytes(msdu.begin(), msdu.end() - 4));
        append_ieee80211_crc32(short_frame);
        wirescope::AnalysisEngine unknown;
        ingest(unknown, short_frame, 1000U, 105U);
        ingest(unknown, radiotap(short_frame, std::nullopt));
        for (const auto& record : unknown.packets()) {
            const auto& info = wireless(record.decoded);
            assert_no_network(record.decoded);
            assert(info.fcs_presence == wirescope::FcsPresence::Unknown);
            assert(info.interpretation == InterpretationStatus::MetadataUnavailable);
            assert(info.ieee80211->body_status == InterpretationStatus::MetadataUnavailable);
            assert(info.evidence_eligible && info.body_end == record.captured.bytes.size());
            assert(info.captured_fcs_bytes == 0U);
        }
        assert_no_applications(unknown);

        // These are genuinely dangerous candidates: treating every byte as body
        // lets the CRC satisfy the declared IP/UDP/TCP length and enter state.
        wirescope::AnalysisEngine asserted_absent;
        ingest(asserted_absent, short_frame, 1000U, 0x04000069U);
        assert(asserted_absent.packets().back().decoded.ipv4);
        if (msdu == dns_msdu()) {
            assert(asserted_absent.dns_messages().size() == 1U);
            assert(asserted_absent.dns_messages().front().message.questions.front().name == "integrity.test");
        } else {
            assert(asserted_absent.tcp_connections().size() == 1U);
            assert(asserted_absent.tcp_streams().streams().size() == 1U);
        }

        // Preserve raw application analysis when self lengths establish all
        // required bytes in the common body before the possible trailer.
        auto complete = data_frame(msdu);
        append(complete, Bytes{0xeeU, 0xeeU, 0xeeU, 0xeeU});
        wirescope::AnalysisEngine common;
        ingest(common, complete, 1000U, 105U);
        const auto& info = wireless(common.packets().back().decoded);
        assert(info.fcs_presence == wirescope::FcsPresence::Unknown && info.evidence_eligible);
        assert(info.interpretation == InterpretationStatus::PartiallyInterpreted);
        if (msdu == dns_msdu()) {
            assert(common.dns_messages().size() == 1U);
        } else {
            assert(common.tcp_connections().size() == 1U);
            assert(!common.application_streams().empty());
        }
    }
}

void test_radiotap_padding_and_partial_fcs_boundaries() {
    wirescope::AnalysisEngine padded;
    const auto bytes = radiotap(data_frame(dns_msdu(), 30U, 0U, false, false, 3U, true), 0x20U);
    ingest(padded, bytes);
    const auto& record = padded.packets().back();
    const auto& info = wireless(record.decoded);
    assert(record.captured.bytes == bytes);
    assert(info.data_padding && info.frame_offset == 9U);
    assert(info.ieee80211->header_length == 26U);
    assert(info.ieee80211->payload_offset == 28U);
    assert(info.body_offset == 37U && info.network_payload_offset == 45U);
    assert(info.fcs_presence == wirescope::FcsPresence::Absent);
    assert(info.ieee80211->qos_tid == 3U);
    assert(padded.dns_messages().size() == 1U);
    assert(padded.dns_messages().front().message.questions.front().name == "integrity.test");

    const Bytes ssid{'F', 'C', 'S'};
    auto full = radiotap(beacon(ssid), 0x10U);
    const auto body_end = full.size();
    append(full, Bytes{0U, 0U, 0xffU, 0xffU});
    for (std::size_t missing = 0U; missing <= 4U; ++missing) {
        const Bytes prefix(full.begin(), full.end() - static_cast<std::ptrdiff_t>(missing));
        const auto decoded = wirescope::decode_packet(wirescope::pcap_link_type(127U),
            prefix, full.size());
        const auto& fcs = wireless(decoded);
        assert(decoded.captured_length == prefix.size() && decoded.wire_length == full.size());
        assert(fcs.captured_fcs_bytes == 4U - missing);
        assert(fcs.body_end == body_end && fcs.body_complete);
        assert(fcs.ieee80211->ssid == ssid);
        assert(fcs.fcs_presence == wirescope::FcsPresence::Present);
        assert(fcs.fcs_validation != wirescope::FcsValidation::ReportedBad);
    }
    const Bytes cut_body(full.begin(), full.end() - 5);
    const auto incomplete = wirescope::decode_packet(wirescope::pcap_link_type(127U),
        cut_body, full.size());
    assert(!wireless(incomplete).body_complete);
    assert(wireless(incomplete).captured_fcs_bytes == 0U);
    assert(!wireless(incomplete).evidence_eligible);
    assert(!wireless(incomplete).ieee80211->ssid);

    const auto unknown_bytes = radiotap(beacon(ssid), std::nullopt);
    const auto unknown = wirescope::decode_packet(wirescope::pcap_link_type(127U),
        unknown_bytes, unknown_bytes.size());
    assert(wireless(unknown).fcs_presence == wirescope::FcsPresence::Unknown);
    assert(wireless(unknown).interpretation == InterpretationStatus::MetadataUnavailable);
    assert(!wireless(unknown).ieee80211->ssid && wireless(unknown).evidence_eligible);
    auto common_ssid_frame = beacon(ssid);
    append(common_ssid_frame, Bytes{1U, 2U, 0x82U, 0x84U});
    const auto common_ssid_bytes = radiotap(common_ssid_frame, std::nullopt);
    const auto common_ssid = wirescope::decode_packet(wirescope::pcap_link_type(127U),
        common_ssid_bytes, common_ssid_bytes.size());
    assert(wireless(common_ssid).fcs_presence == wirescope::FcsPresence::Unknown);
    assert(wireless(common_ssid).ieee80211->ssid == ssid && wireless(common_ssid).evidence_eligible);

    Bytes unknown_layout{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U, 1U, 0U, 0U, 0U};
    append(unknown_layout, beacon(ssid));
    const auto unsupported = wirescope::decode_packet(wirescope::pcap_link_type(127U),
        unknown_layout, unknown_layout.size());
    assert(unsupported.wireless && unsupported.wireless->radiotap);
    assert(unsupported.wireless->radiotap->status == wirescope::RadiotapParseStatus::UnsupportedField);
    assert(!unsupported.wireless->ieee80211);
    assert_no_network(unsupported);

    // Every capture cut before the padded body is complete stays outside DNS/TCP.
    for (std::size_t length = 0U; length < bytes.size(); ++length) {
        wirescope::AnalysisEngine truncated;
        ingest(truncated, Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(length)),
            1000U, 127U, static_cast<std::uint32_t>(bytes.size()));
        assert(truncated.packets().size() == 1U);
        assert(truncated.packets().front().captured.bytes.size() == length);
        assert_no_applications(truncated);
    }
}

std::array<Bytes, 3> fragment_frames(const Bytes& msdu, std::uint16_t sequence = 77U,
                                   std::optional<std::uint8_t> tid = std::nullopt) {
    assert(msdu.size() > 31U);
    return {radiotap(data_frame(Bytes(msdu.begin(), msdu.begin() + 11), sequence,
                               0U, true, false, tid)),
            radiotap(data_frame(Bytes(msdu.begin() + 11, msdu.begin() + 31), sequence,
                               1U, true, false, tid)),
            radiotap(data_frame(Bytes(msdu.begin() + 31, msdu.end()), sequence,
                               2U, false, false, tid))};
}

void observe(wirescope::WirelessReassembler& reassembler, const Bytes& bytes,
             std::uint64_t number, std::uint64_t timestamp) {
    const auto packet = captured(bytes, timestamp);
    const auto decoded = wirescope::decode_packet(packet.link_type, packet.bytes, packet.wire_length);
    assert_no_network(decoded);
    const auto observation = reassembler.observe(number, packet, decoded);
    assert(observation);
    assert(!observation->reason.empty());
}

void assert_reassembled_dns(const wirescope::WirelessReassemblyResult& result,
                            const std::vector<std::uint64_t>& packet_numbers) {
    assert(result.status == InterpretationStatus::FragmentReassembled);
    assert(result.payload == dns_msdu());
    assert(result.packet_numbers == packet_numbers);
    assert(result.missing_fragments.empty());
    assert(result.transmitter == station && result.receiver == ap);
    assert(result.decoded && result.decoded->ipv4 && result.decoded->ipv4->transport);
    assert(result.decoded->ipv4->source_address == "192.0.2.10");
    assert(result.decoded->ipv4->destination_address == "192.0.2.53");
    const auto* udp = std::get_if<wirescope::UdpInfo>(&*result.decoded->ipv4->transport);
    assert(udp != nullptr && udp->source_port == 53000U && udp->destination_port == 53U);
}

void test_repeated_flags_cannot_complete_fragment_chains() {
    const auto frames = fragment_frames(dns_msdu());
    const Bytes middle_mac(frames[1U].begin() + 9, frames[1U].end());
    for (const auto& flags : std::array<Bytes, 8>{
             Bytes{0U, 0x40U}, Bytes{0x40U, 0U}, Bytes{0U, 0x04U}, Bytes{0x04U, 0U},
             Bytes{0U, 0x10U}, Bytes{0x10U, 0U}, Bytes{0U, 0x20U}, Bytes{0x20U, 0U}}) {
        wirescope::AnalysisEngine engine;
        ingest(engine, frames[0U]);
        ingest(engine, repeated_radiotap_flags(middle_mac, flags));
        assert(!wireless(engine.packets().back().decoded).evidence_eligible);
        ingest(engine, frames[2U]);
        engine.finish_wireless_reassembly();
        assert(engine.wireless_reassembly().counters().completed == 0U);
        assert(!engine.wireless_reassembly().results().empty());
        for (const auto& result : engine.wireless_reassembly().results()) {
            assert(result.status != InterpretationStatus::FragmentReassembled);
            assert(result.payload.empty() && !result.decoded);
        }
        assert_no_applications(engine);
    }

    wirescope::AnalysisEngine agreeing;
    for (const auto& frame : frames) {
        const Bytes mac(frame.begin() + 9, frame.end());
        ingest(agreeing, repeated_radiotap_flags(mac, Bytes{0U, 0U, 0U}));
    }
    assert(agreeing.wireless_reassembly().results().size() == 1U);
    assert_reassembled_dns(agreeing.wireless_reassembly().results().front(), {1U, 2U, 3U});
    assert_no_applications(agreeing);
}

void test_engine_zero_history_keeps_invalidating_trigger_and_expiry_progress() {
    const auto frames = fragment_frames(dns_msdu());
    wirescope::AnalysisRetentionPolicy policy;
    policy.max_packet_records = 0U;
    wirescope::AnalysisEngine no_history(300'000'000U, policy);
    for (std::size_t index = 0U; index < frames.size(); ++index) {
        ingest(no_history, frames[index], 100U + index);
    }
    assert(no_history.packets().empty());
    assert(no_history.counters().packet_records_not_retained == 3U);
    assert(no_history.wireless_reassembly().results().size() == 1U);
    assert_reassembled_dns(no_history.wireless_reassembly().results().front(), {1U, 2U, 3U});
    const auto id = no_history.wireless_reassembly().results().front().id;
    auto conflict = frames[1U];
    conflict.back() ^= 1U;
    const auto trigger = ingest(no_history, conflict, 103U);
    assert(no_history.packets().empty() && no_history.packet_by_number(trigger) == nullptr);
    assert(no_history.wireless_reassembly().results().size() == 1U);
    const auto& invalidated = no_history.wireless_reassembly().results().front();
    assert(invalidated.id == id && invalidated.status == InterpretationStatus::Malformed);
    assert(invalidated.trigger_packet_number == trigger && invalidated.trigger_fragment_number == 1U);
    assert(invalidated.packet_numbers == std::vector<std::uint64_t>({1U, 2U, 3U}));
    assert(invalidated.payload.empty() && !invalidated.decoded);
    assert_no_applications(no_history);

    policy.wireless_reassembly.lifetime_us = 100U;
    wirescope::AnalysisEngine expiring(300'000'000U, policy);
    ingest(expiring, frames[0U], 100U);
    assert(expiring.expire_idle_connections(199U) == 0U);
    assert(expiring.expire_idle_connections(200U) == 1U);
    assert(expiring.wireless_reassembly().session_count() == 0U);
    assert(expiring.wireless_reassembly().results().size() == 1U);
    assert(expiring.wireless_reassembly().results().front().status == InterpretationStatus::Incomplete);
    assert_no_applications(expiring);

    wirescope::AnalysisEngine queued;
    const auto msdu = dns_msdu();
    ingest(queued, radiotap(data_frame(Bytes(msdu.begin(), msdu.begin() + 11),
        90U, 0U, true)), 100U);
    assert(queued.expire_idle_connections(150U) == 0U);
    ingest(queued, radiotap(data_frame(Bytes(msdu.begin() + 11, msdu.end()),
        90U, 1U, false)), 120U);
    assert(queued.wireless_reassembly().results().size() == 1U);
    assert_reassembled_dns(queued.wireless_reassembly().results().front(), {1U, 2U});
    assert_no_applications(queued);
}

void test_reassembly_all_orders_and_retry_duplicates() {
    const auto frames = fragment_frames(dns_msdu());
    std::array<std::size_t, 3> order{0U, 1U, 2U};
    do {
        wirescope::WirelessReassembler reassembler;
        std::vector<std::uint64_t> source_ids(3U);
        for (std::size_t position = 0U; position < order.size(); ++position) {
            source_ids[order[position]] = static_cast<std::uint64_t>(position + 1U);
            observe(reassembler, frames[order[position]], position + 1U, 1000U + position);
            if (position < 2U) assert(reassembler.results().empty());
        }
        assert(reassembler.results().size() == 1U);
        assert_reassembled_dns(reassembler.results().front(), source_ids);
        assert(reassembler.counters().completed == 1U);
        // Completed identities retain bounded original bytes to detect late conflicts.
        assert(reassembler.buffered_bytes() == dns_msdu().size());
        assert(reassembler.buffered_fragments() == 3U);
        reassembler.finish();
        reassembler.finish();
        assert(reassembler.results().size() == 1U);
        reassembler.expire(1'001'002U);
        assert(reassembler.buffered_bytes() == 0U && reassembler.buffered_fragments() == 0U);
    } while (std::next_permutation(order.begin(), order.end()));

    wirescope::WirelessReassembler duplicate;
    observe(duplicate, frames[0U], 1U, 1000U);
    const auto buffered = duplicate.buffered_bytes();
    auto retry = frames[0U];
    retry[10U] |= 0x08U; // Retry in MAC frame control, after nine-byte Radiotap.
    observe(duplicate, retry, 2U, 1001U);
    assert(duplicate.buffered_bytes() == buffered && duplicate.buffered_fragments() == 1U);
    observe(duplicate, frames[1U], 3U, 1002U);
    observe(duplicate, frames[2U], 4U, 1003U);
    auto last_retry = frames[2U];
    last_retry[10U] |= 0x08U;
    observe(duplicate, last_retry, 5U, 1004U);
    assert(duplicate.results().size() == 1U);
    assert_reassembled_dns(duplicate.results().front(), {1U, 3U, 4U});
    assert(duplicate.counters().completed == 1U && duplicate.counters().duplicates == 2U);
}

void test_reassembly_missing_conflicting_and_isolated_keys() {
    const auto frames = fragment_frames(dns_msdu());
    wirescope::WirelessReassembler missing;
    observe(missing, frames[0U], 1U, 1000U);
    observe(missing, frames[2U], 2U, 1001U);
    assert(missing.results().empty());
    missing.finish();
    assert(missing.results().size() == 1U);
    const auto& incomplete = missing.results().front();
    assert(incomplete.status == InterpretationStatus::Incomplete);
    assert(incomplete.payload.empty() && !incomplete.decoded);
    assert(incomplete.packet_numbers == std::vector<std::uint64_t>({1U, 2U}));
    assert(incomplete.missing_fragments == Bytes{1U});
    assert(!incomplete.reason.empty());
    assert(missing.counters().completed == 0U && missing.counters().incomplete == 1U);

    wirescope::WirelessReassembler conflict;
    observe(conflict, frames[0U], 1U, 1000U);
    auto changed = frames[0U];
    changed.back() ^= 1U;
    observe(conflict, changed, 2U, 1001U);
    observe(conflict, frames[1U], 3U, 1002U);
    observe(conflict, frames[2U], 4U, 1003U);
    assert(conflict.counters().ambiguous == 1U && conflict.counters().completed == 0U);
    assert(conflict.buffered_bytes() == 0U);
    assert(!conflict.results().empty());
    for (const auto& result : conflict.results()) {
        assert(result.status != InterpretationStatus::FragmentReassembled);
        assert(result.payload.empty() && !result.decoded && !result.reason.empty());
    }

    wirescope::WirelessReassembler stations;
    auto peer = frames;
    for (auto& bytes : peer) put_address(bytes, 19U, other_station);
    for (std::size_t i = 0U; i < frames.size(); ++i) {
        observe(stations, frames[i], i * 2U + 1U, 1000U + i * 2U);
        observe(stations, peer[i], i * 2U + 2U, 1001U + i * 2U);
    }
    assert(stations.counters().completed == 2U && stations.results().size() == 2U);
    assert(stations.results()[0U].packet_numbers == std::vector<std::uint64_t>({1U, 3U, 5U}));
    assert(stations.results()[1U].packet_numbers == std::vector<std::uint64_t>({2U, 4U, 6U}));
    assert(stations.results()[1U].transmitter == other_station);

    wirescope::WirelessReassembler qos;
    const auto tid_one = fragment_frames(dns_msdu(), 77U, 1U);
    const auto tid_two = fragment_frames(dns_msdu(), 77U, 2U);
    for (std::size_t i = 0U; i < frames.size(); ++i) {
        observe(qos, tid_one[i], i * 2U + 1U, 1000U + i * 2U);
        observe(qos, tid_two[i], i * 2U + 2U, 1001U + i * 2U);
    }
    assert(qos.counters().completed == 2U && qos.results().size() == 2U);
    assert(qos.results()[0U].qos_tid == 1U && qos.results()[1U].qos_tid == 2U);

    // Same TA/RA/sequence with contradictory BSSID must fail closed, not splice.
    wirescope::WirelessReassembler bssid_conflict;
    observe(bssid_conflict, frames[0U], 1U, 1000U);
    auto wrong_bssid = frames[1U];
    put_address(wrong_bssid, 25U, other_ap);
    observe(bssid_conflict, wrong_bssid, 2U, 1001U);
    observe(bssid_conflict, frames[2U], 3U, 1002U);
    assert(bssid_conflict.counters().completed == 0U);
    assert(bssid_conflict.counters().ambiguous == 1U);
}

void test_unreliable_fragments_cannot_complete_plaintext_chains() {
    const auto frames = fragment_frames(dns_msdu());
    auto protected_middle = frames[1U];
    protected_middle[10U] |= 0x40U;
    auto bad_fcs_middle = frames[1U];
    bad_fcs_middle[8U] = 0x40U; // Reported bad without claiming a captured FCS.
    const Bytes middle_mac(frames[1U].begin() + 9, frames[1U].end());
    const auto unknown_fcs_middle = radiotap(middle_mac, std::nullopt);
    for (const auto& tainted : std::array<Bytes, 3>{
             protected_middle, bad_fcs_middle, unknown_fcs_middle}) {
        wirescope::WirelessReassembler reassembler;
        observe(reassembler, frames[0U], 1U, 1000U);
        observe(reassembler, tainted, 2U, 1001U);
        observe(reassembler, frames[2U], 3U, 1002U);
        assert(reassembler.counters().completed == 0U);
        assert(reassembler.buffered_bytes() == 0U);
        assert(!reassembler.results().empty());
        for (const auto& result : reassembler.results()) {
            assert(result.status == InterpretationStatus::Incomplete);
            assert(result.payload.empty() && !result.decoded);
            assert(!result.reason.empty());
        }
    }

    wirescope::WirelessReassembler truncated;
    observe(truncated, frames[0U], 1U, 1000U);
    auto prefix = frames[1U];
    prefix.pop_back();
    const auto packet = captured(prefix, 1001U, 127U,
        static_cast<std::uint32_t>(frames[1U].size()));
    const auto decoded = wirescope::decode_packet(packet.link_type, packet.bytes, packet.wire_length);
    assert_no_network(decoded);
    const auto observation = truncated.observe(2U, packet, decoded);
    assert(observation && observation->status == InterpretationStatus::Incomplete);
    observe(truncated, frames[2U], 3U, 1002U);
    assert(truncated.counters().completed == 0U && truncated.buffered_bytes() == 0U);

    // An identical observation without Retry is not proof of a duplicate: it
    // could instead be sequence reuse. Keep the ambiguity visible and unusable.
    wirescope::WirelessReassembler no_retry;
    observe(no_retry, frames[0U], 1U, 1000U);
    observe(no_retry, frames[0U], 2U, 1001U);
    observe(no_retry, frames[1U], 3U, 1002U);
    observe(no_retry, frames[2U], 4U, 1003U);
    assert(no_retry.counters().ambiguous == 1U && no_retry.counters().completed == 0U);
    assert(no_retry.results().size() == 1U);
    assert(no_retry.results().front().status == InterpretationStatus::Malformed);
    assert(no_retry.results().front().payload.empty());
}

void test_reassembly_expiry_limits_and_reset() {
    const auto frames = fragment_frames(dns_msdu());
    wirescope::WirelessReassemblyLimits limits;
    limits.lifetime_us = 100U;
    wirescope::WirelessReassembler expiry(limits);
    observe(expiry, frames[0U], 1U, 1000U);
    auto retry = frames[0U];
    retry[10U] |= 0x08U;
    observe(expiry, retry, 2U, 1099U); // Duplicate does not extend fixed lifetime.
    expiry.expire(1099U);
    assert(expiry.results().empty());
    expiry.expire(1100U);
    assert(expiry.results().size() == 1U);
    assert(expiry.results().front().status == InterpretationStatus::Incomplete);
    assert(expiry.buffered_bytes() == 0U && expiry.buffered_fragments() == 0U);
    observe(expiry, frames[1U], 3U, 1101U);
    observe(expiry, frames[2U], 4U, 1102U);
    assert(expiry.counters().completed == 0U);
    expiry.clear();
    assert(expiry.results().empty() && expiry.session_count() == 0U);
    assert(expiry.buffered_bytes() == 0U && expiry.buffered_fragments() == 0U);
    assert(expiry.counters().completed == 0U && expiry.counters().incomplete == 0U);
    for (std::size_t i = 0U; i < frames.size(); ++i) observe(expiry, frames[i], i + 1U, 10U + i);
    assert(expiry.counters().completed == 1U);

    for (std::size_t boundary = 0U; boundary < 4U; ++boundary) {
        wirescope::WirelessReassemblyLimits bounded;
        if (boundary == 0U) bounded.max_sessions = 0U;
        if (boundary == 1U) bounded.max_fragments = 1U;
        if (boundary == 2U) bounded.max_buffered_bytes = 11U;
        if (boundary == 3U) bounded.max_msdu_bytes = 11U;
        wirescope::WirelessReassembler reassembler(bounded);
        for (std::size_t i = 0U; i < frames.size(); ++i) {
            observe(reassembler, frames[i], i + 1U, 1000U + i);
            assert(reassembler.session_count() <= bounded.max_sessions);
            assert(reassembler.buffered_fragments() <= bounded.max_fragments);
            assert(reassembler.buffered_bytes() <= bounded.max_buffered_bytes);
        }
        assert(reassembler.counters().completed == 0U);
        assert(reassembler.counters().resource_rejected > 0U);
    }

    wirescope::WirelessReassemblyLimits retained;
    retained.max_results = 1U;
    retained.max_result_bytes = 8192U;
    wirescope::WirelessReassembler history(retained);
    std::uint64_t packet_number = 0U;
    for (const std::uint16_t sequence : std::array<std::uint16_t, 2>{4095U, 0U}) {
        const auto chain = fragment_frames(dns_msdu(), sequence);
        for (std::size_t i = 0U; i < chain.size(); ++i) {
            ++packet_number;
            observe(history, chain[i], packet_number, 1000U + packet_number);
        }
    }
    assert(history.counters().completed == 2U);
    assert(history.results().size() == 1U && history.counters().results_evicted == 1U);
    assert(history.results().front().sequence_number == 0U);
    assert(history.results().front().payload == dns_msdu());

    // Result budgets cover owned metadata as well as payload. A one-byte budget
    // cannot retain even an incomplete result; this must be counted, not bypassed.
    retained.max_result_bytes = 1U;
    wirescope::WirelessReassembler byte_limited(retained);
    for (std::size_t i = 0U; i < frames.size(); ++i) {
        observe(byte_limited, frames[i], i + 1U, 1000U + i);
    }
    assert(byte_limited.counters().completed == 1U);
    assert(byte_limited.results().empty() && byte_limited.counters().results_evicted == 1U);
}

void test_engine_derived_data_is_separate_from_packet_history() {
    wirescope::AnalysisRetentionPolicy policy;
    policy.max_packet_records = 1U;
    policy.wireless_reassembly.lifetime_us = 1000U;
    wirescope::AnalysisEngine engine(300'000'000U, policy);
    const auto frames = fragment_frames(dns_msdu());
    std::uint64_t wire_bytes = 0U;
    const std::array<std::size_t, 3> order{0U, 2U, 1U};
    for (std::size_t position = 0U; position < order.size(); ++position) {
        const auto& bytes = frames[order[position]];
        wire_bytes += bytes.size();
        const auto number = ingest(engine, bytes, 100U + position);
        const auto* record = engine.packet_by_number(number);
        assert(record != nullptr && record->captured.bytes == bytes);
        assert(record->captured.timestamp_us == 100U + position);
        assert(record->decoded.captured_length == bytes.size());
        assert(record->decoded.wire_length == bytes.size());
        assert(record->wireless_fragment && record->wireless_fragment->reassembly_id != 0U);
        assert_no_network(record->decoded);
    }
    assert(engine.packets().size() == 1U && engine.packets().front().number == 3U);
    assert(engine.packet_by_number(1U) == nullptr && engine.packet_by_number(2U) == nullptr);
    assert(engine.counters().packets_analyzed == 3U && engine.total_wire_bytes() == wire_bytes);
    assert(engine.counters().packet_records_evicted == 2U);
    assert(engine.wireless_reassembly().results().size() == 1U);
    assert_reassembled_dns(engine.wireless_reassembly().results().front(), {1U, 3U, 2U});
    assert_no_applications(engine);

    engine.clear();
    assert(engine.wireless_reassembly().results().empty());
    assert(engine.wireless_reassembly().session_count() == 0U);
    assert(engine.next_packet_number() == 1U);
    ingest(engine, frames[0U], 100U);
    engine.expire_wireless_fragments(1099U);
    assert(engine.wireless_reassembly().results().empty());
    engine.expire_wireless_fragments(1100U);
    assert(engine.wireless_reassembly().results().size() == 1U);
    assert(engine.wireless_reassembly().results().front().status == InterpretationStatus::Incomplete);
    engine.clear();
    ingest(engine, frames[0U], 100U);
    engine.finish_wireless_reassembly();
    engine.finish_wireless_reassembly();
    assert(engine.wireless_reassembly().results().size() == 1U);
    assert(engine.wireless_reassembly().results().front().status == InterpretationStatus::Incomplete);
}

void test_synthetic_integrity_fixture() {
    wirescope::AnalysisEngine engine;
    std::vector<wirescope::CapturedPacket> originals;
    std::string error;
    const bool read = wirescope::read_pcap_file(
        std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-integrity-demo.pcap",
        [&](const wirescope::CapturedPacket& packet) {
            originals.push_back(packet);
            assert(engine.ingest(packet));
            return true;
        }, error);
    if (!read) std::cerr << "Integrity fixture read failed: " << error << '\n';
    assert(read && error.empty());
    assert(engine.packets().size() == 9U && originals.size() == 9U);
    for (std::size_t i = 0U; i < originals.size(); ++i) {
        const auto& record = engine.packets()[i];
        assert(record.number == i + 1U);
        assert(record.captured.bytes == originals[i].bytes);
        assert(record.captured.link_type == wirescope::pcap_link_type(127U));
        assert(record.captured.timestamp_us == 1'000'000U + i * 1000U);
        assert(record.captured.wire_length == originals[i].wire_length);
    }
    for (const std::size_t index : std::array<std::size_t, 2>{0U, 1U}) {
        const auto& info = wireless(engine.packets()[index].decoded);
        assert(info.interpretation == InterpretationStatus::Protected);
        assert_no_body_fields(*info.ieee80211);
    }
    assert(engine.dns_messages().size() == 1U);
    assert(engine.dns_messages().front().packet_number == 3U);
    assert(engine.dns_messages().front().message.questions.front().name == "integrity.test");
    assert(wireless(engine.packets()[2U].decoded).network_payload_offset == 45U);
    const auto& partial = wireless(engine.packets()[3U].decoded);
    assert(partial.captured_fcs_bytes == 2U && partial.body_complete);
    assert(partial.ieee80211->ssid == Bytes({'I', 'n', 't', 'e', 'g', 'r', 'i', 't', 'y'}));
    assert(engine.packets()[3U].captured.wire_length == originals[3U].bytes.size() + 2U);
    assert(wireless(engine.packets()[4U].decoded).fcs_validation == wirescope::FcsValidation::ReportedBad);
    assert_no_network(engine.packets()[4U].decoded);
    for (std::size_t i = 5U; i < 9U; ++i) {
        assert_no_network(engine.packets()[i].decoded);
        assert(engine.packets()[i].wireless_fragment);
    }
    assert(engine.wireless_reassembly().results().size() == 1U);
    assert_reassembled_dns(engine.wireless_reassembly().results().front(), {6U, 8U, 7U});
    assert(engine.tcp_connections().size() == 0U && engine.tcp_streams().streams().empty());
    const auto& statistics = engine.wireless_statistics();
    assert(statistics.bssids.size() == 1U && statistics.bssids.front().bssid == ap);
    assert(statistics.bssids.front().observed_ssids ==
           std::vector<Bytes>({Bytes{'I', 'n', 't', 'e', 'g', 'r', 'i', 't', 'y'}}));
    for (const auto& evidence : engine.wireless_relationship_evidence()) {
        assert(evidence.packet_number != 1U && evidence.packet_number != 2U && evidence.packet_number != 5U);
    }
    engine.finish_wireless_reassembly();
    assert(engine.wireless_reassembly().results().size() == 2U);
    const auto& pending = engine.wireless_reassembly().results().back();
    assert(pending.status == InterpretationStatus::Incomplete);
    assert(pending.packet_numbers == std::vector<std::uint64_t>{9U});
    assert(pending.payload.empty() && !pending.decoded);
    assert(engine.counters().packets_analyzed == 9U && engine.packets().size() == 9U);
    assert(engine.dns_messages().size() == 1U);
}

} // namespace

int main() {
    test_protected_management_is_opaque();
    test_protected_responses_do_not_change_association_state();
    test_malformed_and_fragmented_management_do_not_leak_fields();
    test_protected_data_never_enters_network_analysis();
    test_individual_fragments_never_decapsulate_plausible_complete_payloads();
    test_bad_fcs_is_retained_but_excluded_from_analysis();
    test_repeated_flags_cannot_create_body_evidence_or_applications();
    test_unknown_fcs_management_cannot_use_trailer_as_response_or_ssid();
    test_unknown_fcs_trailer_cannot_complete_network_or_application_bytes();
    test_radiotap_padding_and_partial_fcs_boundaries();
    test_repeated_flags_cannot_complete_fragment_chains();
    test_engine_zero_history_keeps_invalidating_trigger_and_expiry_progress();
    test_reassembly_all_orders_and_retry_duplicates();
    test_reassembly_missing_conflicting_and_isolated_keys();
    test_unreliable_fragments_cannot_complete_plaintext_chains();
    test_reassembly_expiry_limits_and_reset();
    test_engine_derived_data_is_separate_from_packet_history();
    test_synthetic_integrity_fixture();
    std::cout << "Wireless integrity tests passed.\n";
}
