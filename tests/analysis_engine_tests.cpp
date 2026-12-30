#include "wirescope/analysis_engine.hpp"

#include <algorithm>
#include <cassert>
#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace {

void load_capture(const std::string& path, wirescope::AnalysisEngine& engine,
                  std::optional<std::uint32_t> synthetic_link_override = std::nullopt) {
    std::string error;
    const bool ok = wirescope::read_pcap_file(
        path,
        [&engine, synthetic_link_override](const wirescope::CapturedPacket& packet) {
            auto input = packet;
            // Explicit test-only replay, not a correction to capture metadata.
            // Original unknown-boundary fixtures are tested separately below.
            if (synthetic_link_override)
                input.link_type = wirescope::pcap_link_type(*synthetic_link_override);
            assert(engine.ingest(std::move(input)));
            return true;
        },
        error
    );
    if (!ok) {
        std::cerr << "Could not read fixture: " << path << ": " << error << '\n';
    }
    assert(ok);
}

wirescope::MacAddress test_bssid(std::uint8_t suffix) {
    return {0x02U, 0U, 0U, 0U, 0U, suffix};
}

std::vector<std::uint8_t> make_beacon(
    const wirescope::MacAddress& bssid,
    std::optional<std::vector<std::uint8_t>> ssid = std::nullopt) {
    constexpr wirescope::MacAddress broadcast{0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU};
    std::vector<std::uint8_t> frame{0x80U, 0U, 0U, 0U};
    frame.insert(frame.end(), broadcast.begin(), broadcast.end());
    frame.insert(frame.end(), bssid.begin(), bssid.end());
    frame.insert(frame.end(), bssid.begin(), bssid.end());
    frame.insert(frame.end(), 14U, 0U); // Sequence control and fixed beacon fields.
    if (ssid) {
        frame.push_back(0U);
        frame.push_back(static_cast<std::uint8_t>(ssid->size()));
        frame.insert(frame.end(), ssid->begin(), ssid->end());
    }
    return frame;
}

std::vector<std::uint8_t> make_data_frame(
    bool to_ds, bool from_ds, const wirescope::MacAddress& bssid) {
    std::vector<std::uint8_t> frame{
        0x08U,
        static_cast<std::uint8_t>((to_ds ? 0x01U : 0U) | (from_ds ? 0x02U : 0U)),
        0U, 0U
    };
    const auto station = test_bssid(0xe0U);
    const auto destination = test_bssid(0xe1U);
    if (to_ds && from_ds) {
        frame.insert(frame.end(), station.begin(), station.end());
        frame.insert(frame.end(), destination.begin(), destination.end());
        frame.insert(frame.end(), station.begin(), station.end());
    } else if (to_ds) {
        frame.insert(frame.end(), bssid.begin(), bssid.end());
        frame.insert(frame.end(), station.begin(), station.end());
        frame.insert(frame.end(), destination.begin(), destination.end());
    } else if (from_ds) {
        frame.insert(frame.end(), station.begin(), station.end());
        frame.insert(frame.end(), bssid.begin(), bssid.end());
        frame.insert(frame.end(), destination.begin(), destination.end());
    } else {
        frame.insert(frame.end(), station.begin(), station.end());
        frame.insert(frame.end(), destination.begin(), destination.end());
        frame.insert(frame.end(), bssid.begin(), bssid.end());
    }
    frame.insert(frame.end(), 2U, 0U);
    if (to_ds && from_ds) frame.insert(frame.end(), 6U, 0x33U);
    return frame;
}

std::vector<std::uint8_t> make_radiotap(
    const std::vector<std::uint8_t>& frame,
    std::optional<std::uint16_t> frequency,
    std::optional<std::int8_t> signal) {
    const std::uint32_t present = (frequency ? (1U << 3U) : 0U) |
                                  (signal ? (1U << 5U) : 0U);
    std::vector<std::uint8_t> bytes{0U, 0U, 0U, 0U,
        static_cast<std::uint8_t>(present),
        static_cast<std::uint8_t>(present >> 8U),
        static_cast<std::uint8_t>(present >> 16U),
        static_cast<std::uint8_t>(present >> 24U)};
    if (frequency) {
        bytes.push_back(static_cast<std::uint8_t>(*frequency));
        bytes.push_back(static_cast<std::uint8_t>(*frequency >> 8U));
        bytes.insert(bytes.end(), {0xa0U, 0U});
    }
    if (signal) bytes.push_back(static_cast<std::uint8_t>(*signal));
    bytes[2U] = static_cast<std::uint8_t>(bytes.size());
    bytes[3U] = 0U;
    bytes.insert(bytes.end(), frame.begin(), frame.end());
    return bytes;
}

std::vector<std::uint8_t> make_control(
    std::uint8_t subtype, const wirescope::MacAddress& address1,
    const wirescope::MacAddress& address2) {
    std::vector<std::uint8_t> frame(16U, 0U);
    const auto control = static_cast<std::uint8_t>(
        (static_cast<unsigned int>(subtype) << 4U) | 0x04U);
    frame[0U] = control;
    std::copy(address1.begin(), address1.end(), frame.begin() + 4);
    std::copy(address2.begin(), address2.end(), frame.begin() + 10);
    return frame;
}

std::vector<std::uint8_t> make_wildcard_probe_request() {
    constexpr wirescope::MacAddress broadcast{
        0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU};
    const auto station = test_bssid(0xd0U);
    std::vector<std::uint8_t> frame{0x40U, 0U, 0U, 0U};
    frame.insert(frame.end(), broadcast.begin(), broadcast.end());
    frame.insert(frame.end(), station.begin(), station.end());
    frame.insert(frame.end(), broadcast.begin(), broadcast.end());
    frame.insert(frame.end(), 2U, 0U); // Sequence control; probe requests have no fixed body.
    frame.insert(frame.end(), {0U, 0U}); // Hidden SSID IE.
    return frame;
}

std::vector<std::uint8_t> make_management_exchange(
    std::uint8_t subtype, const wirescope::MacAddress& receiver,
    const wirescope::MacAddress& transmitter, const wirescope::MacAddress& bssid,
    std::uint16_t sequence, std::optional<std::uint16_t> status = std::nullopt,
    bool retry = false) {
    const std::size_t fixed_length = subtype == 0U ? 4U : (subtype == 1U ? 6U : 0U);
    std::vector<std::uint8_t> frame{static_cast<std::uint8_t>(subtype << 4U),
                                    static_cast<std::uint8_t>(retry ? 0x08U : 0U), 0U, 0U};
    frame.insert(frame.end(), receiver.begin(), receiver.end());
    frame.insert(frame.end(), transmitter.begin(), transmitter.end());
    frame.insert(frame.end(), bssid.begin(), bssid.end());
    const auto sequence_control = static_cast<std::uint16_t>(sequence << 4U);
    frame.push_back(static_cast<std::uint8_t>(sequence_control));
    frame.push_back(static_cast<std::uint8_t>(sequence_control >> 8U));
    frame.insert(frame.end(), fixed_length, 0U);
    if (status) {
        frame[26U] = static_cast<std::uint8_t>(*status);
        frame[27U] = static_cast<std::uint8_t>(*status >> 8U);
    }
    return frame;
}

void ingest_wireless(
    wirescope::AnalysisEngine& engine,
    std::vector<std::uint8_t> bytes,
    std::uint32_t link_type = 105U) {
    wirescope::CapturedPacket packet;
    // These handcrafted inputs contain no trailer; declare that fact rather
    // than relying on unknown FCS metadata to expose body-derived evidence.
    packet.link_type = wirescope::pcap_link_type(link_type | 0x04000000U);
    packet.wire_length = static_cast<std::uint32_t>(bytes.size());
    packet.bytes = std::move(bytes);
    assert(engine.ingest(std::move(packet)));
}

void test_dns_capture() {
    wirescope::AnalysisEngine engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/dns-demo.pcap", engine);
    assert(engine.packets().size() == 2U);
    assert(engine.dns_messages().size() == 2U);
    assert(engine.dns_messages()[0].packet_number == 1U);
    assert(engine.dns_messages()[1].packet_number == 2U);
    assert(engine.dns_messages()[0].message.response == false);
    assert(engine.dns_messages()[1].message.response == true);
    assert(engine.dns_messages()[0].message.questions.front().name == "example.com");
}

void test_http_capture() {
    wirescope::AnalysisEngine engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/http-demo.pcap", engine);
    assert(engine.packets().size() >= 2U);
    assert(!engine.tcp_streams().streams().empty());
    for (const auto& stream : engine.tcp_streams().streams()) {
        assert(stream.has_timestamps);
        assert(stream.first_seen_us <= stream.last_seen_us);
    }
    const auto analysis = engine.application_streams();
    bool found_http = false;
    for (const auto& stream : analysis) {
        if (!stream.http_messages.empty()) found_http = true;
    }
    assert(found_http);
}

void test_tls_capture() {
    wirescope::AnalysisEngine engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/tls-clienthello-demo.pcap", engine);
    const auto analysis = engine.application_streams();
    bool found_sni = false;
    for (const auto& stream : analysis) {
        if (stream.tls_client_hello && stream.tls_client_hello->server_name == "example.test")
            found_sni = true;
    }
    assert(found_sni);
}

void test_display_filter() {
    wirescope::PacketRecord record;
    record.protocol = "TCP";
    record.source.address = "192.0.2.10";
    record.source.port = 50500U;
    record.destination.address = "192.0.2.20";
    record.destination.port = 443U;
    wirescope::TcpInfo tcp;
    record.decoded.ipv4 = wirescope::Ipv4Info{};
    record.decoded.ipv4->protocol = 6U;
    record.decoded.ipv4->transport = wirescope::TransportInfo{tcp};

    std::string error;
    assert(wirescope::packet_matches_filter(record, "tcp and port 443", error));
    assert(wirescope::packet_matches_filter(record, "host 192.0.2.10", error));
    assert(!wirescope::packet_matches_filter(record, "udp", error));
    static_cast<void>(wirescope::packet_matches_filter(record, "port", error));
    assert(!error.empty());

    wirescope::PacketRecord wireless;
    wireless.decoded.wireless = wirescope::WirelessPacketInfo{};
    assert(wirescope::packet_matches_filter(wireless, "", error));
    assert(!wirescope::packet_matches_filter(wireless, "tcp", error));
    assert(!wirescope::packet_matches_filter(wireless, "port 0", error));
    assert(!wirescope::packet_matches_filter(wireless, "host 02:00:00:00:00:01", error));

    wireless.decoded.wireless->network_payload_offset = 32U;
    wireless.decoded.ipv4 = wirescope::Ipv4Info{};
    wireless.decoded.ipv4->protocol = 6U;
    wireless.decoded.ipv4->transport = wirescope::TransportInfo{wirescope::TcpInfo{}};
    wireless.source.address = "192.0.2.10";
    wireless.source.port = 41000U;
    wireless.destination.address = "192.0.2.80";
    wireless.destination.port = 80U;
    assert(wirescope::packet_matches_filter(wireless, "tcp and port 80", error));
    assert(wirescope::packet_matches_filter(wireless, "host 192.0.2.10", error));
}

void test_link_type_routing() {
    wirescope::AnalysisEngine ethernet_engine;
    wirescope::CapturedPacket ethernet;
    constexpr std::uint32_t ethernet_with_fcs_metadata = 0x24000001U;
    ethernet.link_type = wirescope::pcap_link_type(ethernet_with_fcs_metadata);
    ethernet.bytes.resize(14U);
    ethernet.wire_length = 14U;
    assert(ethernet_engine.ingest(ethernet));
    assert(ethernet_engine.packets().front().captured.link_type == ethernet.link_type);
    assert(!ethernet_engine.packets().front().decoded.source_mac.empty());
    const auto* routed_pcap_type = std::get_if<wirescope::PcapLinkType>(
        &ethernet_engine.packets().front().captured.link_type.framing);
    assert(routed_pcap_type != nullptr);
    assert(routed_pcap_type->value == ethernet_with_fcs_metadata);
    assert(wirescope::base_pcap_link_type(*routed_pcap_type) == 1U);

    wirescope::AnalysisEngine unsupported_engine;
    wirescope::CapturedPacket unsupported;
    unsupported.link_type = wirescope::pcap_link_type(0x8000007eU);
    unsupported.bytes = {0xffU, 0xffU, 0xffU, 0xffU};
    unsupported.wire_length = 4U;
    assert(unsupported_engine.ingest(unsupported));
    const auto& record = unsupported_engine.packets().front();
    const auto* pcap_type = std::get_if<wirescope::PcapLinkType>(&record.captured.link_type.framing);
    assert(pcap_type != nullptr && pcap_type->value == 0x8000007eU);
    assert(record.decoded.parse_error == "unsupported PCAP link type 2147483774");
    assert(record.decoded.source_mac.empty());
    assert(!record.decoded.ipv4 && !record.decoded.ipv6);

    wirescope::AnalysisEngine truncated_engine;
    wirescope::CapturedPacket truncated;
    truncated.link_type = wirescope::pcap_link_type(1U);
    truncated.bytes.resize(14U);
    truncated.wire_length = 100U;
    assert(truncated_engine.ingest(truncated));
    const auto& truncated_record = truncated_engine.packets().front();
    assert(truncated_record.captured.bytes.size() == 14U);
    assert(truncated_record.captured.wire_length == 100U);
    assert(truncated_record.decoded.captured_length == 14U);
    assert(truncated_record.decoded.wire_length == 100U);

    wirescope::AnalysisEngine radiotap_engine;
    wirescope::CapturedPacket radiotap;
    radiotap.link_type = wirescope::pcap_link_type(127U);
    radiotap.bytes = {0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U};
    radiotap.wire_length = static_cast<std::uint32_t>(radiotap.bytes.size());
    assert(radiotap_engine.ingest(radiotap));
    const auto& radiotap_record = radiotap_engine.packets().front();
    assert(radiotap_record.captured.bytes == radiotap.bytes);
    assert(radiotap_record.decoded.wireless.has_value());
    assert(radiotap_record.decoded.wireless->radiotap->status ==
           wirescope::RadiotapParseStatus::Ok);
    assert(radiotap_record.decoded.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Truncated);
    assert(radiotap_record.decoded.parse_error == "IEEE 802.11: truncated IEEE 802.11 frame control");
    assert(radiotap_record.decoded.source_mac.empty());

    wirescope::AnalysisEngine linux_engine;
    wirescope::CapturedPacket linux_ethernet;
    linux_ethernet.link_type = wirescope::linux_link_type(wirescope::linux_ethernet_hardware_type.value,
                                                           0x0800U);
    linux_ethernet.bytes.resize(14U);
    linux_ethernet.wire_length = 14U;
    assert(linux_engine.ingest(linux_ethernet));
    assert(linux_engine.packets().front().captured.link_type.linux_protocol.value == 0x0800U);
    assert(linux_engine.packets().front().decoded.source_mac != "");

    wirescope::AnalysisEngine unknown_linux_engine;
    wirescope::CapturedPacket unknown_linux;
    unknown_linux.link_type = wirescope::linux_link_type(802U, 0x0800U);
    unknown_linux.bytes.resize(14U);
    unknown_linux.wire_length = 14U;
    assert(unknown_linux_engine.ingest(unknown_linux));
    assert(unknown_linux_engine.packets().front().decoded.parse_error ==
           "unsupported Linux hardware type 802");

    wirescope::AnalysisEngine linux_protocol_collision_engine;
    wirescope::CapturedPacket linux_protocol_collision;
    linux_protocol_collision.link_type = wirescope::linux_link_type(802U, 1U);
    linux_protocol_collision.bytes.resize(14U);
    linux_protocol_collision.wire_length = 14U;
    assert(linux_protocol_collision_engine.ingest(linux_protocol_collision));
    assert(linux_protocol_collision_engine.packets().front().decoded.parse_error ==
           "unsupported Linux hardware type 802");
    assert(linux_protocol_collision_engine.packets().front().decoded.source_mac.empty());

    wirescope::AnalysisEngine linux_ethernet_collision_engine;
    wirescope::CapturedPacket linux_ethernet_collision;
    linux_ethernet_collision.link_type = wirescope::linux_link_type(1U, 0x0800U);
    linux_ethernet_collision.bytes.resize(14U);
    linux_ethernet_collision.wire_length = 14U;
    assert(linux_ethernet_collision_engine.ingest(linux_ethernet_collision));
    assert(!linux_ethernet_collision_engine.packets().front().decoded.source_mac.empty());

    const std::vector<std::uint8_t> ack_frame{
        0xd4U, 0U, 0U, 0U, 0x02U, 0U, 0U, 0U, 0U, 1U};
    wirescope::AnalysisEngine linux_raw_engine;
    wirescope::CapturedPacket linux_raw;
    linux_raw.link_type = wirescope::linux_link_type(
        wirescope::linux_ieee80211_hardware_type.value, 0x0800U);
    linux_raw.bytes = ack_frame;
    linux_raw.wire_length = static_cast<std::uint32_t>(ack_frame.size());
    assert(linux_raw_engine.ingest(linux_raw));
    const auto& linux_raw_record = linux_raw_engine.packets().front();
    assert(linux_raw_record.captured.link_type.linux_protocol.value == 0x0800U);
    assert(linux_raw_record.decoded.wireless->encapsulation ==
           wirescope::WirelessEncapsulation::RawIeee80211);
    assert(linux_raw_record.decoded.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Ok);

    std::vector<std::uint8_t> radiotap_ack{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U};
    radiotap_ack.insert(radiotap_ack.end(), ack_frame.begin(), ack_frame.end());
    wirescope::AnalysisEngine linux_radiotap_engine;
    wirescope::CapturedPacket linux_radiotap;
    linux_radiotap.link_type = wirescope::linux_link_type(
        wirescope::linux_ieee80211_radiotap_hardware_type.value, 0x0004U);
    linux_radiotap.bytes = radiotap_ack;
    linux_radiotap.wire_length = static_cast<std::uint32_t>(radiotap_ack.size());
    assert(linux_radiotap_engine.ingest(linux_radiotap));
    const auto& linux_radiotap_record = linux_radiotap_engine.packets().front();
    assert(linux_radiotap_record.captured.link_type.linux_protocol.value == 0x0004U);
    assert(linux_radiotap_record.decoded.wireless->encapsulation ==
           wirescope::WirelessEncapsulation::Radiotap);
    assert(linux_radiotap_record.decoded.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Ok);
}

void test_wireless_radiotap_fixture_ingestion() {
    wirescope::AnalysisEngine engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-radiotap-demo.pcap", engine);
    assert(engine.packets().size() == 2U);

    const auto& beacon = engine.packets()[0U];
    const auto* link_type = std::get_if<wirescope::PcapLinkType>(
        &beacon.captured.link_type.framing);
    assert(link_type != nullptr && link_type->value == 127U);
    assert(beacon.captured.timestamp_us == 1'000'000U);
    assert(beacon.captured.bytes.size() == beacon.captured.wire_length);
    assert(beacon.decoded.wireless.has_value());
    assert(beacon.decoded.wireless->ieee80211.has_value());
    assert(beacon.decoded.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Ok);
    assert(beacon.decoded.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
    assert(!beacon.decoded.wireless->ieee80211->ssid);
    assert(beacon.decoded.wireless->ieee80211->body_status ==
           wirescope::InterpretationStatus::MetadataUnavailable);
    // The common MAC header is still usable; body fields are not.
    assert(beacon.decoded.wireless->evidence_eligible);
    assert(beacon.decoded.wireless->channel_frequency_mhz == 2412U);
    assert(beacon.decoded.wireless->signal_dbm == -42);
    assert(beacon.protocol == "802.11 Management");
    assert(beacon.info.find("WireScope") == std::string::npos);
    assert(beacon.decoded.source_mac.empty());
    assert(beacon.decoded.destination_mac.empty());

    const auto& truncated = engine.packets()[1U];
    assert(truncated.captured.bytes.size() == 8U);
    assert(truncated.captured.wire_length == 12U);
    assert(truncated.decoded.wireless.has_value());
    assert(truncated.decoded.wireless->radiotap->status ==
           wirescope::RadiotapParseStatus::Truncated);
    assert(!truncated.decoded.wireless->ieee80211.has_value());
    assert(truncated.protocol == "802.11");
    assert(truncated.info.find("Radiotap") != std::string::npos);
}

void test_raw_wireless_data_reaches_network_analysis() {
    const auto path = std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-raw-80211-demo.pcap";
    wirescope::AnalysisEngine unknown;
    load_capture(path, unknown);
    assert(unknown.counters().packets_analyzed == 6U);
    assert(unknown.dns_messages().empty());
    assert(unknown.tcp_connections().connections().empty());
    assert(unknown.tcp_streams().streams().empty());
    for (const auto& original : unknown.packets()) {
        assert(std::get<wirescope::PcapLinkType>(original.captured.link_type.framing).value == 105U);
        assert(original.decoded.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
        assert(!original.decoded.ipv4 && !original.decoded.ipv6);
        assert(!original.decoded.wireless->network_payload_offset);
    }

    // Replay the same synthetic payloads with explicitly absent FCS metadata
    // to retain positive IP/DNS/HTTP coverage without guessing a boundary.
    wirescope::AnalysisEngine engine;
    load_capture(path, engine, 0x04000069U);
    assert(engine.packets().size() == 6U);
    assert(engine.dns_messages().size() == 2U);

    const auto& beacon = engine.packets()[0U];
    const auto* raw_link = std::get_if<wirescope::PcapLinkType>(
        &beacon.captured.link_type.framing);
    assert(raw_link != nullptr && raw_link->value == 0x04000069U);
    assert(beacon.decoded.wireless.has_value());
    assert(beacon.decoded.wireless->encapsulation == wirescope::WirelessEncapsulation::RawIeee80211);
    assert(beacon.decoded.wireless->ieee80211->ssid ==
           std::vector<std::uint8_t>({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));

    const auto& data = engine.packets()[1U];
    assert(data.captured.timestamp_us == 2'000'000U);
    assert(data.captured.bytes.size() == data.captured.wire_length);
    assert(data.decoded.wireless.has_value());
    assert(data.decoded.wireless->ieee80211->type == wirescope::Ieee80211FrameType::Data);
    assert(data.decoded.wireless->network_payload_offset.has_value());
    assert(data.decoded.ether_type == 0x0800U);
    assert(data.decoded.ipv4.has_value());
    assert(data.decoded.ipv4->transport.has_value());
    assert(data.protocol == "802.11 Data");
    assert(data.source.address == "192.0.2.10" && data.source.port == 53000U);
    assert(engine.dns_messages().front().packet_number == data.number);
    assert(engine.dns_messages().front().message.questions.front().name == "example.com");

    const auto& ipv6_data = engine.packets()[2U];
    assert(ipv6_data.decoded.wireless->network_payload_offset.has_value());
    assert(ipv6_data.decoded.ether_type == 0x86DDU);
    assert(ipv6_data.decoded.ipv6.has_value());
    assert(ipv6_data.decoded.ipv6->transport.has_value());
    assert(engine.dns_messages()[1U].source.address == "2001:db8::10");

    assert(engine.packets()[3U].decoded.ipv4.has_value());
    assert(engine.packets()[3U].decoded.ipv4->transport.has_value());
    assert(engine.packets()[3U].decoded.ipv4->protocol == 6U);
    assert(engine.packets()[4U].decoded.ipv4.has_value());
    assert(!engine.tcp_streams().streams().empty());
    bool found_wireless_http = false;
    for (const auto& stream : engine.application_streams()) {
        for (const auto& message : stream.http_messages) {
            if (message.request && message.target == "/wireless") found_wireless_http = true;
        }
    }
    assert(found_wireless_http);

    const auto& malformed = engine.packets()[5U];
    assert(malformed.decoded.wireless.has_value());
    assert(malformed.decoded.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Ok);
    assert(malformed.decoded.parse_error == "IEEE 802.11 data: truncated LLC/SNAP header");

    const auto wireless_statistics = engine.wireless_statistics();
    assert(wireless_statistics.bssids.size() == 1U);
    assert(wireless_statistics.bssids.front().packets == 6U);
    assert(wireless_statistics.bssids.front().bssid ==
           *beacon.decoded.wireless->ieee80211->bssid);
    assert(wireless_statistics.bssids.front().observed_ssids ==
           std::vector<std::vector<std::uint8_t>>({
               {'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}}));
    assert(!wireless_statistics.bssids.front().mean_signal_dbm.has_value());
    assert(!wireless_statistics.bssids.front().minimum_signal_dbm.has_value());
    bool found_data_count = false;
    for (const auto& count : wireless_statistics.frame_counts) {
        if (count.type == wirescope::Ieee80211FrameType::Data && count.subtype == 0U) {
            assert(count.packets == 5U);
            found_data_count = true;
        }
    }
    assert(found_data_count);
    assert(engine.wireless_statistics().frame_counts.size() ==
           wireless_statistics.frame_counts.size());

    wirescope::AnalysisEngine empty_engine;
    assert(empty_engine.wireless_statistics().frame_counts.empty());
    assert(empty_engine.wireless_statistics().bssids.empty());

    wirescope::AnalysisEngine radiotap_statistics_engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-radiotap-demo.pcap",
                 radiotap_statistics_engine, 0x0400007fU);
    const auto radiotap_statistics = radiotap_statistics_engine.wireless_statistics();
    assert(radiotap_statistics.bssids.size() == 1U);
    const auto& access_point = radiotap_statistics.bssids.front();
    assert(access_point.packets == 1U);
    assert(access_point.channel_frequency_counts.at(2412U) == 1U);
    assert(access_point.minimum_signal_dbm == -42);
    assert(access_point.maximum_signal_dbm == -42);
    assert(access_point.mean_signal_dbm == -42.0);
}

void test_wireless_statistics_roles_metadata_and_limits() {
    wirescope::AnalysisEngine engine;
    const auto ap_one = test_bssid(1U);
    const auto ap_two = test_bssid(2U);
    const auto ap_three = test_bssid(3U);
    const std::vector<std::uint8_t> binary_ssid{0x41U, 0U, 0xffU};
    const std::vector<std::uint8_t> distinct_ssid{0x41U, 0U, 0xfeU};

    ingest_wireless(engine, make_beacon(ap_one, binary_ssid));
    assert(engine.wireless_statistics().bssids.front().packets == 1U);
    ingest_wireless(engine, make_radiotap(make_beacon(ap_one, binary_ssid), 2412U, -40), 127U);
    ingest_wireless(engine, make_radiotap(make_beacon(ap_one, distinct_ssid), 2437U, -30), 127U);
    ingest_wireless(engine, make_radiotap(make_beacon(ap_one, std::vector<std::uint8_t>{}), 2412U,
                                          std::nullopt), 127U);
    ingest_wireless(engine, make_beacon(ap_two));
    ingest_wireless(engine, make_radiotap(make_beacon(ap_two), 2462U, std::nullopt), 127U);

    ingest_wireless(engine, make_data_frame(true, false, ap_one));
    ingest_wireless(engine, make_data_frame(false, true, ap_two));
    ingest_wireless(engine, make_data_frame(false, false, ap_two));
    ingest_wireless(engine, make_data_frame(true, true, ap_three));
    ingest_wireless(engine, make_control(10U, ap_three, test_bssid(0xc0U)));
    ingest_wireless(engine, make_control(14U, test_bssid(0xc1U), ap_three));
    ingest_wireless(engine, make_radiotap(make_beacon(ap_three), std::nullopt, 0), 127U);
    ingest_wireless(engine, make_control(13U, test_bssid(0xc2U), test_bssid(0xc3U)));
    ingest_wireless(engine, make_wildcard_probe_request());

    auto malformed_ie = make_beacon(test_bssid(4U));
    malformed_ie.insert(malformed_ie.end(), {0U, 4U, 'x'});
    ingest_wireless(engine, std::move(malformed_ie));
    ingest_wireless(engine, {0U, 0U, 7U, 0U, 0U, 0U, 0U, 0U}, 127U);

    const auto statistics = engine.wireless_statistics();
    assert(statistics.bssids.size() == 3U);
    const auto find_bssid = [&statistics](const wirescope::MacAddress& address)
        -> const wirescope::WirelessBssidStatistics& {
        const auto found = std::find_if(statistics.bssids.begin(), statistics.bssids.end(),
            [&address](const auto& entry) { return entry.bssid == address; });
        assert(found != statistics.bssids.end());
        return *found;
    };

    const auto& first_ap = find_bssid(ap_one);
    assert(first_ap.packets == 5U); // Four beacons and a To DS data frame.
    assert(first_ap.observed_ssids == std::vector<std::vector<std::uint8_t>>({
        binary_ssid, distinct_ssid, {}}));
    assert(first_ap.channel_frequency_counts.at(2412U) == 2U);
    assert(first_ap.channel_frequency_counts.at(2437U) == 1U);
    assert(first_ap.signal_samples == 2U);
    assert(first_ap.minimum_signal_dbm == -40);
    assert(first_ap.maximum_signal_dbm == -30);
    assert(first_ap.mean_signal_dbm == -35.0);

    const auto& second_ap = find_bssid(ap_two);
    assert(second_ap.packets == 4U); // Two beacons and From DS/no DS data frames.
    assert(second_ap.observed_ssids.empty());
    assert(second_ap.channel_frequency_counts.at(2462U) == 1U);
    assert(second_ap.signal_samples == 0U);
    assert(!second_ap.minimum_signal_dbm && !second_ap.maximum_signal_dbm &&
           !second_ap.mean_signal_dbm);

    const auto& third_ap = find_bssid(ap_three);
    assert(third_ap.packets == 3U); // PS-Poll, CF-End, and a signal-only beacon.
    assert(third_ap.channel_frequency_counts.empty());
    assert(third_ap.signal_samples == 1U);
    assert(third_ap.minimum_signal_dbm == 0);
    assert(third_ap.maximum_signal_dbm == 0);
    assert(third_ap.mean_signal_dbm == 0.0);

    const auto frame_count = [&statistics](wirescope::Ieee80211FrameType type,
                                            std::uint8_t subtype) {
        const auto found = std::find_if(statistics.frame_counts.begin(), statistics.frame_counts.end(),
            [type, subtype](const auto& entry) {
                return entry.type == type && entry.subtype == subtype;
            });
        return found == statistics.frame_counts.end() ? 0U : found->packets;
    };
    assert(frame_count(wirescope::Ieee80211FrameType::Management, 8U) == 7U);
    assert(frame_count(wirescope::Ieee80211FrameType::Management, 4U) == 1U);
    assert(frame_count(wirescope::Ieee80211FrameType::Data, 0U) == 4U);
    assert(frame_count(wirescope::Ieee80211FrameType::Control, 10U) == 1U);
    assert(frame_count(wirescope::Ieee80211FrameType::Control, 14U) == 1U);
    assert(frame_count(wirescope::Ieee80211FrameType::Control, 13U) == 1U);

    wirescope::AnalysisEngine malformed_only;
    ingest_wireless(malformed_only, {0U, 0U});
    auto malformed_management = make_beacon(test_bssid(5U));
    malformed_management.insert(malformed_management.end(), {0U, 33U});
    malformed_management.resize(malformed_management.size() + 33U, 'x');
    ingest_wireless(malformed_only, std::move(malformed_management));
    assert(malformed_only.packets().size() == 2U);
    assert(malformed_only.wireless_statistics().frame_counts.empty());
    assert(malformed_only.wireless_statistics().bssids.empty());

    wirescope::AnalysisEngine many_bssids;
    constexpr std::uint8_t bssid_count = 25U;
    for (std::uint8_t index = 1U; index <= bssid_count; ++index)
        ingest_wireless(many_bssids, make_beacon(test_bssid(index)));
    const auto many_statistics = many_bssids.wireless_statistics();
    assert(many_statistics.bssids.size() == bssid_count);
    many_bssids.clear();
    assert(many_bssids.wireless_statistics().frame_counts.empty());
    assert(many_bssids.wireless_statistics().bssids.empty());
}

void test_wireless_relationship_evidence_and_lifecycle() {
    wirescope::AnalysisEngine engine;
    const auto ap = test_bssid(0x01U);
    const auto station = test_bssid(0xe0U);
    const auto other_station = test_bssid(0xe1U);

    ingest_wireless(engine, make_wildcard_probe_request());
    ingest_wireless(engine, make_management_exchange(0U, ap, station, ap, 7U, std::nullopt));
    assert(engine.wireless_relationships().size() == 1U);
    assert(engine.wireless_relationships().front().state ==
           wirescope::WirelessRelationshipState::AttemptIncomplete);
    assert(engine.wireless_relationships().front().evidence_packet_numbers ==
           std::vector<std::uint64_t>{2U});

    ingest_wireless(engine, make_management_exchange(0U, ap, station, ap, 7U, std::nullopt, true));
    ingest_wireless(engine, make_management_exchange(1U, station, ap, ap, 8U, 0U));
    const auto& relationship = engine.wireless_relationships().front();
    assert(relationship.state == wirescope::WirelessRelationshipState::AssociationAccepted);
    assert(relationship.evidence_packet_numbers == std::vector<std::uint64_t>{2U, 3U, 4U});
    assert(engine.wireless_relationship_evidence().size() == 4U);
    assert(engine.wireless_relationship_evidence()[3U].timestamp_us == 0U);

    ingest_wireless(engine, make_management_exchange(1U, other_station, ap, ap, 9U, 1U));
    assert(engine.wireless_relationships().size() == 2U);
    assert(engine.wireless_relationships()[1U].state ==
           wirescope::WirelessRelationshipState::ResponseWithoutAttempt);
    assert(engine.wireless_relationship_evidence().back().kind ==
           wirescope::WirelessEvidenceKind::AssociationResponseRejected);

    const auto station_device = std::find_if(
        engine.wireless_devices().begin(), engine.wireless_devices().end(),
        [&](const auto& device) { return device.address == station; });
    assert(station_device != engine.wireless_devices().end());
    assert(station_device->observed_as_station);
    assert(station_device->evidence_count > 0U);

    auto malformed_response = make_management_exchange(1U, station, ap, ap, 10U, 0U);
    malformed_response.resize(29U);
    ingest_wireless(engine, std::move(malformed_response));
    assert(engine.wireless_relationship_evidence().size() == 5U);
    assert(engine.wireless_relationships().size() == 2U);

    engine.clear();
    assert(engine.wireless_relationship_evidence().empty());
    assert(engine.wireless_devices().empty());
    assert(engine.wireless_relationships().empty());

    wirescope::AnalysisEngine ambiguous;
    ingest_wireless(ambiguous, make_management_exchange(0U, ap, station, ap, 20U));
    ingest_wireless(ambiguous, make_management_exchange(0U, ap, station, ap, 21U));
    ingest_wireless(ambiguous, make_management_exchange(1U, station, ap, ap, 22U, 0U));
    assert(ambiguous.wireless_relationships().front().state ==
           wirescope::WirelessRelationshipState::ResponseAmbiguous);

    wirescope::AnalysisEngine data_engine;
    ingest_wireless(data_engine, make_data_frame(true, false, ap));
    ingest_wireless(data_engine, make_data_frame(false, true, ap));
    ingest_wireless(data_engine, make_data_frame(true, true, ap));
    assert(data_engine.wireless_relationships().size() == 1U);
    assert(data_engine.wireless_relationships().front().evidence_kinds ==
           std::vector<wirescope::WirelessEvidenceKind>({
               wirescope::WirelessEvidenceKind::DataToBssid,
               wirescope::WirelessEvidenceKind::DataFromBssid}));
}

void test_wireless_relationship_fixture_ingestion() {
    const auto path = std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-relationships-demo.pcap";
    wirescope::AnalysisEngine unknown;
    load_capture(path, unknown);
    assert(unknown.packets().size() == 7U);
    assert(unknown.wireless_relationship_evidence().empty());
    assert(unknown.wireless_relationships().empty());

    wirescope::AnalysisEngine engine;
    load_capture(path, engine, 0x04000069U);
    assert(engine.packets().size() == 7U);
    assert(engine.wireless_relationship_evidence().size() == 7U);
    assert(engine.wireless_relationships().size() == 2U);
    assert(engine.wireless_relationships()[0U].state ==
           wirescope::WirelessRelationshipState::AssociationAccepted);
    assert(engine.wireless_relationships()[0U].evidence_packet_numbers ==
           std::vector<std::uint64_t>{3U, 4U, 5U, 6U});
    assert(engine.wireless_relationships()[1U].state ==
           wirescope::WirelessRelationshipState::AttemptIncomplete);
    assert(engine.wireless_relationship_evidence()[0U].ssid ==
           std::vector<std::uint8_t>({'L', 'a', 'b', 0U, 0xffU}));
    for (const auto& observation : engine.wireless_relationship_evidence()) {
        assert(observation.packet_number >= 1U && observation.packet_number <= engine.packets().size());
        assert(engine.packets()[static_cast<std::size_t>(observation.packet_number - 1U)].number ==
               observation.packet_number);
    }
}

void test_packet_history_retention_and_lifetime_counters() {
    wirescope::AnalysisRetentionPolicy policy;
    policy.max_packet_records = 3U;
    policy.max_captured_packet_bytes = 20U;
    policy.max_dns_observations = 1U;
    policy.max_wireless_evidence = 2U;
    policy.max_wireless_devices = 2U;
    policy.max_wireless_relationships = 1U;
    policy.max_wireless_bssids = 1U;
    policy.max_ssids_per_bssid = 1U;
    wirescope::AnalysisEngine engine(300'000'000U, policy);

    auto packet = [](std::size_t bytes, std::uint64_t timestamp, std::uint32_t wire) {
        wirescope::CapturedPacket value;
        value.timestamp_us = timestamp;
        value.wire_length = wire;
        value.bytes.resize(bytes, 0U);
        return value;
    };
    assert(engine.ingest(packet(8U, 10U, 10U)));
    assert(engine.ingest(packet(12U, 20U, 15U)));
    assert(engine.retained_packet_bytes() == 20U);
    assert(engine.ingest(packet(8U, 30U, 8U)));
    assert(engine.packets().size() == 2U);
    assert(engine.packets().front().number == 2U);
    assert(engine.packets().back().number == 3U);
    assert(engine.packet_by_number(1U) == nullptr);
    assert(engine.packet_by_number(2U) == &engine.packets().front());
    assert(engine.total_wire_bytes() == 33U);
    assert(engine.counters().packets_analyzed == 3U);
    assert(engine.counters().packet_records_evicted == 1U);
    assert(engine.protocol_packet_count("OTHER") == 3U);

    assert(engine.ingest(packet(24U, 40U, 40U)));
    assert(engine.counters().packet_records_not_retained == 1U);
    assert(engine.packets().size() == 2U);
    assert(engine.packets().front().number == 2U);

    const auto& retained = engine.packets();
    static_cast<void>(retained);
    engine.clear();
    assert(engine.packets().empty());
    assert(engine.counters().packets_analyzed == 0U);
    assert(engine.total_wire_bytes() == 0U);
    assert(engine.next_packet_number() == 1U);

    wirescope::AnalysisRetentionPolicy stress_policy;
    stress_policy.max_packet_records = 128U;
    stress_policy.max_captured_packet_bytes = 4096U;
    wirescope::AnalysisEngine stress(300'000'000U, stress_policy);
    for (std::uint64_t index = 0U; index < 20'000U; ++index)
        assert(stress.ingest(packet(32U, index, 64U)));
    assert(stress.packets().size() == 128U);
    assert(stress.retained_packet_bytes() == 4096U);
    assert(stress.packets().front().number == 19'873U);
    assert(stress.packets().back().number == 20'000U);
    assert(stress.total_wire_bytes() == 1'280'000U);
    assert(stress.counters().packet_records_evicted == 19'872U);
}

void test_protocol_and_wireless_history_limits() {
    wirescope::AnalysisRetentionPolicy dns_policy;
    dns_policy.max_dns_observations = 1U;
    wirescope::AnalysisEngine dns_engine(300'000'000U, dns_policy);
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/dns-demo.pcap", dns_engine);
    assert(dns_engine.counters().packets_analyzed == 2U);
    assert(dns_engine.dns_messages().size() == 1U);
    assert(dns_engine.counters().dns_observations_evicted == 1U);

    wirescope::AnalysisRetentionPolicy wireless_policy;
    wireless_policy.max_wireless_evidence = 2U;
    wireless_policy.max_wireless_devices = 2U;
    wireless_policy.max_wireless_relationships = 1U;
    wireless_policy.max_wireless_bssids = 1U;
    wireless_policy.max_ssids_per_bssid = 1U;
    wireless_policy.max_channel_frequencies_per_bssid = 1U;
    wireless_policy.max_packet_records = 2U;
    wirescope::AnalysisEngine wireless(300'000'000U, wireless_policy);
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) +
                 "/wireless-relationships-demo.pcap", wireless, 0x04000069U);
    assert(wireless.wireless_relationship_evidence().size() == 2U);
    assert(wireless.wireless_devices().size() <= 2U);
    assert(wireless.wireless_relationships().size() <= 1U);
    assert(wireless.wireless_statistics().bssids.size() <= 1U);
    assert(wireless.counters().wireless_evidence_evicted == 5U);
    assert(wireless.counters().wireless_relationships_not_tracked > 0U);
    assert(wireless.packets().size() == 2U);
    assert(wireless.packets().front().number == 6U);
    assert(wireless.wireless_statistics().bssids.front().packets == 6U);
}

} // namespace

int main() {
    test_dns_capture();
    test_http_capture();
    test_tls_capture();
    test_display_filter();
    test_link_type_routing();
    test_wireless_radiotap_fixture_ingestion();
    test_raw_wireless_data_reaches_network_analysis();
    test_wireless_statistics_roles_metadata_and_limits();
    test_wireless_relationship_evidence_and_lifecycle();
    test_wireless_relationship_fixture_ingestion();
    test_packet_history_retention_and_lifetime_counters();
    test_protocol_and_wireless_history_limits();
    std::cout << "Analysis engine tests passed.\n";
}
