#include "wirescope/analysis_engine.hpp"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

void load_capture(const std::string& path, wirescope::AnalysisEngine& engine) {
    std::string error;
    const bool ok = wirescope::read_pcap_file(
        path,
        [&engine](const wirescope::CapturedPacket& packet) {
            assert(engine.ingest(packet));
            return true;
        },
        error
    );
    if (!ok) {
        std::cerr << "Could not read fixture: " << path << ": " << error << '\n';
    }
    assert(ok);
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
    assert(beacon.decoded.wireless->ieee80211->ssid ==
           std::vector<std::uint8_t>({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));
    assert(beacon.decoded.wireless->channel_frequency_mhz == 2412U);
    assert(beacon.decoded.wireless->signal_dbm == -42);
    assert(beacon.protocol == "802.11 Management");
    assert(beacon.info.find("WireScope") != std::string::npos);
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
    wirescope::AnalysisEngine engine;
    load_capture(std::string(WIRESCOPE_FIXTURE_DIR) + "/wireless-raw-80211-demo.pcap", engine);
    assert(engine.packets().size() == 6U);
    assert(engine.dns_messages().size() == 2U);

    const auto& beacon = engine.packets()[0U];
    const auto* raw_link = std::get_if<wirescope::PcapLinkType>(
        &beacon.captured.link_type.framing);
    assert(raw_link != nullptr && raw_link->value == 105U);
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
    std::cout << "Analysis engine tests passed.\n";
}
