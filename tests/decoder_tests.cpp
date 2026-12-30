#include "wirescope/decoder.hpp"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;

// ------------------------------------------------------------
// Small packet-building helpers
// ------------------------------------------------------------

void append_u16(Bytes& bytes, std::uint16_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(value & 0x00FFU));
}

void append_u32(Bytes& bytes, std::uint32_t value) {
    bytes.push_back(static_cast<std::uint8_t>(value >> 24U));
    bytes.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    bytes.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

void append_ethernet(Bytes& bytes, std::uint16_t ether_type) {
    // Destination MAC: 02:00:00:00:00:02
    // Source MAC:      02:00:00:00:00:01
    bytes.insert(bytes.end(), {
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U
    });
    append_u16(bytes, ether_type);
}

void append_ipv6_base(
    Bytes& bytes,
    std::uint16_t payload_length,
    std::uint8_t next_header
) {
    // Version 6, traffic class 0, flow label 0.
    append_u32(bytes, 0x60000000U);
    append_u16(bytes, payload_length);
    bytes.push_back(next_header);
    bytes.push_back(64U); // Hop Limit

    // Source:      2001:db8::1
    bytes.insert(bytes.end(), {
        0x20U, 0x01U, 0x0DU, 0xB8U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x01U
    });

    // Destination: 2001:db8::2
    bytes.insert(bytes.end(), {
        0x20U, 0x01U, 0x0DU, 0xB8U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x02U
    });
}

void append_udp(
    Bytes& bytes,
    std::uint16_t length,
    std::uint16_t source_port = 12345U,
    std::uint16_t destination_port = 53U
) {
    append_u16(bytes, source_port);
    append_u16(bytes, destination_port);
    append_u16(bytes, length);
    append_u16(bytes, 0U); // Checksum (not validated by this decoder)
}

void append_tcp_syn(Bytes& bytes) {
    append_u16(bytes, 50000U); // Source port
    append_u16(bytes, 443U);   // Destination port
    append_u32(bytes, 1U);     // Sequence number
    append_u32(bytes, 0U);     // Acknowledgement number
    bytes.push_back(0x50U);    // Data offset: 5 words (20 bytes)
    bytes.push_back(0x02U);    // SYN
    append_u16(bytes, 64240U); // Window size
    append_u16(bytes, 0U);     // Checksum (not validated)
    append_u16(bytes, 0U);     // Urgent pointer
}

[[nodiscard]] Bytes make_ipv6_udp_frame() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 8U, 17U);
    append_udp(bytes, 8U);
    return bytes;
}

// ------------------------------------------------------------
// Original regression tests: Ethernet and IPv4 behavior
// ------------------------------------------------------------

void test_truncated_ethernet() {
    const std::array<std::uint8_t, 5> bytes{0U, 1U, 2U, 3U, 4U};
    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error == "truncated Ethernet II header");
}

void test_arp_frame() {
    const std::array<std::uint8_t, 14> bytes{
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0x00U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U,
        0x08U, 0x06U
    };

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.ether_type == 0x0806U);
    assert(result.source_mac == "00:11:22:33:44:55");
    assert(result.destination_mac == "ff:ff:ff:ff:ff:ff");
    assert(!result.ipv4.has_value());
    assert(!result.ipv6.has_value());
    assert(result.parse_error.empty());
}

void test_ipv4_udp_frame() {
    const std::array<std::uint8_t, 42> bytes{
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x08U, 0x00U,
        0x45U, 0x00U, 0x00U, 0x1CU, 0x12U, 0x34U, 0x00U, 0x00U,
        0x40U, 0x11U, 0x00U, 0x00U, 0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U,
        0x30U, 0x39U, 0x00U, 0x35U, 0x00U, 0x08U, 0x00U, 0x00U
    };

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv4.has_value());

    const auto& ip = *result.ipv4;
    assert(ip.source_address == "192.0.2.1");
    assert(ip.destination_address == "198.51.100.2");
    assert(ip.ttl == 64U);
    assert(ip.protocol == 17U);
    assert(ip.transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*ip.transport));

    const auto& udp = std::get<wirescope::UdpInfo>(*ip.transport);
    assert(udp.source_port == 12345U);
    assert(udp.destination_port == 53U);
    assert(udp.length == 8U);
}

void test_ipv4_tcp_syn_frame() {
    const std::array<std::uint8_t, 54> bytes{
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x08U, 0x00U,
        0x45U, 0x00U, 0x00U, 0x28U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x40U, 0x06U, 0x00U, 0x00U, 0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U,
        0xC3U, 0x50U, 0x00U, 0x50U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x50U, 0x02U, 0xFAU, 0xF0U,
        0x00U, 0x00U, 0x00U, 0x00U
    };

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv4.has_value());
    assert(result.ipv4->transport.has_value());
    assert(std::holds_alternative<wirescope::TcpInfo>(*result.ipv4->transport));

    const auto& tcp = std::get<wirescope::TcpInfo>(*result.ipv4->transport);
    assert(tcp.source_port == 50000U);
    assert(tcp.destination_port == 80U);
    assert(tcp.sequence_number == 1U);
    assert(tcp.flags == 0x02U);
    assert(wirescope::format_tcp_flags(tcp.flags) == "SYN");
}

void test_non_initial_ipv4_fragment_skips_transport() {
    Bytes bytes{
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x08U, 0x00U,
        0x45U, 0x00U, 0x00U, 0x1CU, 0x12U, 0x34U, 0x00U, 0x01U,
        0x40U, 0x11U, 0x00U, 0x00U, 0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U
    };
    bytes.resize(14U + 28U, 0xAAU);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.ipv4.has_value());
    assert(result.ipv4->fragment_offset == 1U);
    assert(!result.ipv4->transport.has_value());
}

void test_truncated_ipv4_is_reported_without_transport_decode() {
    const std::array<std::uint8_t, 34> bytes{
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x08U, 0x00U,
        0x45U, 0x00U, 0x00U, 0x28U, 0x00U, 0x01U, 0x00U, 0x00U,
        0x40U, 0x11U, 0x00U, 0x00U, 0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U
    };

    const auto result = wirescope::decode_ethernet(bytes, 60U);
    assert(result.ipv4.has_value());
    assert(result.parse_error ==
        "truncated IPv4 packet (captured bytes do not cover total length)");
    assert(!result.ipv4->transport.has_value());
}

void test_first_ipv4_fragment_can_contain_partial_udp_datagram() {
    const std::array<std::uint8_t, 42> bytes{
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x08U, 0x00U,
        0x45U, 0x00U, 0x00U, 0x1CU, 0x12U, 0x34U, 0x20U, 0x00U,
        0x40U, 0x11U, 0x00U, 0x00U, 0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U,
        0x30U, 0x39U, 0x00U, 0x35U, 0x00U, 0x20U, 0x00U, 0x00U
    };

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv4.has_value());
    assert(result.ipv4->more_fragments);
    assert(result.ipv4->transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*result.ipv4->transport));
    assert(std::get<wirescope::UdpInfo>(*result.ipv4->transport).length == 32U);
}

// ------------------------------------------------------------
// IPv6 address formatting
// ------------------------------------------------------------

void test_ipv6_formatting_compresses_middle_zero_run() {
    const std::array<std::uint8_t, 16> address{
        0x20U, 0x01U, 0x0DU, 0xB8U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x01U
    };
    assert(wirescope::format_ipv6(address) == "2001:db8::1");
}

void test_ipv6_formatting_handles_all_zero_address() {
    const std::array<std::uint8_t, 16> address{};
    assert(wirescope::format_ipv6(address) == "::");
}

void test_ipv6_formatting_handles_leading_and_trailing_zero_runs() {
    const std::array<std::uint8_t, 16> leading{
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x01U
    };
    const std::array<std::uint8_t, 16> trailing{
        0x20U, 0x01U, 0x0DU, 0xB8U,
        0x00U, 0x01U, 0x00U, 0x02U,
        0x00U, 0x03U, 0x00U, 0x04U,
        0x00U, 0x00U, 0x00U, 0x00U
    };

    assert(wirescope::format_ipv6(leading) == "::1");
    assert(wirescope::format_ipv6(trailing) == "2001:db8:1:2:3:4::");
}

void test_ipv6_formatting_does_not_compress_single_zero_group() {
    const std::array<std::uint8_t, 16> address{
        0x20U, 0x01U, 0x0DU, 0xB8U,
        0x00U, 0x00U, 0x00U, 0x01U,
        0x00U, 0x02U, 0x00U, 0x03U,
        0x00U, 0x04U, 0x00U, 0x05U
    };
    assert(wirescope::format_ipv6(address) == "2001:db8:0:1:2:3:4:5");
}

void test_ipv6_formatting_uses_first_longest_run_on_tie() {
    const std::array<std::uint8_t, 16> address{
        0x00U, 0x01U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x02U,
        0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x03U, 0x00U, 0x04U
    };
    assert(wirescope::format_ipv6(address) == "1::2:0:0:3:4");
}

// ------------------------------------------------------------
// VLAN parsing
// ------------------------------------------------------------

void test_single_vlan_tag_decodes_ipv4_at_correct_offset() {
    Bytes bytes;
    append_ethernet(bytes, 0x8100U);
    append_u16(bytes, 0xB064U); // PCP=5, DEI=1, VID=100
    append_u16(bytes, 0x0800U); // Encapsulated IPv4

    // IPv4 header: 192.0.2.1 -> 198.51.100.2, UDP.
    bytes.insert(bytes.end(), {
        0x45U, 0x00U, 0x00U, 0x1CU, 0x12U, 0x34U, 0x00U, 0x00U,
        0x40U, 0x11U, 0x00U, 0x00U,
        0xC0U, 0x00U, 0x02U, 0x01U,
        0xC6U, 0x33U, 0x64U, 0x02U
    });
    append_udp(bytes, 8U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.vlan_tags.size() == 1U);
    assert(result.vlan_tags[0].tag_protocol_id == 0x8100U);
    assert(result.vlan_tags[0].priority == 5U);
    assert(result.vlan_tags[0].drop_eligible);
    assert(result.vlan_tags[0].vlan_id == 100U);
    assert(result.vlan_tags[0].encapsulated_ether_type == 0x0800U);
    assert(result.ether_type == 0x0800U);
    assert(result.ipv4.has_value());
    assert(result.ipv4->source_address == "192.0.2.1");
    assert(result.ipv4->transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*result.ipv4->transport));
}

void test_vlan_tagged_ipv6_frame() {
    Bytes bytes;
    append_ethernet(bytes, 0x8100U);
    append_u16(bytes, 0x0064U); // VID=100, PCP=0, DEI=0
    append_u16(bytes, 0x86DDU);
    append_ipv6_base(bytes, 8U, 17U);
    append_udp(bytes, 8U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.vlan_tags.size() == 1U);
    assert(result.vlan_tags[0].vlan_id == 100U);
    assert(result.ether_type == 0x86DDU);
    assert(!result.ipv4.has_value());
    assert(result.ipv6.has_value());
    assert(result.ipv6->source_address == "2001:db8::1");
    assert(result.ipv6->transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*result.ipv6->transport));
}

void test_stacked_vlan_tags_preserve_outer_and_inner_tags() {
    Bytes bytes;
    append_ethernet(bytes, 0x88A8U); // Outer service VLAN
    append_u16(bytes, 10U);          // Outer VID=10
    append_u16(bytes, 0x8100U);      // Inner 802.1Q tag follows
    append_u16(bytes, 20U);          // Inner VID=20
    append_u16(bytes, 0x0806U);      // Final EtherType: ARP

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.vlan_tags.size() == 2U);
    assert(result.vlan_tags[0].tag_protocol_id == 0x88A8U);
    assert(result.vlan_tags[0].vlan_id == 10U);
    assert(result.vlan_tags[0].encapsulated_ether_type == 0x8100U);
    assert(result.vlan_tags[1].tag_protocol_id == 0x8100U);
    assert(result.vlan_tags[1].vlan_id == 20U);
    assert(result.vlan_tags[1].encapsulated_ether_type == 0x0806U);
    assert(result.ether_type == 0x0806U);
}

void test_truncated_vlan_tag_is_reported() {
    Bytes bytes;
    append_ethernet(bytes, 0x8100U);
    bytes.push_back(0x00U); // Only one of the four VLAN tag bytes.

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error == "truncated VLAN tag");
    assert(result.vlan_tags.empty());
}

// ------------------------------------------------------------
// IPv6 base header and transport parsing
// ------------------------------------------------------------

void test_ipv6_udp_frame() {
    const auto bytes = make_ipv6_udp_frame();
    const auto result = wirescope::decode_ethernet(bytes, bytes.size());

    assert(result.parse_error.empty());
    assert(result.ether_type == 0x86DDU);
    assert(result.ipv6.has_value());
    assert(!result.ipv4.has_value());

    const auto& ip = *result.ipv6;
    assert(ip.source_address == "2001:db8::1");
    assert(ip.destination_address == "2001:db8::2");
    assert(ip.traffic_class == 0U);
    assert(ip.flow_label == 0U);
    assert(ip.payload_length == 8U);
    assert(ip.next_header == 17U);
    assert(ip.upper_layer_protocol == 17U);
    assert(ip.hop_limit == 64U);
    assert(ip.header_length == 40U);
    assert(ip.extension_headers.empty());
    assert(!ip.fragment.has_value());
    assert(ip.transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*ip.transport));

    const auto& udp = std::get<wirescope::UdpInfo>(*ip.transport);
    assert(udp.source_port == 12345U);
    assert(udp.destination_port == 53U);
    assert(udp.length == 8U);
}

void test_ipv6_tcp_syn_frame() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 20U, 6U);
    append_tcp_syn(bytes);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv6.has_value());
    assert(result.ipv6->transport.has_value());
    assert(std::holds_alternative<wirescope::TcpInfo>(*result.ipv6->transport));

    const auto& tcp = std::get<wirescope::TcpInfo>(*result.ipv6->transport);
    assert(tcp.source_port == 50000U);
    assert(tcp.destination_port == 443U);
    assert(tcp.sequence_number == 1U);
    assert(tcp.flags == 0x02U);
    assert(tcp.header_length == 20U);
}

void test_truncated_ipv6_base_header_is_reported() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    bytes.resize(14U + 20U, 0U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error == "truncated IPv6 header");
    assert(!result.ipv6.has_value());
}

void test_truncated_ipv6_payload_is_reported_without_transport_decode() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 16U, 17U); // Declares 16 payload bytes.
    append_udp(bytes, 16U);            // Capture only has 8 payload bytes.

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.ipv6.has_value());
    assert(result.parse_error ==
        "truncated IPv6 packet (captured bytes do not cover payload length)");
    assert(!result.ipv6->transport.has_value());
}

void test_wrong_version_in_ipv6_frame_is_reported() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_u32(bytes, 0x40000000U); // Version field says 4, not 6.
    bytes.resize(14U + 40U, 0U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error ==
        "EtherType says IPv6, but IP version is not 6");
    assert(!result.ipv6.has_value());
}

// ------------------------------------------------------------
// IPv6 extension headers and fragmentation
// ------------------------------------------------------------

void test_ipv6_hop_by_hop_header_then_udp() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 16U, 0U); // Hop-by-Hop header follows.

    bytes.push_back(17U); // Extension's Next Header: UDP.
    bytes.push_back(0U);  // Hdr Ext Len: (0 + 1) * 8 = 8 bytes.
    bytes.insert(bytes.end(), {0U, 0U, 0U, 0U, 0U, 0U});
    append_udp(bytes, 8U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv6.has_value());
    assert(result.ipv6->extension_headers.size() == 1U);
    assert(result.ipv6->extension_headers[0].type == 0U);
    assert(result.ipv6->extension_headers[0].next_header == 17U);
    assert(result.ipv6->extension_headers[0].header_length == 8U);
    assert(result.ipv6->upper_layer_protocol == 17U);
    assert(result.ipv6->header_length == 48U);
    assert(result.ipv6->transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*result.ipv6->transport));
}

void test_ipv6_extension_header_chain() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 32U, 0U); // Hop-by-Hop -> Routing -> Destination -> UDP.

    // Hop-by-Hop Options: 8 bytes, next is Routing (43).
    bytes.insert(bytes.end(), {43U, 0U, 0U, 0U, 0U, 0U, 0U, 0U});
    // Routing: 8 bytes, next is Destination Options (60).
    bytes.insert(bytes.end(), {60U, 0U, 0U, 0U, 0U, 0U, 0U, 0U});
    // Destination Options: 8 bytes, next is UDP (17).
    bytes.insert(bytes.end(), {17U, 0U, 0U, 0U, 0U, 0U, 0U, 0U});
    append_udp(bytes, 8U);

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv6.has_value());
    assert(result.ipv6->extension_headers.size() == 3U);
    assert(result.ipv6->extension_headers[0].type == 0U);
    assert(result.ipv6->extension_headers[1].type == 43U);
    assert(result.ipv6->extension_headers[2].type == 60U);
    assert(result.ipv6->upper_layer_protocol == 17U);
    assert(result.ipv6->header_length == 64U);
    assert(result.ipv6->transport.has_value());
}

void test_first_ipv6_fragment_can_contain_partial_udp_datagram() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 16U, 44U); // Fragment header + UDP header.

    bytes.push_back(17U);       // Fragment header's Next Header: UDP.
    bytes.push_back(0U);        // Reserved.
    append_u16(bytes, 0x0001U); // Offset=0, M=1.
    append_u32(bytes, 0x12345678U);
    append_udp(bytes, 32U);     // Full datagram length exceeds this fragment.

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv6.has_value());
    assert(result.ipv6->fragment.has_value());
    assert(result.ipv6->fragment->offset == 0U);
    assert(result.ipv6->fragment->more_fragments);
    assert(result.ipv6->fragment->identification == 0x12345678U);
    assert(result.ipv6->upper_layer_protocol == 17U);
    assert(result.ipv6->transport.has_value());
    assert(std::holds_alternative<wirescope::UdpInfo>(*result.ipv6->transport));
    assert(std::get<wirescope::UdpInfo>(*result.ipv6->transport).length == 32U);
}

void test_non_initial_ipv6_fragment_skips_transport() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 16U, 44U);

    bytes.push_back(17U);
    bytes.push_back(0U);
    append_u16(bytes, 0x0009U); // Offset=1 (8 bytes), M=1.
    append_u32(bytes, 0x12345678U);
    bytes.insert(bytes.end(), {0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU, 0x11U, 0x22U});

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.parse_error.empty());
    assert(result.ipv6.has_value());
    assert(result.ipv6->fragment.has_value());
    assert(result.ipv6->fragment->offset == 1U);
    assert(result.ipv6->fragment->more_fragments);
    assert(!result.ipv6->transport.has_value());
}

void test_ipv6_extension_header_exceeding_declared_payload_is_reported() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 8U, 0U);
    // Hdr Ext Len=1 means 16 bytes, but IPv6 declares only 8 payload bytes.
    bytes.insert(bytes.end(), {17U, 1U, 0U, 0U, 0U, 0U, 0U, 0U});

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.ipv6.has_value());
    assert(result.parse_error ==
        "IPv6 extension header exceeds declared payload length");
    assert(result.ipv6->extension_headers.empty());
    assert(!result.ipv6->transport.has_value());
}

void test_duplicate_ipv6_fragment_headers_are_reported() {
    Bytes bytes;
    append_ethernet(bytes, 0x86DDU);
    append_ipv6_base(bytes, 16U, 44U);

    // First Fragment header points to another Fragment header.
    bytes.insert(bytes.end(), {44U, 0U, 0U, 0U, 0U, 0U, 0U, 1U});
    bytes.insert(bytes.end(), {17U, 0U, 0U, 0U, 0U, 0U, 0U, 2U});

    const auto result = wirescope::decode_ethernet(bytes, bytes.size());
    assert(result.ipv6.has_value());
    assert(result.parse_error == "multiple IPv6 Fragment headers");
    assert(result.ipv6->extension_headers.size() == 1U);
    assert(!result.ipv6->transport.has_value());
}

Bytes make_beacon_frame() {
    Bytes frame{0x80U, 0U, 0U, 0U}; // Beacon frame control and duration.
    frame.insert(frame.end(), {0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU});
    const Bytes bssid{0x02U, 0U, 0U, 0U, 0xaaU, 0x01U};
    frame.insert(frame.end(), bssid.begin(), bssid.end());
    frame.insert(frame.end(), bssid.begin(), bssid.end());
    frame.insert(frame.end(), {0U, 0U}); // Sequence control.
    frame.insert(frame.end(), 8U, 0U);   // Timestamp.
    frame.insert(frame.end(), {100U, 0U, 1U, 0U}); // Beacon interval and capability.
    frame.insert(frame.end(), {0U, 9U, 'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'});
    return frame;
}

void test_wireless_link_type_routing_and_radiotap_metadata() {
    Bytes radiotap{0U, 0U, 13U, 0U, 0x28U, 0U, 0U, 0U,
                   0x6cU, 0x09U, 0xa0U, 0U, 0xd6U};
    const auto beacon = make_beacon_frame();
    radiotap.insert(radiotap.end(), beacon.begin(), beacon.end());
    // 0x2400007f explicitly declares a four-byte FCS in the PCAP header.
    // Keep this fixture consistent with that declaration, even without Flags.
    radiotap.insert(radiotap.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});

    const auto result = wirescope::decode_packet(
        wirescope::pcap_link_type(0x2400007fU), radiotap, radiotap.size());
    assert(result.parse_error.empty());
    assert(result.wireless.has_value());
    assert(result.wireless->encapsulation == wirescope::WirelessEncapsulation::Radiotap);
    assert(result.wireless->radiotap.has_value());
    assert(result.wireless->radiotap->payload_offset == 13U);
    assert(result.wireless->ieee80211.has_value());
    assert(result.wireless->ieee80211->status == wirescope::Ieee80211ParseStatus::Ok);
    assert(result.wireless->ieee80211->type == wirescope::Ieee80211FrameType::Management);
    assert(result.wireless->ieee80211->subtype == 8U);
    assert(result.wireless->ieee80211->bssid ==
           wirescope::MacAddress{0x02U, 0U, 0U, 0U, 0xaaU, 0x01U});
    assert(result.wireless->ieee80211->ssid ==
           Bytes({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));
    assert(result.wireless->channel_frequency_mhz == 2412U);
    assert(result.wireless->signal_dbm == -42);
    assert(result.source_mac.empty() && result.destination_mac.empty());
    assert(!result.ipv4 && !result.ipv6);
}

void test_raw_80211_and_wireless_parse_failures() {
    const auto beacon = make_beacon_frame();
    const auto raw = wirescope::decode_packet(
        wirescope::pcap_link_type(0x04000069U), beacon, beacon.size());
    assert(raw.parse_error.empty());
    assert(raw.wireless.has_value());
    assert(raw.wireless->encapsulation == wirescope::WirelessEncapsulation::RawIeee80211);
    assert(!raw.wireless->radiotap.has_value());
    assert(raw.wireless->ieee80211->ssid ==
           Bytes({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));

    const auto truncated_radiotap = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), Bytes{0U, 0U, 12U, 0U, 0U, 0U, 0U, 0x80U}, 12U);
    assert(truncated_radiotap.wireless.has_value());
    assert(truncated_radiotap.wireless->radiotap->status ==
           wirescope::RadiotapParseStatus::Truncated);
    assert(!truncated_radiotap.wireless->ieee80211.has_value());
    assert(!truncated_radiotap.parse_error.empty());

    const auto truncated_frame = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), Bytes{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U,
                                               0x80U, 0U, 0U}, 11U);
    assert(truncated_frame.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Truncated);
    assert(truncated_frame.parse_error.find("IEEE 802.11") != std::string::npos);

    Bytes radiotap_with_fcs{0U, 0U, 9U, 0U, 0x02U, 0U, 0U, 0U, 0x10U};
    radiotap_with_fcs.insert(radiotap_with_fcs.end(), beacon.begin(), beacon.end());
    radiotap_with_fcs.insert(radiotap_with_fcs.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    const auto fcs_result = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), radiotap_with_fcs, radiotap_with_fcs.size());
    assert(fcs_result.parse_error.empty());
    assert(fcs_result.wireless->ieee80211->status == wirescope::Ieee80211ParseStatus::Ok);
    assert(fcs_result.wireless->ieee80211->ssid ==
           Bytes({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));

    Bytes truncated_fcs_capture{0U, 0U, 9U, 0U, 0x02U, 0U, 0U, 0U, 0x10U};
    truncated_fcs_capture.insert(truncated_fcs_capture.end(), beacon.begin(), beacon.end());
    const auto truncated_fcs_result = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), truncated_fcs_capture,
        truncated_fcs_capture.size() + 4U);
    assert(truncated_fcs_result.parse_error.empty());
    assert(truncated_fcs_result.wireless->ieee80211->status ==
           wirescope::Ieee80211ParseStatus::Ok);
    assert(truncated_fcs_result.wire_length > truncated_fcs_result.captured_length);
}

void test_wireless_snap_network_decapsulation_rules() {
    const auto make_data = [](bool protected_frame, std::uint8_t oui_last,
                              std::uint16_t snap_type) {
        Bytes frame{static_cast<std::uint8_t>(protected_frame ? 0x48U : 0x08U),
                    static_cast<std::uint8_t>(protected_frame ? 0x40U : 0U), 0U, 0U};
        frame.insert(frame.end(), 20U, 0U);
        frame.insert(frame.end(), {0xaaU, 0xaaU, 0x03U, 0U, 0U, oui_last,
                                   static_cast<std::uint8_t>(snap_type >> 8U),
                                   static_cast<std::uint8_t>(snap_type)});
        frame.insert(frame.end(), {0x45U, 0U, 0U, 20U, 0U, 1U, 0x40U, 0U,
                                   64U, 17U, 0U, 0U, 192U, 0U, 2U, 1U,
                                   192U, 0U, 2U, 2U});
        return frame;
    };

    const auto clear_ipv4 = make_data(false, 0U, 0x0800U);
    const auto decoded = wirescope::decode_packet(
        wirescope::pcap_link_type(0x04000069U), clear_ipv4, clear_ipv4.size());
    assert(decoded.wireless && decoded.wireless->network_payload_offset == 32U);
    assert(decoded.ipv4 && decoded.ipv4->source_address == "192.0.2.1");

    const auto protected_ipv4 = make_data(true, 0U, 0x0800U);
    const auto protected_decoded = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), protected_ipv4, protected_ipv4.size());
    assert(protected_decoded.wireless && protected_decoded.wireless->ieee80211->protected_frame);
    assert(!protected_decoded.wireless->network_payload_offset);
    assert(!protected_decoded.ipv4 && !protected_decoded.ipv6);

    const auto non_rfc1042 = make_data(false, 0xf8U, 0x0800U);
    const auto unknown_oui = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), non_rfc1042, non_rfc1042.size());
    assert(unknown_oui.wireless && !unknown_oui.wireless->network_payload_offset);
    assert(!unknown_oui.ipv4 && !unknown_oui.ipv6);

    Bytes radiotap{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U};
    radiotap.insert(radiotap.end(), clear_ipv4.begin(), clear_ipv4.end());
    const auto radiotap_decoded = wirescope::decode_packet(
        wirescope::pcap_link_type(0x0400007fU), radiotap, radiotap.size());
    assert(radiotap_decoded.wireless->network_payload_offset == 40U);
    assert(radiotap_decoded.ipv4 && radiotap_decoded.ipv4->source_address == "192.0.2.1");
}

Bytes make_wireless_ipv4_msdu() {
    return Bytes{0xaaU, 0xaaU, 0x03U, 0U, 0U, 0U, 0x08U, 0U,
                 0x45U, 0U, 0U, 20U, 0U, 1U, 0U, 0U,
                 64U, 1U, 0U, 0U, 192U, 0U, 2U, 1U, 192U, 0U, 2U, 2U};
}

Bytes make_wireless_data_frame() {
    Bytes frame(24U, 0U);
    frame[0U] = 0x08U;
    const auto msdu = make_wireless_ipv4_msdu();
    frame.insert(frame.end(), msdu.begin(), msdu.end());
    return frame;
}

Bytes with_radiotap_flags(const Bytes& frame, std::uint8_t flags) {
    Bytes bytes{0U, 0U, 9U, 0U, 0x02U, 0U, 0U, 0U, flags};
    bytes.insert(bytes.end(), frame.begin(), frame.end());
    return bytes;
}

Bytes with_repeated_radiotap_flags(const Bytes& frame, const Bytes& flags) {
    assert(!flags.empty() && flags.size() <= 3U);
    const auto length = static_cast<std::uint8_t>(4U + 5U * flags.size());
    Bytes bytes{0U, 0U, length, 0U};
    for (std::size_t index = 0U; index < flags.size(); ++index) {
        // A namespace reset makes Flags available again in the next bitmap.
        bytes.insert(bytes.end(), {2U, 0U, 0U,
            static_cast<std::uint8_t>(index + 1U < flags.size() ? 0xa0U : 0U)});
    }
    bytes.insert(bytes.end(), flags.begin(), flags.end());
    bytes.insert(bytes.end(), frame.begin(), frame.end());
    return bytes;
}

void test_repeated_radiotap_flags_conservatively_gate_bodies() {
    Bytes response(30U, 0U);
    response[0U] = 0x10U;
    for (const auto& frame : {make_beacon_frame(), make_wireless_data_frame(), response}) {
        for (const std::uint8_t adverse : std::array<std::uint8_t, 3>{0x40U, 0x04U, 0x08U}) {
            for (std::size_t position = 0U; position < 3U; ++position) {
                Bytes flags(3U, 0U);
                flags[position] = adverse;
                const auto bytes = with_repeated_radiotap_flags(frame, flags);
                for (const auto link : {wirescope::pcap_link_type(127U),
                                        wirescope::linux_link_type(803U, 0U)}) {
                    const auto packet = wirescope::decode_packet(link, bytes, bytes.size());
                    const auto& wireless = *packet.wireless;
                    assert(wireless.radiotap->status == wirescope::RadiotapParseStatus::Ok);
                    assert(wireless.ieee80211 && wireless.ieee80211->header_complete);
                    assert(!wireless.evidence_eligible && !wireless.network_payload_offset);
                    assert(!wireless.ieee80211->ssid && !wireless.ieee80211->management_status_code);
                    assert(!packet.ipv4 && !packet.ipv6);
                    if (adverse == 0x40U) {
                        assert(wireless.fcs_validation == wirescope::FcsValidation::ReportedBad);
                    } else if (adverse == 0x04U) {
                        assert(wireless.interpretation == wirescope::InterpretationStatus::Protected);
                    }
                }
            }
        }
    }

    for (const auto& flags : std::array<Bytes, 6>{
             Bytes{0U, 0x10U}, Bytes{0x10U, 0U}, Bytes{0U, 0x20U},
             Bytes{0x20U, 0U}, Bytes{0U, 0x30U}, Bytes{0x30U, 0U}}) {
        const auto bytes = with_repeated_radiotap_flags(make_wireless_data_frame(), flags);
        // An explicit global declaration cannot resolve contradictory Flags.
        for (const std::uint32_t link : {127U, 0x0400007fU, 0x2400007fU}) {
            const auto packet = wirescope::decode_packet(
                wirescope::pcap_link_type(link), bytes, bytes.size());
            const auto& wireless = *packet.wireless;
            assert(wireless.interpretation == wirescope::InterpretationStatus::MetadataUnavailable);
            assert(wireless.interpretation_reason.find("repeated Radiotap Flags") != std::string::npos);
            assert(!wireless.evidence_eligible && !wireless.body_offset);
            assert(!wireless.network_payload_offset && !packet.ipv4 && !packet.ipv6);
            if (((flags[0U] ^ flags[1U]) & 0x10U) != 0U) {
                assert(wireless.fcs_presence == wirescope::FcsPresence::Unknown);
                assert(wireless.body_end == bytes.size());
                assert(wireless.captured_fcs_bytes == 0U);
            }
        }
    }

    // Agreement remains supported, including padding and a partially captured FCS.
    auto qos = make_wireless_data_frame();
    qos[0U] = 0x88U;
    qos.insert(qos.begin() + 24, {3U, 0U, 0xeeU, 0xeeU});
    auto repeated = with_repeated_radiotap_flags(qos, Bytes{0x30U, 0x30U, 0x30U});
    repeated.insert(repeated.end(), {0xdeU, 0xadU, 0xbeU});
    const auto valid = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), repeated, repeated.size() + 1U);
    assert(valid.parse_error.empty() && valid.ipv4);
    assert(valid.wireless->evidence_eligible && valid.wireless->data_padding);
    assert(valid.wireless->frame_offset == 19U && valid.wireless->body_offset == 47U);
    assert(valid.wireless->captured_fcs_bytes == 3U);
}

void test_unknown_fcs_management_fields_require_both_boundaries() {
    // Actual two-byte body followed by CRC32 0xd3c80000 (little-endian).
    // Without a boundary check the CRC becomes status=0 and an association ID.
    const Bytes short_response{
        0x10U, 0U, 0U, 0U, 2U, 0U, 0U, 0U, 0U, 0x10U,
        2U, 0U, 0U, 0U, 0U, 0xa1U, 2U, 0U, 0U, 0U, 0U, 0xa1U,
        0x10U, 0U, 0x5aU, 0x41U, 0U, 0U, 0xc8U, 0xd3U};
    for (const auto link : {wirescope::pcap_link_type(105U),
                            wirescope::pcap_link_type(0x20000069U),
                            wirescope::linux_link_type(801U, 0U)}) {
        const auto packet = wirescope::decode_packet(link, short_response, short_response.size());
        const auto& wireless = *packet.wireless;
        const auto& frame = *wireless.ieee80211;
        assert(frame.status == wirescope::Ieee80211ParseStatus::Ok && frame.header_complete);
        assert(frame.sequence_number == 1U && frame.bssid == frame.transmitter);
        assert(frame.body_status == wirescope::InterpretationStatus::MetadataUnavailable);
        assert(!frame.management_status_code && !frame.ssid);
        assert(wireless.interpretation == wirescope::InterpretationStatus::MetadataUnavailable);
        // The common MAC header can still count; body_status independently
        // prevents this from establishing a plaintext management transaction.
        assert(wireless.evidence_eligible && wireless.fcs_presence == wirescope::FcsPresence::Unknown);
        assert(wireless.body_end == short_response.size() && wireless.captured_fcs_bytes == 0U);
    }
    const auto known_present = wirescope::decode_packet(
        wirescope::pcap_link_type(0x24000069U), short_response, short_response.size());
    assert(known_present.wireless->ieee80211->status == wirescope::Ieee80211ParseStatus::Truncated);
    assert(!known_present.wireless->ieee80211->management_status_code);
    const auto known_absent = wirescope::decode_packet(
        wirescope::pcap_link_type(0x04000069U), short_response, short_response.size());
    assert(known_absent.wireless->ieee80211->management_status_code == 0U);
    assert(known_absent.wireless->evidence_eligible);

    auto beacon = make_beacon_frame();
    const auto ambiguous = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), beacon, beacon.size());
    assert(!ambiguous.wireless->ieee80211->ssid && ambiguous.wireless->evidence_eligible);

    // SSID ends before the possible trailer. Both complete IE walks agree, so
    // an unknown boundary need not discard this established raw-frame field.
    beacon.insert(beacon.end(), {1U, 2U, 0x82U, 0x84U});
    const auto common = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), beacon, beacon.size());
    assert(common.wireless->ieee80211->ssid ==
           Bytes({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));
    assert(common.wireless->evidence_eligible);
    assert(common.wireless->ieee80211->body_status == wirescope::InterpretationStatus::FullyInterpreted);
    assert(common.wireless->interpretation == wirescope::InterpretationStatus::PartiallyInterpreted);
    assert(common.wireless->body_end == beacon.size());
    assert(common.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
}

void test_unknown_fcs_network_requires_self_lengths_before_possible_trailer() {
    auto udp = make_wireless_ipv4_msdu();
    udp[11U] = 28U; // IPv4 total length, including the UDP header.
    udp[17U] = 17U;
    append_udp(udp, 8U);
    Bytes ipv6{0xaaU, 0xaaU, 3U, 0U, 0U, 0U, 0x86U, 0xddU};
    append_ipv6_base(ipv6, 0U, 59U);
    for (const auto& msdu : {make_wireless_ipv4_msdu(), udp, ipv6}) {
        for (std::size_t trailing = 0U; trailing <= 4U; ++trailing) {
            Bytes frame(24U, 0U);
            frame[0U] = 0x08U;
            frame.insert(frame.end(), msdu.begin(), msdu.end());
            frame.insert(frame.end(), trailing, 0xeeU);
            for (const auto link : {wirescope::pcap_link_type(105U),
                                    wirescope::linux_link_type(801U, 0U)}) {
                const auto packet = wirescope::decode_packet(link, frame, frame.size());
                const auto& wireless = *packet.wireless;
                assert(wireless.fcs_presence == wirescope::FcsPresence::Unknown);
                assert(wireless.body_end == frame.size() && wireless.captured_fcs_bytes == 0U);
                if (trailing < 4U) {
                    assert(!packet.ipv4 && !packet.ipv6 && packet.ether_type == 0U);
                    assert(!wireless.network_payload_offset && wireless.evidence_eligible);
                    assert(wireless.interpretation == wirescope::InterpretationStatus::MetadataUnavailable);
                    assert(wireless.ieee80211->body_status == wirescope::InterpretationStatus::MetadataUnavailable);
                } else {
                    assert(packet.parse_error.empty());
                    assert(packet.ipv4 || packet.ipv6);
                    assert(wireless.network_payload_offset == 32U && wireless.evidence_eligible);
                    assert(wireless.interpretation == wirescope::InterpretationStatus::PartiallyInterpreted);
                }
            }
            const auto explicit_absent = wirescope::decode_packet(
                wirescope::pcap_link_type(0x04000069U), frame, frame.size());
            assert(explicit_absent.parse_error.empty());
            assert(explicit_absent.ipv4 || explicit_absent.ipv6);
        }
    }
}

void test_unknown_fcs_header_aggregates_require_a_common_complete_header() {
    Bytes ack(10U, 0U);
    ack[0U] = 0xd4U;
    const auto ambiguous = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), ack, ack.size());
    assert(ambiguous.wireless->ieee80211->header_complete);
    assert(!ambiguous.wireless->evidence_eligible);
    const auto known_absent = wirescope::decode_packet(
        wirescope::pcap_link_type(0x04000069U), ack, ack.size());
    assert(known_absent.wireless->evidence_eligible);
    ack.insert(ack.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    const auto common = wirescope::decode_packet(
        wirescope::pcap_link_type(105U), ack, ack.size());
    assert(common.wireless->evidence_eligible);
    assert(common.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
}

void test_wireless_partial_fcs_boundaries() {
    const auto beacon = make_beacon_frame();
    auto full = with_radiotap_flags(beacon, 0x10U);
    full.insert(full.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    for (std::size_t missing = 0U; missing <= 5U; ++missing) {
        const Bytes captured(full.begin(), full.end() - static_cast<std::ptrdiff_t>(missing));
        for (const auto link : {wirescope::pcap_link_type(127U),
                                wirescope::linux_link_type(803U, 0U)}) {
            const auto packet = wirescope::decode_packet(link, captured, full.size());
            assert(packet.wireless && packet.wireless->ieee80211);
            const auto& wireless = *packet.wireless;
            assert(wireless.frame_offset == 9U);
            assert(wireless.body_end == std::min(captured.size(), full.size() - 4U));
            assert(wireless.captured_fcs_bytes == (missing < 4U ? 4U - missing : 0U));
            assert(wireless.fcs_presence == wirescope::FcsPresence::Present);
            assert(wireless.fcs_validation == wirescope::FcsValidation::NotChecked);
            assert(wireless.body_complete == (missing <= 4U));
            assert(wireless.evidence_eligible == (missing <= 4U));
            if (missing <= 4U) {
                assert(packet.parse_error.empty());
                assert(wireless.ieee80211->body_status ==
                       wirescope::InterpretationStatus::FullyInterpreted);
                assert(wireless.ieee80211->ssid ==
                       Bytes({'W', 'i', 'r', 'e', 'S', 'c', 'o', 'p', 'e'}));
            } else {
                assert(wireless.interpretation == wirescope::InterpretationStatus::Incomplete);
            }
        }
    }

    const auto invalid_lengths = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), full, full.size() - 1U);
    assert(invalid_lengths.wireless->interpretation == wirescope::InterpretationStatus::Malformed);
    assert(!invalid_lengths.wireless->evidence_eligible);
    const auto fcs_too_short = with_radiotap_flags(Bytes{0x80U, 0U, 0U}, 0x10U);
    const auto invalid_fcs = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), fcs_too_short, fcs_too_short.size());
    assert(invalid_fcs.wireless->interpretation == wirescope::InterpretationStatus::Malformed);
    assert(!invalid_fcs.wireless->ieee80211);
}

void test_wireless_fcs_metadata_sources_and_conflicts() {
    auto data = make_wireless_data_frame();
    // The self-length-delimited IP datagram precedes a possible FCS boundary.
    // Unknown framing can establish those bytes without guessing a trailer.
    data.insert(data.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    for (const auto link : {wirescope::pcap_link_type(105U),
                            wirescope::pcap_link_type(0x20000069U),
                            wirescope::linux_link_type(801U, 0U)}) {
        const auto packet = wirescope::decode_packet(link, data, data.size());
        assert(packet.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
        assert(packet.wireless->fcs_validation == wirescope::FcsValidation::Unavailable);
        assert(packet.wireless->body_end == data.size());
        assert(packet.wireless->body_complete);
        assert(packet.ipv4 && packet.wireless->network_payload_offset == 32U);
    }
    const auto explicit_absent = wirescope::decode_packet(
        wirescope::pcap_link_type(0x04000069U), data, data.size());
    assert(explicit_absent.wireless->fcs_presence == wirescope::FcsPresence::Absent);
    assert(explicit_absent.wireless->fcs_source == "pcap_global");
    assert(explicit_absent.ipv4);

    auto with_fcs = data;
    with_fcs.insert(with_fcs.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    for (std::size_t missing = 0U; missing <= 4U; ++missing) {
        const auto captured = std::span<const std::uint8_t>(with_fcs).first(with_fcs.size() - missing);
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(0x24000069U), captured, with_fcs.size());
        assert(packet.wireless->fcs_presence == wirescope::FcsPresence::Present);
        assert(packet.wireless->fcs_source == "pcap_global");
        assert(packet.wireless->body_end == data.size());
        assert(packet.wireless->captured_fcs_bytes == 4U - missing);
        assert(packet.wireless->body_complete && packet.ipv4);
    }

    Bytes no_flags{0U, 0U, 8U, 0U, 0U, 0U, 0U, 0U};
    no_flags.insert(no_flags.end(), data.begin(), data.end());
    const auto unknown = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), no_flags, no_flags.size());
    assert(unknown.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
    assert(unknown.wireless->body_end == no_flags.size());
    assert(unknown.ipv4);
    no_flags.insert(no_flags.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
    const auto unknown_trailer = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), no_flags, no_flags.size());
    assert(unknown_trailer.wireless->fcs_presence == wirescope::FcsPresence::Unknown);
    assert(unknown_trailer.wireless->body_end == no_flags.size());
    assert(unknown_trailer.wireless->captured_fcs_bytes == 0U);
    assert(unknown_trailer.ipv4 && unknown_trailer.ipv4->total_length == 20U);
    const auto global_fallback = wirescope::decode_packet(
        wirescope::pcap_link_type(0x2400007fU), no_flags, no_flags.size());
    assert(global_fallback.wireless->fcs_source == "pcap_global");
    assert(global_fallback.wireless->captured_fcs_bytes == 4U);
    assert(global_fallback.ipv4);

    const auto flags_absent = with_radiotap_flags(data, 0U);
    const auto conflict = wirescope::decode_packet(
        wirescope::pcap_link_type(0x2400007fU), flags_absent, flags_absent.size());
    assert(conflict.wireless->fcs_source == "radiotap");
    assert(conflict.wireless->fcs_presence == wirescope::FcsPresence::Absent);
    assert(conflict.wireless->body_end == flags_absent.size());
    assert(conflict.wireless->interpretation == wirescope::InterpretationStatus::MetadataUnavailable);
    assert(!conflict.wireless->evidence_eligible && !conflict.ipv4);
    assert(!conflict.wireless->network_payload_offset);

    const auto flags_present = with_radiotap_flags(with_fcs, 0x10U);
    const auto opposite_conflict = wirescope::decode_packet(
        wirescope::pcap_link_type(0x0400007fU), flags_present, flags_present.size());
    assert(opposite_conflict.wireless->fcs_presence == wirescope::FcsPresence::Present);
    assert(opposite_conflict.wireless->body_end == flags_present.size() - 4U);
    assert(!opposite_conflict.wireless->evidence_eligible && !opposite_conflict.ipv4);
    const auto agreeing = wirescope::decode_packet(
        wirescope::pcap_link_type(0x2400007fU), flags_present, flags_present.size());
    assert(agreeing.wireless->body_end == flags_present.size() - 4U);
    assert(agreeing.wireless->evidence_eligible && agreeing.ipv4);

    const auto unsupported = wirescope::decode_packet(
        wirescope::pcap_link_type(0x14000069U), with_fcs, with_fcs.size());
    assert(unsupported.wireless->interpretation == wirescope::InterpretationStatus::Unsupported);
    assert(!unsupported.wireless->evidence_eligible && !unsupported.ipv4);
}

void test_wireless_bad_fcs_suppresses_interpretation() {
    Bytes association_response(30U, 0U);
    association_response[0U] = 0x10U;
    for (const auto& frame : {make_beacon_frame(), make_wireless_data_frame(), association_response}) {
        for (const auto flags : {0x40U, 0x50U}) {
            auto bytes = with_radiotap_flags(frame, static_cast<std::uint8_t>(flags));
            if ((flags & 0x10U) != 0U) bytes.insert(bytes.end(), {0xdeU, 0xadU, 0xbeU, 0xefU});
            const auto packet = wirescope::decode_packet(
                wirescope::pcap_link_type(127U), bytes, bytes.size());
            assert(packet.wireless->fcs_validation == wirescope::FcsValidation::ReportedBad);
            assert(packet.wireless->ieee80211->header_complete);
            assert(!packet.wireless->ieee80211->ssid);
            assert(!packet.wireless->ieee80211->management_status_code);
            assert(!packet.wireless->evidence_eligible && !packet.ipv4 && !packet.ipv6);
            assert(!packet.wireless->network_payload_offset);
            assert(wirescope::packet_info_string(packet).find("bad FCS") != std::string::npos);
        }
    }
}

void test_radiotap_encryption_and_fragment_metadata_suppress_plaintext() {
    Bytes association_response(30U, 0U);
    association_response[0U] = 0x10U;
    for (const auto& frame : {make_beacon_frame(), make_wireless_data_frame(), association_response}) {
        for (const auto flags : {0x04U, 0x08U, 0x0cU}) {
            const auto bytes = with_radiotap_flags(frame, static_cast<std::uint8_t>(flags));
            for (const auto link : {wirescope::pcap_link_type(127U),
                                    wirescope::linux_link_type(803U, 0U)}) {
                const auto packet = wirescope::decode_packet(link, bytes, bytes.size());
                assert(packet.wireless && packet.wireless->ieee80211);
                const auto& wireless = *packet.wireless;
                const auto& mac = *wireless.ieee80211;
                assert(mac.header_complete && !mac.protected_frame);
                assert(!mac.more_fragments && mac.fragment_number == 0U);
                assert(wireless.frame_offset == 9U && wireless.body_offset == 33U);
                assert(wireless.body_end == bytes.size() && wireless.body_complete);
                assert(!wireless.evidence_eligible);
                assert(!mac.ssid && !mac.management_status_code);
                assert(!packet.ipv4 && !packet.ipv6 && !wireless.network_payload_offset);
                if ((flags & 0x04U) != 0U) {
                    assert(wireless.interpretation == wirescope::InterpretationStatus::Protected);
                    assert(wireless.interpretation_reason.find("encryption") != std::string::npos);
                } else {
                    assert(wireless.interpretation == wirescope::InterpretationStatus::Unsupported);
                    assert(wireless.interpretation_reason.find("fragment identity") != std::string::npos);
                }
            }
        }
    }

    // Matching MAC fragment fields remain eligible for the existing bounded
    // reassembler; Flags alone must neither invent nor erase those identities.
    for (const auto fragment : {0U, 1U}) {
        auto frame = make_wireless_data_frame();
        frame[1U] = fragment == 0U ? 0x04U : 0U;
        frame[22U] = static_cast<std::uint8_t>(fragment);
        const auto bytes = with_radiotap_flags(frame, 0x08U);
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(127U), bytes, bytes.size());
        const auto& wireless = *packet.wireless;
        assert(wireless.ieee80211->fragment_number == fragment);
        assert(wireless.ieee80211->body_status == wirescope::InterpretationStatus::FragmentPending);
        assert(wireless.interpretation == wirescope::InterpretationStatus::FragmentPending);
        assert(wireless.evidence_eligible);
        assert(!packet.ipv4 && !wireless.network_payload_offset);
    }
}

void test_wireless_datapad_offsets_and_truncation() {
    const auto msdu = make_wireless_ipv4_msdu();
    for (const std::size_t header_length : {26U, 32U}) {
        Bytes frame(header_length, 0U);
        frame[0U] = 0x88U; // QoS data.
        if (header_length == 32U) frame[1U] = 0x03U; // Four addresses.
        const auto padding = (4U - header_length % 4U) % 4U;
        frame.insert(frame.end(), padding, 0xeeU);
        frame.insert(frame.end(), msdu.begin(), msdu.end());
        const auto bytes = with_radiotap_flags(frame, 0x20U);
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(127U), bytes, bytes.size());
        assert(packet.parse_error.empty());
        assert(packet.wireless->data_padding);
        assert(packet.wireless->ieee80211->header_length == header_length);
        assert(packet.wireless->ieee80211->payload_offset == header_length + padding);
        assert(packet.wireless->body_offset == 9U + header_length + padding);
        assert(packet.wireless->network_payload_offset == 9U + header_length + padding + 8U);
        assert(packet.ipv4 && packet.ipv4->source_address == "192.0.2.1");

        auto fcs_bytes = with_radiotap_flags(frame, 0x30U);
        fcs_bytes.insert(fcs_bytes.end(), {0xdeU, 0xadU, 0xbeU});
        const auto partial_fcs = wirescope::decode_packet(
            wirescope::pcap_link_type(127U), fcs_bytes, fcs_bytes.size() + 1U);
        assert(partial_fcs.wireless->body_complete);
        assert(partial_fcs.wireless->captured_fcs_bytes == 3U);
        assert(partial_fcs.wireless->body_end == bytes.size());
        assert(partial_fcs.wireless->network_payload_offset == packet.wireless->network_payload_offset);
        assert(partial_fcs.ipv4 && partial_fcs.parse_error.empty());
    }
    Bytes truncated(27U, 0U);
    truncated[0U] = 0x88U;
    const auto bytes = with_radiotap_flags(truncated, 0x20U);
    const auto packet = wirescope::decode_packet(
        wirescope::pcap_link_type(127U), bytes, bytes.size());
    assert(!packet.wireless->evidence_eligible && !packet.ipv4);
    assert(packet.wireless->interpretation == wirescope::InterpretationStatus::Incomplete);
}

void test_wireless_unsupported_and_fragmented_data_never_decapsulates() {
    for (const auto fragment : {0U, 1U}) {
        auto data = make_wireless_data_frame();
        data[1U] = fragment == 0U ? 0x04U : 0U;
        data[22U] = static_cast<std::uint8_t>(fragment);
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(0x04000069U), data, data.size());
        assert(!packet.ipv4 && !packet.wireless->network_payload_offset);
        assert(packet.wireless->interpretation == wirescope::InterpretationStatus::FragmentPending);
    }
    for (const auto subtype : {0x48U, 0x88U, 0xc8U}) {
        auto data = make_wireless_data_frame();
        data[0U] = static_cast<std::uint8_t>(subtype);
        if ((subtype & 0x80U) != 0U) {
            data.insert(data.begin() + 24, {0x80U, 0U}); // A-MSDU in QoS control.
        }
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(0x04000069U), data, data.size());
        assert(!packet.ipv4 && !packet.wireless->network_payload_offset);
    }
    for (const bool ht_control : {false, true}) {
        auto data = make_wireless_data_frame();
        data[0U] = 0x88U;
        data.insert(data.begin() + 24, {0U, static_cast<std::uint8_t>(ht_control ? 0U : 1U)});
        if (ht_control) {
            data[1U] = 0x80U;
            data.insert(data.begin() + 26, 4U, 0U);
        }
        const auto packet = wirescope::decode_packet(
            wirescope::pcap_link_type(0x04000069U), data, data.size());
        assert(!packet.ipv4 && !packet.wireless->network_payload_offset);
        assert(packet.wireless->interpretation == wirescope::InterpretationStatus::Unsupported);
        if (ht_control) assert(packet.wireless->ieee80211->header_length == 30U);
        else assert(packet.wireless->ieee80211->mesh_control_present);
    }
}

void test_derived_wireless_msdu_decoding() {
    const auto msdu = make_wireless_ipv4_msdu();
    const auto packet = wirescope::decode_wireless_msdu(msdu);
    assert(packet.captured_length == msdu.size() && packet.wire_length == 0U);
    assert(!packet.wireless && packet.parse_error.empty());
    assert(packet.ipv4 && packet.ipv4->source_address == "192.0.2.1");
    for (std::size_t length = 0U; length < 8U; ++length) {
        const auto truncated = wirescope::decode_wireless_msdu(
            std::span<const std::uint8_t>(msdu).first(length));
        assert(!truncated.parse_error.empty() && !truncated.ipv4);
    }
    auto unsupported = msdu;
    unsupported[5U] = 0xf8U;
    assert(!wirescope::decode_wireless_msdu(unsupported).parse_error.empty());
    unsupported = msdu;
    unsupported[7U] = 0x06U;
    assert(!wirescope::decode_wireless_msdu(unsupported).parse_error.empty());
    const auto truncated_ip = wirescope::decode_wireless_msdu(
        std::span<const std::uint8_t>(msdu).first(12U));
    assert(truncated_ip.parse_error.find("truncated IPv4") != std::string::npos);
    assert(!truncated_ip.ipv4);

    Bytes ipv6{0xaaU, 0xaaU, 0x03U, 0U, 0U, 0U, 0x86U, 0xddU};
    append_ipv6_base(ipv6, 0U, 59U);
    const auto ipv6_packet = wirescope::decode_wireless_msdu(ipv6);
    assert(ipv6_packet.ipv6 && ipv6_packet.parse_error.empty());
    assert(ipv6_packet.wire_length == 0U && !ipv6_packet.wireless);
}

} // namespace

int main() {
    // Existing Ethernet and IPv4 regression coverage.
    test_truncated_ethernet();
    test_arp_frame();
    test_ipv4_udp_frame();
    test_ipv4_tcp_syn_frame();
    test_non_initial_ipv4_fragment_skips_transport();
    test_truncated_ipv4_is_reported_without_transport_decode();
    test_first_ipv4_fragment_can_contain_partial_udp_datagram();

    // IPv6 address formatting.
    test_ipv6_formatting_compresses_middle_zero_run();
    test_ipv6_formatting_handles_all_zero_address();
    test_ipv6_formatting_handles_leading_and_trailing_zero_runs();
    test_ipv6_formatting_does_not_compress_single_zero_group();
    test_ipv6_formatting_uses_first_longest_run_on_tie();

    // VLAN parsing.
    test_single_vlan_tag_decodes_ipv4_at_correct_offset();
    test_vlan_tagged_ipv6_frame();
    test_stacked_vlan_tags_preserve_outer_and_inner_tags();
    test_truncated_vlan_tag_is_reported();

    // IPv6 base header and transport parsing.
    test_ipv6_udp_frame();
    test_ipv6_tcp_syn_frame();
    test_truncated_ipv6_base_header_is_reported();
    test_truncated_ipv6_payload_is_reported_without_transport_decode();
    test_wrong_version_in_ipv6_frame_is_reported();

    // IPv6 extension headers and fragmentation.
    test_ipv6_hop_by_hop_header_then_udp();
    test_ipv6_extension_header_chain();
    test_first_ipv6_fragment_can_contain_partial_udp_datagram();
    test_non_initial_ipv6_fragment_skips_transport();
    test_ipv6_extension_header_exceeding_declared_payload_is_reported();
    test_duplicate_ipv6_fragment_headers_are_reported();

    // Explicit offline wireless link-type routing.
    test_wireless_link_type_routing_and_radiotap_metadata();
    test_raw_80211_and_wireless_parse_failures();
    test_wireless_snap_network_decapsulation_rules();
    test_repeated_radiotap_flags_conservatively_gate_bodies();
    test_unknown_fcs_management_fields_require_both_boundaries();
    test_unknown_fcs_network_requires_self_lengths_before_possible_trailer();
    test_unknown_fcs_header_aggregates_require_a_common_complete_header();
    test_wireless_partial_fcs_boundaries();
    test_wireless_fcs_metadata_sources_and_conflicts();
    test_wireless_bad_fcs_suppresses_interpretation();
    test_radiotap_encryption_and_fragment_metadata_suppress_plaintext();
    test_wireless_datapad_offsets_and_truncation();
    test_wireless_unsupported_and_fragmented_data_never_decapsulates();
    test_derived_wireless_msdu_decoding();

    std::cout << "All decoder tests passed.\n";
}
