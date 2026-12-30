#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>
#include <variant>
#include "wirescope/link_type.hpp"
#include "wirescope/ieee80211_parser.hpp"
#include "wirescope/radiotap_parser.hpp"
#include "wirescope/wireless_interpretation.hpp"

namespace wirescope {

struct TcpInfo {
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::uint32_t sequence_number{};
    std::uint32_t acknowledgement_number{};
    std::uint8_t flags{};
    std::uint16_t window_size{};
    std::size_t header_length{};
};

struct UdpInfo {
    std::uint16_t source_port{};
    std::uint16_t destination_port{};
    std::uint16_t length{};
};

using TransportInfo = std::variant<TcpInfo, UdpInfo>;

struct VlanTag {
    std::uint16_t tag_protocol_id{};
    std::uint8_t priority{};
    bool drop_eligible{};
    std::uint16_t vlan_id{};
    std::uint16_t encapsulated_ether_type{};
};

struct Ipv4Info {
    std::string source_address;
    std::string destination_address;
    std::uint8_t ttl{};
    std::uint8_t protocol{};
    std::uint16_t total_length{};
    std::uint16_t identification{};
    std::uint16_t fragment_offset{};
    bool more_fragments{};
    std::size_t header_length{};
    std::optional<TransportInfo> transport;
};

struct Ipv6ExtensionInfo {
    std::uint8_t type{};
    std::uint8_t next_header{};
    std::size_t header_length{};
};

struct Ipv6FragmentInfo {
    std::uint16_t offset{};
    bool more_fragments{};
    std::uint32_t identification{};
};

struct Ipv6Info {
    std::string source_address;
    std::string destination_address;
    std::uint8_t traffic_class{};
    std::uint32_t flow_label{};
    std::uint16_t payload_length{};
    std::uint8_t next_header{};
    std::uint8_t upper_layer_protocol{};
    std::uint8_t hop_limit{};
    std::size_t header_length{};
    std::vector<Ipv6ExtensionInfo> extension_headers;
    std::optional<Ipv6FragmentInfo> fragment;
    std::optional<TransportInfo> transport;
};

enum class WirelessEncapsulation {
    RawIeee80211,
    Radiotap,
};

struct WirelessPacketInfo {
    WirelessEncapsulation encapsulation{WirelessEncapsulation::RawIeee80211};
    std::optional<RadiotapHeader> radiotap;
    std::optional<Ieee80211Frame> ieee80211;
    std::optional<std::size_t> network_payload_offset;
    std::optional<std::uint16_t> channel_frequency_mhz;
    std::optional<std::int8_t> signal_dbm;
    InterpretationStatus interpretation{InterpretationStatus::MetadataUnavailable};
    std::string interpretation_reason;
    FcsPresence fcs_presence{FcsPresence::Unknown};
    FcsValidation fcs_validation{FcsValidation::Unavailable};
    std::string fcs_source{"unavailable"};
    std::size_t captured_fcs_bytes{};
    bool data_padding{};
    // Absolute offsets into original captured bytes, excluding any trailing FCS.
    std::size_t frame_offset{};
    std::size_t body_end{};
    std::optional<std::size_t> body_offset;
    bool body_complete{};
    bool evidence_eligible{};
};

struct PacketSummary {
    std::size_t captured_length{};
    std::size_t wire_length{};
    std::string source_mac;
    std::string destination_mac;
    std::uint16_t ether_type{};
    std::vector<VlanTag> vlan_tags;
    std::optional<Ipv4Info> ipv4;
    std::optional<Ipv6Info> ipv6;
    std::optional<WirelessPacketInfo> wireless;
    std::string parse_error;
};

[[nodiscard]] PacketSummary decode_ethernet(
    std::span<const std::uint8_t> frame,
    std::size_t wire_length
);
[[nodiscard]] PacketSummary decode_packet(LinkType link_type, std::span<const std::uint8_t> bytes,
                                           std::size_t wire_length);
// Decode an independently reassembled MSDU, beginning with RFC1042 LLC/SNAP.
// This is derived data, not a captured frame or an additional wire packet.
[[nodiscard]] PacketSummary decode_wireless_msdu(std::span<const std::uint8_t> payload);
[[nodiscard]] std::string format_mac(std::span<const std::uint8_t, 6> address);
[[nodiscard]] std::string format_ipv4(std::span<const std::uint8_t, 4> address);
[[nodiscard]] std::string format_ipv6(std::span<const std::uint8_t, 16> address);
[[nodiscard]] std::string format_tcp_flags(std::uint8_t flags);
[[nodiscard]] std::string packet_protocol_name(const PacketSummary& packet);
[[nodiscard]] std::string packet_info_string(const PacketSummary& packet);

} // namespace wirescope
