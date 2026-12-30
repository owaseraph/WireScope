#include "wirescope/decoder.hpp"

#include <algorithm>
#include <array>
#include <iomanip>
#include <sstream>
#include <string_view>
#include <utility>

namespace wirescope {
namespace {

constexpr std::uint16_t ether_type_ipv4 = 0x0800U;
constexpr std::uint16_t ether_type_ipv6 = 0x86DDU;
constexpr std::uint16_t ether_type_vlan = 0x8100U;
constexpr std::uint16_t ether_type_service_vlan = 0x88A8U;

constexpr std::uint8_t protocol_tcp = 6U;
constexpr std::uint8_t protocol_udp = 17U;

constexpr std::uint8_t ipv6_hop_by_hop = 0U;
constexpr std::uint8_t ipv6_routing = 43U;
constexpr std::uint8_t ipv6_fragment = 44U;
constexpr std::uint8_t ipv6_destination_options = 60U;

[[nodiscard]] std::uint16_t read_u16(
    std::span<const std::uint8_t> bytes,
    std::size_t offset
) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8U) |
        static_cast<std::uint16_t>(bytes[offset + 1U])
    );
}

[[nodiscard]] std::uint32_t read_u32(
    std::span<const std::uint8_t> bytes,
    std::size_t offset
) {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24U) |
           (static_cast<std::uint32_t>(bytes[offset + 1U]) << 16U) |
           (static_cast<std::uint32_t>(bytes[offset + 2U]) << 8U) |
           static_cast<std::uint32_t>(bytes[offset + 3U]);
}

[[nodiscard]] bool has_bytes(
    std::span<const std::uint8_t> bytes,
    std::size_t offset,
    std::size_t count
) {
    return offset <= bytes.size() && count <= bytes.size() - offset;
}

void set_parse_error(std::string& current_error, std::string_view new_error) {
    if (current_error.empty()) {
        current_error = new_error;
    }
}

[[nodiscard]] bool is_vlan_ether_type(std::uint16_t ether_type) {
    return ether_type == ether_type_vlan ||
           ether_type == ether_type_service_vlan;
}

[[nodiscard]] bool is_ipv6_extension_header(std::uint8_t next_header) {
    return next_header == ipv6_hop_by_hop ||
           next_header == ipv6_routing ||
           next_header == ipv6_fragment ||
           next_header == ipv6_destination_options;
}

[[nodiscard]] const RadiotapField* radiotap_field(const RadiotapHeader& header,
                                                  std::uint16_t index) {
    const auto field = std::find_if(header.fields.begin(), header.fields.end(),
                                    [index](const RadiotapField& candidate) {
                                        return candidate.index == index;
                                    });
    return field == header.fields.end() ? nullptr : &*field;
}

[[nodiscard]] std::uint16_t read_radiotap_u16(std::span<const std::uint8_t> bytes,
                                              std::size_t offset) {
    return static_cast<std::uint16_t>(bytes[offset]) |
           static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U);
}

void constrain_unknown_fcs_management_body(std::span<const std::uint8_t> bytes,
                                           Ieee80211ParseOptions options,
                                           Ieee80211Frame& frame) {
    if (frame.type != Ieee80211FrameType::Management ||
        frame.body_status != InterpretationStatus::FullyInterpreted) return;

    // Neither interpretation is selected as the actual capture framing. Only
    // retain body fields that are established by both the no-FCS and four-byte
    // FCS interpretations, with independently complete management bodies.
    const auto alternative = bytes.size() >= 4U
        ? parse_ieee80211_frame(bytes.first(bytes.size() - 4U), options)
        : Ieee80211Frame{};
    if (alternative.status == Ieee80211ParseStatus::Ok &&
        alternative.body_status == InterpretationStatus::FullyInterpreted &&
        alternative.ssid == frame.ssid &&
        alternative.management_status_code == frame.management_status_code &&
        alternative.management_reason_code == frame.management_reason_code &&
        alternative.authentication_algorithm == frame.authentication_algorithm &&
        alternative.authentication_transaction == frame.authentication_transaction) return;

    frame.ssid.reset();
    frame.management_status_code.reset();
    frame.management_reason_code.reset();
    frame.authentication_algorithm.reset();
    frame.authentication_transaction.reset();
    frame.body_status = InterpretationStatus::MetadataUnavailable;
    frame.body_reason = "FCS boundary unknown; management body fields are not established under both possible trailer boundaries";
}

void decode_ipv4(std::span<const std::uint8_t> frame, std::size_t ip_offset,
                 PacketSummary& result);
void decode_ipv6(std::span<const std::uint8_t> frame, std::size_t ip_offset,
                 PacketSummary& result);

[[nodiscard]] PacketSummary decode_wireless(
    LinkType link_type,
    std::span<const std::uint8_t> bytes,
    std::size_t wire_length,
    WirelessEncapsulation encapsulation
) {
    PacketSummary summary;
    summary.captured_length = bytes.size();
    summary.wire_length = wire_length;
    WirelessPacketInfo wireless;
    wireless.encapsulation = encapsulation;
    wireless.body_end = bytes.size();
    std::optional<std::size_t> global_fcs_length;
    if (const auto* pcap = std::get_if<PcapLinkType>(&link_type.framing);
        pcap != nullptr && (pcap->value & 0x04000000U) != 0U) {
        // pcap-savefile(5): P makes the high nibble meaningful; its unit is
        // 16-bit words, not bytes. P clear leaves the FCS length unknown.
        global_fcs_length = static_cast<std::size_t>((pcap->value >> 28U) & 0x0fU) * 2U;
    }
    std::optional<std::uint8_t> radiotap_flags;
    bool radiotap_fcs_conflict = false;
    bool radiotap_padding_conflict = false;
    if (encapsulation == WirelessEncapsulation::Radiotap) {
        wireless.radiotap = parse_radiotap(bytes);
        const auto& radiotap = *wireless.radiotap;
        if (radiotap.status != RadiotapParseStatus::Ok) {
            summary.parse_error = "Radiotap: " + radiotap.error;
            wireless.interpretation = radiotap.status == RadiotapParseStatus::Truncated
                ? InterpretationStatus::Incomplete
                : radiotap.status == RadiotapParseStatus::UnsupportedField
                    ? InterpretationStatus::Unsupported : InterpretationStatus::Malformed;
            wireless.interpretation_reason = summary.parse_error;
            summary.wireless = std::move(wireless);
            return summary;
        }
        if (radiotap.payload_offset > bytes.size()) {
            summary.parse_error = "Radiotap payload offset exceeds captured bytes";
            wireless.interpretation = InterpretationStatus::Malformed;
            wireless.interpretation_reason = summary.parse_error;
            summary.wireless = std::move(wireless);
            return summary;
        }

        if (const auto* channel = radiotap_field(radiotap, 3U);
            channel != nullptr && channel->length >= 2U &&
            has_bytes(bytes.first(radiotap.length), channel->offset, 2U)) {
            wireless.channel_frequency_mhz = read_radiotap_u16(bytes, channel->offset);
        }
        if (const auto* signal = radiotap_field(radiotap, 5U);
            signal != nullptr && signal->length >= 1U &&
            has_bytes(bytes.first(radiotap.length), signal->offset, 1U)) {
            const int raw_signal = static_cast<int>(bytes[signal->offset]);
            wireless.signal_dbm = static_cast<std::int8_t>(
                raw_signal < 128 ? raw_signal : raw_signal - 256);
        }

        wireless.frame_offset = radiotap.payload_offset;
        for (const auto& field : radiotap.fields) {
            if (field.index != 1U || field.length < 1U ||
                !has_bytes(bytes.first(radiotap.length), field.offset, 1U)) continue;
            const auto flags = bytes[field.offset];
            if (radiotap_flags) {
                // Namespace resets can repeat Flags. Any adverse indication
                // applies, but inconsistent framing cannot be resolved by OR.
                const auto difference = static_cast<std::uint8_t>(*radiotap_flags ^ flags);
                radiotap_fcs_conflict |= (difference & 0x10U) != 0U;
                radiotap_padding_conflict |= (difference & 0x20U) != 0U;
                *radiotap_flags = static_cast<std::uint8_t>(*radiotap_flags | flags);
            } else {
                radiotap_flags = flags;
            }
        }
    }

    std::optional<std::size_t> fcs_length = global_fcs_length;
    const bool radiotap_framing_conflict = radiotap_fcs_conflict || radiotap_padding_conflict;
    bool metadata_conflict = radiotap_framing_conflict;
    bool unsupported_fcs = false;
    const bool reported_bad = radiotap_flags && (*radiotap_flags & 0x40U) != 0U;
    const bool reported_encrypted = radiotap_flags && (*radiotap_flags & 0x04U) != 0U;
    const bool reported_fragmented = radiotap_flags && (*radiotap_flags & 0x08U) != 0U;
    if (radiotap_flags) {
        // Per-frame Flags are authoritative for framing. A contradictory
        // explicit global declaration still makes body interpretation unsafe.
        if (radiotap_fcs_conflict) {
            fcs_length.reset();
        } else {
            fcs_length = (*radiotap_flags & 0x10U) != 0U ? 4U : 0U;
            metadata_conflict |= global_fcs_length && *global_fcs_length != *fcs_length;
        }
        wireless.fcs_source = "radiotap";
        wireless.data_padding = !radiotap_padding_conflict && (*radiotap_flags & 0x20U) != 0U;
    } else if (global_fcs_length) {
        wireless.fcs_source = "pcap_global";
    }
    if (fcs_length) {
        wireless.fcs_presence = *fcs_length == 0U ? FcsPresence::Absent : FcsPresence::Present;
        unsupported_fcs = *fcs_length != 0U && *fcs_length != 4U;
        if (*fcs_length == 4U) wireless.fcs_validation = FcsValidation::NotChecked;
    }
    if (reported_bad) wireless.fcs_validation = FcsValidation::ReportedBad;

    const bool invalid_lengths = bytes.size() > wire_length || wireless.frame_offset > wire_length ||
        (fcs_length && *fcs_length > wire_length - wireless.frame_offset);
    if (invalid_lengths) {
        wireless.interpretation = InterpretationStatus::Malformed;
        wireless.interpretation_reason = "inconsistent capture lengths or FCS exceeds IEEE 802.11 frame";
        summary.parse_error = wireless.interpretation_reason;
        summary.wireless = std::move(wireless);
        return summary;
    }
    if (fcs_length && !unsupported_fcs) {
        const std::size_t body_end = wire_length - *fcs_length;
        wireless.body_end = std::min(bytes.size(), body_end);
        wireless.captured_fcs_bytes = bytes.size() > body_end ? bytes.size() - body_end : 0U;
        wireless.body_complete = bytes.size() >= body_end;
    } else {
        // An unknown trailer must never cause a speculative four-byte trim.
        wireless.body_complete = bytes.size() == wire_length;
    }

    const auto frame_bytes = bytes.subspan(wireless.frame_offset,
                                           wireless.body_end - wireless.frame_offset);
    bool fragment_metadata_mismatch = false;
    if (reported_fragmented) {
        // Compare metadata against a header-only parse before allowing any
        // body interpretation. Do not invent fragment identities from Flags.
        const auto header = parse_ieee80211_frame(frame_bytes,
            Ieee80211ParseOptions{wireless.data_padding, false});
        const bool mac_fragmented = header.more_fragments ||
            header.fragment_number.value_or(0U) != 0U;
        fragment_metadata_mismatch = !header.header_complete ||
            (header.type != Ieee80211FrameType::Management &&
             header.type != Ieee80211FrameType::Data) || !mac_fragmented;
    }
    const bool body_available = !reported_bad && !metadata_conflict && !unsupported_fcs &&
                                !reported_encrypted && !fragment_metadata_mismatch &&
                                wireless.body_complete;
    wireless.ieee80211 = parse_ieee80211_frame(frame_bytes,
        Ieee80211ParseOptions{wireless.data_padding, body_available});
    if (body_available && wireless.fcs_presence == FcsPresence::Unknown) {
        constrain_unknown_fcs_management_body(frame_bytes,
            Ieee80211ParseOptions{wireless.data_padding, true}, *wireless.ieee80211);
    }
    auto& frame = *wireless.ieee80211;
    wireless.interpretation = frame.body_status;
    wireless.interpretation_reason = frame.body_reason;
    if (!radiotap_framing_conflict && frame.header_complete &&
        frame.payload_offset <= frame_bytes.size()) {
        wireless.body_offset = wireless.frame_offset + frame.payload_offset;
    }
    // Eligibility permits header observations, not every possible body claim.
    // Management transaction/SSID consumers additionally require body_status.
    // With unknown FCS, even the complete MAC header must precede its possible
    // trailer before those header observations can enter aggregate evidence.
    const bool common_header = wireless.fcs_presence != FcsPresence::Unknown ||
        (frame.header_length <= frame_bytes.size() &&
         frame_bytes.size() - frame.header_length >= 4U);
    wireless.evidence_eligible = body_available && frame.header_complete &&
                                common_header && frame.status == Ieee80211ParseStatus::Ok;

    if (reported_bad) {
        wireless.interpretation = InterpretationStatus::PartiallyInterpreted;
        wireless.interpretation_reason = "capture reports bad FCS; body and evidence suppressed";
    } else if (metadata_conflict) {
        wireless.interpretation = InterpretationStatus::MetadataUnavailable;
        wireless.interpretation_reason = radiotap_framing_conflict
            ? "conflicting repeated Radiotap Flags FCS/DATAPAD declarations; body and evidence suppressed"
            : "Radiotap Flags conflict with PCAP global FCS metadata; body suppressed";
    } else if (unsupported_fcs) {
        wireless.interpretation = InterpretationStatus::Unsupported;
        wireless.interpretation_reason = "unsupported IEEE 802.11 FCS length in PCAP global metadata";
    } else if (reported_encrypted) {
        // A clear MAC Protected bit is not evidence of plaintext when capture
        // metadata reports encryption. No driver decryption is assumed.
        wireless.interpretation = InterpretationStatus::Protected;
        wireless.interpretation_reason = "Radiotap reports encryption; body and evidence suppressed without decryption provenance";
    } else if (fragment_metadata_mismatch) {
        wireless.interpretation = InterpretationStatus::Unsupported;
        wireless.interpretation_reason = "Radiotap fragmentation metadata lacks a matching MAC fragment identity; body and evidence suppressed";
    } else if (frame.status != Ieee80211ParseStatus::Ok) {
        summary.parse_error = "IEEE 802.11: " + frame.error;
    } else if (!wireless.body_complete) {
        wireless.interpretation = InterpretationStatus::Incomplete;
        wireless.interpretation_reason = "captured bytes do not cover the IEEE 802.11 body";
    } else if (frame.type == Ieee80211FrameType::Data &&
               !frame.protected_frame && !frame.more_fragments &&
               frame.fragment_number.value_or(0U) == 0U &&
               (frame.subtype & 0x04U) == 0U && !frame.amsdu_present &&
               !frame.mesh_control_present && !frame.order &&
               frame.body_status == InterpretationStatus::FullyInterpreted && wireless.body_offset) {
        const auto payload = bytes.subspan(*wireless.body_offset,
                                           wireless.body_end - *wireless.body_offset);
        // A complete self-length-delimited datagram must fit before a possible
        // trailer. Decode only that common prefix when FCS presence is unknown;
        // this does not select a framing or trim the original capture boundary.
        const bool unknown_fcs = wireless.fcs_presence == FcsPresence::Unknown;
        const auto common_payload = unknown_fcs
            ? payload.first(payload.size() - std::min(payload.size(), std::size_t{4U}))
            : payload;
        auto derived = decode_wireless_msdu(common_payload);
        if (unknown_fcs && !derived.parse_error.empty()) {
            frame.body_status = InterpretationStatus::MetadataUnavailable;
            frame.body_reason = "FCS boundary unknown; complete LLC/IP payload is not established before the possible trailer";
            wireless.interpretation = frame.body_status;
            wireless.interpretation_reason = frame.body_reason;
            summary.wireless = std::move(wireless);
            return summary;
        }
        summary.ether_type = derived.ether_type;
        summary.ipv4 = std::move(derived.ipv4);
        summary.ipv6 = std::move(derived.ipv6);
        summary.parse_error = std::move(derived.parse_error);
        if (summary.ether_type == ether_type_ipv4 || summary.ether_type == ether_type_ipv6) {
            wireless.network_payload_offset = *wireless.body_offset + 8U;
        }
        if (!summary.parse_error.empty()) {
            if (summary.parse_error.find("unsupported") != std::string::npos) {
                wireless.interpretation = InterpretationStatus::Unsupported;
            } else if (summary.parse_error.find("truncated") != std::string::npos) {
                wireless.interpretation = InterpretationStatus::Incomplete;
            } else {
                wireless.interpretation = InterpretationStatus::Malformed;
            }
            wireless.interpretation_reason = summary.parse_error;
        }
    }
    if (wireless.interpretation == InterpretationStatus::FullyInterpreted &&
        wireless.fcs_presence == FcsPresence::Unknown) {
        wireless.interpretation = InterpretationStatus::PartiallyInterpreted;
        wireless.interpretation_reason = "FCS presence and boundary unavailable; CRC not verified";
    }
    summary.wireless = std::move(wireless);
    return summary;
}

void decode_transport(
    std::span<const std::uint8_t> payload,
    std::uint8_t protocol,
    bool allow_partial_udp_datagram,
    std::optional<TransportInfo>& transport,
    std::string& parse_error
) {
    if (protocol == protocol_tcp) {
        constexpr std::size_t minimum_tcp_header = 20U;

        if (payload.size() < minimum_tcp_header) {
            set_parse_error(parse_error, "truncated TCP header");
            return;
        }

        const std::size_t tcp_header_length =
            static_cast<std::size_t>(payload[12U] >> 4U) * 4U;

        if (tcp_header_length < minimum_tcp_header ||
            tcp_header_length > payload.size()) {
            set_parse_error(parse_error, "invalid or truncated TCP data offset");
            return;
        }

        TcpInfo info;
        info.source_port = read_u16(payload, 0U);
        info.destination_port = read_u16(payload, 2U);
        info.sequence_number = read_u32(payload, 4U);
        info.acknowledgement_number = read_u32(payload, 8U);
        info.flags = payload[13U];
        info.window_size = read_u16(payload, 14U);
        info.header_length = tcp_header_length;

        transport = TransportInfo{info};
        return;
    }

    if (protocol == protocol_udp) {
        constexpr std::size_t minimum_udp_header = 8U;

        if (payload.size() < minimum_udp_header) {
            set_parse_error(parse_error, "truncated UDP header");
            return;
        }

        const std::uint16_t udp_length = read_u16(payload, 4U);

        if (udp_length < minimum_udp_header ||
            (!allow_partial_udp_datagram &&
             static_cast<std::size_t>(udp_length) > payload.size())) {
            set_parse_error(parse_error, "invalid UDP length");
            return;
        }

        UdpInfo info;
        info.source_port = read_u16(payload, 0U);
        info.destination_port = read_u16(payload, 2U);
        info.length = udp_length;

        transport = TransportInfo{info};
    }
}

void decode_ipv4(
    std::span<const std::uint8_t> frame,
    std::size_t ip_offset,
    PacketSummary& result
) {
    constexpr std::size_t minimum_ipv4_header = 20U;

    if (!has_bytes(frame, ip_offset, minimum_ipv4_header)) {
        set_parse_error(result.parse_error, "truncated IPv4 header");
        return;
    }

    const auto ip = frame.subspan(ip_offset);
    const std::uint8_t version_and_ihl = ip[0U];
    const std::uint8_t version = static_cast<std::uint8_t>(version_and_ihl >> 4U);
    const std::size_t header_length =
        static_cast<std::size_t>(version_and_ihl & 0x0FU) * 4U;

    if (version != 4U) {
        set_parse_error(
            result.parse_error,
            "EtherType says IPv4, but IP version is not 4"
        );
        return;
    }

    if (header_length < minimum_ipv4_header) {
        set_parse_error(
            result.parse_error,
            "invalid IPv4 header length (less than 20 bytes)"
        );
        return;
    }

    if (!has_bytes(frame, ip_offset, header_length)) {
        set_parse_error(result.parse_error, "truncated IPv4 header options");
        return;
    }

    const std::uint16_t total_length = read_u16(ip, 2U);
    if (static_cast<std::size_t>(total_length) < header_length) {
        set_parse_error(
            result.parse_error,
            "invalid IPv4 total length (smaller than header)"
        );
        return;
    }

    const bool datagram_complete =
        static_cast<std::size_t>(total_length) <= ip.size();

    if (!datagram_complete) {
        set_parse_error(
            result.parse_error,
            "truncated IPv4 packet (captured bytes do not cover total length)"
        );
    }

    const std::uint16_t flags_and_offset = read_u16(ip, 6U);
    const std::uint16_t fragment_offset =
        static_cast<std::uint16_t>(flags_and_offset & 0x1FFFU);
    const bool more_fragments = (flags_and_offset & 0x2000U) != 0U;

    Ipv4Info info;
    info.source_address = format_ipv4(
        std::span<const std::uint8_t, 4>(ip.data() + 12U, 4U)
    );
    info.destination_address = format_ipv4(
        std::span<const std::uint8_t, 4>(ip.data() + 16U, 4U)
    );
    info.ttl = ip[8U];
    info.protocol = ip[9U];
    info.total_length = total_length;
    info.identification = read_u16(ip, 4U);
    info.fragment_offset = fragment_offset;
    info.more_fragments = more_fragments;
    info.header_length = header_length;

    const bool first_fragment = fragment_offset == 0U;
    if (datagram_complete && first_fragment) {
        const std::size_t transport_length =
            static_cast<std::size_t>(total_length) - header_length;
        const auto transport_payload = ip.subspan(header_length, transport_length);

        decode_transport(
            transport_payload,
            info.protocol,
            more_fragments,
            info.transport,
            result.parse_error
        );
    }

    result.ipv4 = std::move(info);
}

void decode_ipv6(
    std::span<const std::uint8_t> frame,
    std::size_t ip_offset,
    PacketSummary& result
) {
    constexpr std::size_t ipv6_header_length = 40U;

    if (!has_bytes(frame, ip_offset, ipv6_header_length)) {
        set_parse_error(result.parse_error, "truncated IPv6 header");
        return;
    }

    const auto ip = frame.subspan(ip_offset);
    const std::uint32_t first_word = read_u32(ip, 0U);
    const std::uint8_t version = static_cast<std::uint8_t>(first_word >> 28U);

    if (version != 6U) {
        set_parse_error(
            result.parse_error,
            "EtherType says IPv6, but IP version is not 6"
        );
        return;
    }

    Ipv6Info info;
    info.traffic_class = static_cast<std::uint8_t>((first_word >> 20U) & 0xFFU);
    info.flow_label = first_word & 0x000FFFFFU;
    info.payload_length = read_u16(ip, 4U);
    info.next_header = ip[6U];
    info.upper_layer_protocol = info.next_header;
    info.hop_limit = ip[7U];
    info.source_address = format_ipv6(
        std::span<const std::uint8_t, 16>(ip.data() + 8U, 16U)
    );
    info.destination_address = format_ipv6(
        std::span<const std::uint8_t, 16>(ip.data() + 24U, 16U)
    );

    const std::size_t declared_payload_length =
        static_cast<std::size_t>(info.payload_length);
    const std::size_t captured_payload_length =
        std::min(declared_payload_length, ip.size() - ipv6_header_length);
    const bool datagram_complete =
        captured_payload_length == declared_payload_length;

    if (!datagram_complete) {
        set_parse_error(
            result.parse_error,
            "truncated IPv6 packet (captured bytes do not cover payload length)"
        );
    }

    const auto payload = ip.subspan(
        ipv6_header_length,
        captured_payload_length
    );

    std::size_t payload_offset = 0U;
    std::uint8_t current_header = info.next_header;
    bool extension_chain_valid = true;
    bool non_initial_fragment = false;
    bool allow_partial_udp_datagram = false;

    while (is_ipv6_extension_header(current_header)) {
        const std::uint8_t extension_type = current_header;
        const std::size_t declared_remaining =
            declared_payload_length - payload_offset;

        std::size_t extension_length = 0U;
        std::uint8_t next_header = 0U;

        if (extension_type == ipv6_fragment) {
            constexpr std::size_t fragment_header_length = 8U;

            if (declared_remaining < fragment_header_length) {
                set_parse_error(
                    result.parse_error,
                    "IPv6 Fragment header exceeds declared payload length"
                );
                extension_chain_valid = false;
                break;
            }

            if (!has_bytes(payload, payload_offset, fragment_header_length)) {
                set_parse_error(result.parse_error, "truncated IPv6 Fragment header");
                extension_chain_valid = false;
                break;
            }

            if (info.fragment.has_value()) {
                set_parse_error(result.parse_error, "multiple IPv6 Fragment headers");
                extension_chain_valid = false;
                break;
            }

            next_header = payload[payload_offset];
            const std::uint16_t fragment_field =
                read_u16(payload, payload_offset + 2U);

            Ipv6FragmentInfo fragment_info;
            fragment_info.offset = static_cast<std::uint16_t>(fragment_field >> 3U);
            fragment_info.more_fragments = (fragment_field & 0x0001U) != 0U;
            fragment_info.identification =
                read_u32(payload, payload_offset + 4U);

            info.fragment = fragment_info;
            non_initial_fragment = fragment_info.offset != 0U;
            allow_partial_udp_datagram = fragment_info.more_fragments;
            extension_length = fragment_header_length;
        } else {
            constexpr std::size_t minimum_options_header_length = 2U;

            if (declared_remaining < minimum_options_header_length) {
                set_parse_error(
                    result.parse_error,
                    "IPv6 extension header exceeds declared payload length"
                );
                extension_chain_valid = false;
                break;
            }

            if (!has_bytes(payload, payload_offset, minimum_options_header_length)) {
                set_parse_error(
                    result.parse_error,
                    "truncated IPv6 extension header"
                );
                extension_chain_valid = false;
                break;
            }

            next_header = payload[payload_offset];
            extension_length =
                (static_cast<std::size_t>(payload[payload_offset + 1U]) + 1U) * 8U;

            if (extension_length > declared_remaining) {
                set_parse_error(
                    result.parse_error,
                    "IPv6 extension header exceeds declared payload length"
                );
                extension_chain_valid = false;
                break;
            }

            if (!has_bytes(payload, payload_offset, extension_length)) {
                set_parse_error(
                    result.parse_error,
                    "truncated IPv6 extension header"
                );
                extension_chain_valid = false;
                break;
            }
        }

        info.extension_headers.push_back(
            Ipv6ExtensionInfo{
                extension_type,
                next_header,
                extension_length
            }
        );

        payload_offset += extension_length;
        current_header = next_header;

        // A non-initial fragment does not begin at the start of the
        // fragmentable part, so its following bytes cannot be parsed as
        // another extension header or as a transport header.
        if (non_initial_fragment) {
            break;
        }
    }

    info.upper_layer_protocol = current_header;
    info.header_length = ipv6_header_length + payload_offset;

    if (extension_chain_valid && datagram_complete && !non_initial_fragment) {
        const auto transport_payload = payload.subspan(payload_offset);

        decode_transport(
            transport_payload,
            info.upper_layer_protocol,
            allow_partial_udp_datagram,
            info.transport,
            result.parse_error
        );
    }

    result.ipv6 = std::move(info);
}

} // namespace

std::string format_mac(std::span<const std::uint8_t, 6> address) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');

    for (std::size_t i = 0U; i < address.size(); ++i) {
        if (i != 0U) {
            output << ':';
        }

        output << std::setw(2)
               << static_cast<unsigned int>(address[i]);
    }

    return output.str();
}

std::string format_ipv4(std::span<const std::uint8_t, 4> address) {
    std::ostringstream output;
    output << static_cast<unsigned int>(address[0]) << '.'
           << static_cast<unsigned int>(address[1]) << '.'
           << static_cast<unsigned int>(address[2]) << '.'
           << static_cast<unsigned int>(address[3]);
    return output.str();
}

std::string format_ipv6(std::span<const std::uint8_t, 16> address) {
    std::array<std::uint16_t, 8> groups{};

    for (std::size_t i = 0U; i < groups.size(); ++i) {
        groups[i] = read_u16(address, i * 2U);
    }

    // RFC 5952-style zero compression: compress the longest run of at least
    // two zero groups. In a tie, the first run is selected.
    std::size_t best_start = groups.size();
    std::size_t best_length = 0U;

    for (std::size_t i = 0U; i < groups.size();) {
        if (groups[i] != 0U) {
            ++i;
            continue;
        }

        const std::size_t run_start = i;
        while (i < groups.size() && groups[i] == 0U) {
            ++i;
        }

        const std::size_t run_length = i - run_start;
        if (run_length >= 2U && run_length > best_length) {
            best_start = run_start;
            best_length = run_length;
        }
    }

    std::ostringstream output;
    output << std::hex;

    std::size_t i = 0U;
    while (i < groups.size()) {
        if (i == best_start) {
            output << "::";
            i += best_length;

            if (i == groups.size()) {
                break;
            }

            continue;
        }

        if (i != 0U && i != best_start + best_length) {
            output << ':';
        }

        output << groups[i];
        ++i;
    }

    return output.str();
}

std::string format_tcp_flags(std::uint8_t flags) {
    constexpr std::array<std::pair<std::uint8_t, std::string_view>, 8> names{{
        {0x01U, "FIN"},
        {0x02U, "SYN"},
        {0x04U, "RST"},
        {0x08U, "PSH"},
        {0x10U, "ACK"},
        {0x20U, "URG"},
        {0x40U, "ECE"},
        {0x80U, "CWR"}
    }};

    std::string result;

    for (const auto& [mask, name] : names) {
        if ((flags & mask) != 0U) {
            if (!result.empty()) {
                result += ',';
            }

            result += name;
        }
    }

    return result.empty() ? "none" : result;
}

PacketSummary decode_ethernet(
    std::span<const std::uint8_t> frame,
    std::size_t wire_length
) {
    PacketSummary result;
    result.captured_length = frame.size();
    result.wire_length = wire_length;

    constexpr std::size_t ethernet_header_length = 14U;

    if (frame.size() < ethernet_header_length) {
        result.parse_error = "truncated Ethernet II header";
        return result;
    }

    result.destination_mac = format_mac(
        std::span<const std::uint8_t, 6>(frame.data(), 6U)
    );
    result.source_mac = format_mac(
        std::span<const std::uint8_t, 6>(frame.data() + 6U, 6U)
    );

    result.ether_type = read_u16(frame, 12U);
    std::size_t network_offset = ethernet_header_length;

    // Each 802.1Q/802.1ad tag adds a 4-byte TCI + inner EtherType pair.
    // Repeating this loop also supports stacked VLAN tags (Q-in-Q).
    while (is_vlan_ether_type(result.ether_type)) {
        constexpr std::size_t vlan_tag_body_length = 4U;

        if (!has_bytes(frame, network_offset, vlan_tag_body_length)) {
            set_parse_error(result.parse_error, "truncated VLAN tag");
            return result;
        }

        const std::uint16_t tag_protocol_id = result.ether_type;
        const std::uint16_t tag_control_information =
            read_u16(frame, network_offset);
        const std::uint16_t encapsulated_ether_type =
            read_u16(frame, network_offset + 2U);

        VlanTag tag;
        tag.tag_protocol_id = tag_protocol_id;
        tag.priority = static_cast<std::uint8_t>(
            (tag_control_information >> 13U) & 0x0007U
        );
        tag.drop_eligible = (tag_control_information & 0x1000U) != 0U;
        tag.vlan_id = static_cast<std::uint16_t>(
            tag_control_information & 0x0FFFU
        );
        tag.encapsulated_ether_type = encapsulated_ether_type;

        result.vlan_tags.push_back(tag);
        result.ether_type = encapsulated_ether_type;
        network_offset += vlan_tag_body_length;
    }

    if (result.ether_type == ether_type_ipv4) {
        decode_ipv4(frame, network_offset, result);
    } else if (result.ether_type == ether_type_ipv6) {
        decode_ipv6(frame, network_offset, result);
    }

    return result;
}

PacketSummary decode_packet(LinkType link_type, std::span<const std::uint8_t> bytes,
                            std::size_t wire_length) {
    if (is_ethernet(link_type)) return decode_ethernet(bytes, wire_length);
    PacketSummary summary;
    summary.captured_length = bytes.size();
    summary.wire_length = wire_length;
    if (const auto* pcap = std::get_if<PcapLinkType>(&link_type.framing)) {
        const auto base_type = base_pcap_link_type(*pcap);
        if (base_type == base_pcap_link_type(radiotap_pcap_link_type)) {
            return decode_wireless(link_type, bytes, wire_length, WirelessEncapsulation::Radiotap);
        }
        if (base_type == base_pcap_link_type(ieee80211_pcap_link_type)) {
            return decode_wireless(link_type, bytes, wire_length, WirelessEncapsulation::RawIeee80211);
        }
        summary.parse_error = "unsupported PCAP link type " + std::to_string(pcap->value);
    } else {
        const auto hardware = std::get<LinuxHardwareType>(link_type.framing);
        if (hardware == linux_ieee80211_hardware_type) {
            return decode_wireless(link_type, bytes, wire_length, WirelessEncapsulation::RawIeee80211);
        }
        if (hardware == linux_ieee80211_radiotap_hardware_type) {
            return decode_wireless(link_type, bytes, wire_length, WirelessEncapsulation::Radiotap);
        }
        summary.parse_error = "unsupported Linux hardware type " + std::to_string(hardware.value);
    }
    return summary;
}

PacketSummary decode_wireless_msdu(std::span<const std::uint8_t> payload) {
    PacketSummary summary;
    summary.captured_length = payload.size();
    // Reassembled data has no independent wire length or capture identity.
    summary.wire_length = 0U;
    constexpr std::size_t llc_snap_length = 8U;
    if (!has_bytes(payload, 0U, llc_snap_length)) {
        summary.parse_error = "IEEE 802.11 data: truncated LLC/SNAP header";
        return summary;
    }
    constexpr std::array<std::uint8_t, 6> rfc1042_header{
        0xaaU, 0xaaU, 0x03U, 0x00U, 0x00U, 0x00U};
    if (!std::equal(rfc1042_header.begin(), rfc1042_header.end(), payload.begin())) {
        summary.parse_error = "IEEE 802.11 data: unsupported LLC/SNAP encapsulation";
        return summary;
    }
    const auto ether_type = read_u16(payload, 6U);
    if (ether_type != ether_type_ipv4 && ether_type != ether_type_ipv6) {
        summary.parse_error = "IEEE 802.11 data: unsupported SNAP EtherType";
        return summary;
    }
    summary.ether_type = ether_type;
    if (ether_type == ether_type_ipv4) decode_ipv4(payload, llc_snap_length, summary);
    else decode_ipv6(payload, llc_snap_length, summary);
    return summary;
}

std::string packet_protocol_name(const PacketSummary& packet) {
    if (packet.wireless) {
        if (!packet.wireless->ieee80211 ||
            packet.wireless->ieee80211->status != Ieee80211ParseStatus::Ok) {
            return "802.11";
        }
        switch (packet.wireless->ieee80211->type) {
            case Ieee80211FrameType::Management: return "802.11 Management";
            case Ieee80211FrameType::Control: return "802.11 Control";
            case Ieee80211FrameType::Data: return "802.11 Data";
            case Ieee80211FrameType::Extension: return "802.11 Extension";
        }
        return "802.11";
    }
    if (packet.ipv4) {
        switch (packet.ipv4->protocol) {
            case protocol_tcp: return "TCP";
            case protocol_udp: return "UDP";
            case 1U: return "ICMP";
            default: return "IPv4";
        }
    }
    if (packet.ipv6) {
        switch (packet.ipv6->upper_layer_protocol) {
            case protocol_tcp: return "TCP";
            case protocol_udp: return "UDP";
            case 58U: return "ICMPv6";
            default: return "IPv6";
        }
    }
    return "OTHER";
}

std::string packet_info_string(const PacketSummary& packet) {
    if (packet.wireless) {
        const auto with_interpretation = [&packet](std::string info) {
            const auto& wireless = *packet.wireless;
            if (wireless.interpretation != InterpretationStatus::FullyInterpreted) {
                info += " [";
                info += interpretation_status_name(wireless.interpretation);
                if (!wireless.interpretation_reason.empty()) {
                    info += ": " + wireless.interpretation_reason;
                }
                info += ']';
            }
            return info;
        };
        if (!packet.parse_error.empty()) return with_interpretation(packet.parse_error);
        if (!packet.wireless->ieee80211) return with_interpretation("802.11 frame unavailable");

        const auto& frame = *packet.wireless->ieee80211;
        std::string info;
        if (frame.type == Ieee80211FrameType::Management && frame.subtype == 8U) {
            info = "Beacon";
        } else if (frame.type == Ieee80211FrameType::Management && frame.subtype == 4U) {
            info = "Probe request";
        } else if (frame.type == Ieee80211FrameType::Management && frame.subtype == 5U) {
            info = "Probe response";
        } else {
            info = "Frame type=" + std::to_string(static_cast<unsigned int>(frame.type)) +
                   " subtype=" + std::to_string(frame.subtype);
        }
        if (frame.bssid) info += " BSSID=" + format_mac(*frame.bssid);
        if (frame.ssid) {
            info += " SSID bytes=" + std::to_string(frame.ssid->size());
            if (frame.ssid->size() <= 32U) {
                info += " [";
                constexpr char hex[] = "0123456789abcdef";
                for (const auto byte : *frame.ssid) {
                    if (byte >= 0x20U && byte <= 0x7eU && byte != '\\' && byte != ']') {
                        info += static_cast<char>(byte);
                    } else {
                        info += "\\x";
                        info += hex[(byte >> 4U) & 0x0fU];
                        info += hex[byte & 0x0fU];
                    }
                }
                info += ']';
            }
        }
        if (packet.wireless->channel_frequency_mhz) {
            info += " " + std::to_string(*packet.wireless->channel_frequency_mhz) + " MHz";
        }
        if (packet.wireless->signal_dbm) {
            info += " signal=" + std::to_string(static_cast<int>(*packet.wireless->signal_dbm)) + " dBm";
        }
        return with_interpretation(std::move(info));
    }

    const TransportInfo* transport = nullptr;
    if (packet.ipv4 && packet.ipv4->transport) transport = &*packet.ipv4->transport;
    if (packet.ipv6 && packet.ipv6->transport) transport = &*packet.ipv6->transport;
    if (transport != nullptr) {
        if (const auto* tcp = std::get_if<TcpInfo>(transport)) {
            return "TCP " + std::to_string(tcp->source_port) + " → " +
                std::to_string(tcp->destination_port) + "  " + format_tcp_flags(tcp->flags) +
                "  Seq=" + std::to_string(tcp->sequence_number);
        }
        if (const auto* udp = std::get_if<UdpInfo>(transport)) {
            return "UDP " + std::to_string(udp->source_port) + " → " +
                std::to_string(udp->destination_port) + "  Length=" + std::to_string(udp->length);
        }
    }
    if (!packet.parse_error.empty()) return packet.parse_error;
    if (packet.ipv4) return "IPv4 total length=" + std::to_string(packet.ipv4->total_length);
    if (packet.ipv6) return "IPv6 payload length=" + std::to_string(packet.ipv6->payload_length);
    return "Ethernet frame";
}

} // namespace wirescope
