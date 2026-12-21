#include "wirescope/analysis_engine.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <sstream>
#include <string_view>
#include <variant>
#include <utility>

namespace wirescope {
namespace {

struct PayloadView {
    Endpoint source;
    Endpoint destination;
    std::span<const std::uint8_t> bytes;
};

[[nodiscard]] const TransportInfo* transport_of(const PacketSummary& packet) noexcept {
    if (packet.ipv4 && packet.ipv4->transport) return &*packet.ipv4->transport;
    if (packet.ipv6 && packet.ipv6->transport) return &*packet.ipv6->transport;
    return nullptr;
}

[[nodiscard]] std::optional<PayloadView> extract_payload(
    const PacketSummary& packet,
    std::span<const std::uint8_t> frame,
    bool tcp_payload
) {
    const std::size_t network_offset = packet.wireless && packet.wireless->network_payload_offset
        ? *packet.wireless->network_payload_offset
        : 14U + packet.vlan_tags.size() * 4U;
    std::size_t ip_header_length = 0U;
    std::size_t transport_length = 0U;
    std::string source_address;
    std::string destination_address;
    const TransportInfo* transport = transport_of(packet);

    if (transport == nullptr) return std::nullopt;

    if (packet.ipv4) {
        const auto& ip = *packet.ipv4;
        if (ip.fragment_offset != 0U || ip.more_fragments) return std::nullopt;
        if (ip.total_length < ip.header_length) return std::nullopt;
        ip_header_length = ip.header_length;
        transport_length = static_cast<std::size_t>(ip.total_length) - ip.header_length;
        source_address = ip.source_address;
        destination_address = ip.destination_address;
    } else if (packet.ipv6) {
        const auto& ip = *packet.ipv6;
        if (ip.fragment.has_value() || ip.header_length < 40U) return std::nullopt;
        const std::size_t extension_length = ip.header_length - 40U;
        if (ip.payload_length < extension_length) return std::nullopt;
        ip_header_length = ip.header_length;
        transport_length = static_cast<std::size_t>(ip.payload_length) - extension_length;
        source_address = ip.source_address;
        destination_address = ip.destination_address;
    } else {
        return std::nullopt;
    }

    std::size_t transport_header_length = 0U;
    std::uint16_t source_port = 0U;
    std::uint16_t destination_port = 0U;

    if (tcp_payload) {
        const auto* tcp = std::get_if<TcpInfo>(transport);
        if (tcp == nullptr || tcp->header_length > transport_length) return std::nullopt;
        transport_header_length = tcp->header_length;
        source_port = tcp->source_port;
        destination_port = tcp->destination_port;
    } else {
        const auto* udp = std::get_if<UdpInfo>(transport);
        if (udp == nullptr || udp->length < 8U || udp->length > transport_length) return std::nullopt;
        transport_header_length = 8U;
        transport_length = udp->length;
        source_port = udp->source_port;
        destination_port = udp->destination_port;
    }

    if (network_offset > frame.size() || ip_header_length > frame.size() - network_offset)
        return std::nullopt;

    const std::size_t transport_offset = network_offset + ip_header_length;
    if (transport_header_length > frame.size() - transport_offset) return std::nullopt;
    const std::size_t payload_offset = transport_offset + transport_header_length;
    const std::size_t declared_payload_length = transport_length - transport_header_length;
    const std::size_t captured_payload_length =
        std::min(declared_payload_length, frame.size() - payload_offset);

    return PayloadView{
        Endpoint{std::move(source_address), source_port},
        Endpoint{std::move(destination_address), destination_port},
        frame.subspan(payload_offset, captured_payload_length)
    };
}

[[nodiscard]] bool parse_port(std::string_view text, std::uint16_t& port) {
    unsigned value = 0U;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value > 65535U)
        return false;
    port = static_cast<std::uint16_t>(value);
    return true;
}

[[nodiscard]] bool is_group_mac(const MacAddress& address) noexcept {
    return (address.front() & 0x01U) != 0U;
}

void accumulate_relationship_evidence(
    std::vector<WirelessRelationshipEvidence>& evidence,
    const PacketRecord& packet) {
    if (!packet.decoded.wireless || !packet.decoded.wireless->ieee80211) return;
    const auto& frame = *packet.decoded.wireless->ieee80211;
    if (frame.status != Ieee80211ParseStatus::Ok) return;
    const auto usable = [](const std::optional<MacAddress>& address) {
        return address && !is_group_mac(*address);
    };
    const auto add = [&](WirelessEvidenceKind kind,
                         std::optional<MacAddress> station,
                         std::optional<MacAddress> bssid) {
        evidence.push_back({packet.number, packet.captured.timestamp_us, kind,
            std::move(station), std::move(bssid), frame.transmitter, frame.receiver,
            frame.ssid, frame.management_status_code, frame.management_reason_code,
            frame.sequence_number, frame.fragment_number, frame.retry});
    };
    const auto peer_for_bssid = [&](const std::optional<MacAddress>& bssid)
        -> std::optional<MacAddress> {
        if (!bssid) return std::nullopt;
        if (frame.address1 && *frame.address1 == *bssid && usable(frame.address2))
            return frame.address2;
        if (frame.address2 && *frame.address2 == *bssid && usable(frame.address1))
            return frame.address1;
        return std::nullopt;
    };

    if (frame.type == Ieee80211FrameType::Management) {
        const auto bssid = usable(frame.bssid) ? frame.bssid : std::nullopt;
        switch (frame.subtype) {
        case 8U: add(WirelessEvidenceKind::BeaconAdvertisement, std::nullopt, bssid); break;
        case 4U:
            add(WirelessEvidenceKind::ProbeRequest,
                usable(frame.transmitter) ? frame.transmitter : std::nullopt, bssid);
            break;
        case 5U:
            add(WirelessEvidenceKind::ProbeResponse,
                usable(frame.receiver) ? frame.receiver : std::nullopt, bssid);
            break;
        case 0U: case 2U:
            add(WirelessEvidenceKind::AssociationRequest,
                usable(frame.transmitter) ? frame.transmitter : std::nullopt, bssid);
            break;
        case 1U: case 3U:
            if (frame.management_status_code) {
                add(*frame.management_status_code == 0U
                        ? WirelessEvidenceKind::AssociationResponseAccepted
                        : WirelessEvidenceKind::AssociationResponseRejected,
                    usable(frame.receiver) ? frame.receiver : std::nullopt, bssid);
            }
            break;
        case 11U: add(WirelessEvidenceKind::AuthenticationFrame,
                       peer_for_bssid(bssid), bssid); break;
        case 10U:
            add(WirelessEvidenceKind::DisassociationNotice,
                peer_for_bssid(bssid), bssid);
            break;
        case 12U:
            add(WirelessEvidenceKind::DeauthenticationNotice,
                peer_for_bssid(bssid), bssid);
            break;
        default: break;
        }
    } else if (frame.type == Ieee80211FrameType::Data && usable(frame.bssid)) {
        if (frame.to_ds && !frame.from_ds && usable(frame.transmitter))
            add(WirelessEvidenceKind::DataToBssid, frame.transmitter, frame.bssid);
        else if (frame.from_ds && !frame.to_ds && usable(frame.receiver))
            add(WirelessEvidenceKind::DataFromBssid, frame.receiver, frame.bssid);
    }
}

void accumulate_wireless_relationships(
    std::vector<WirelessDeviceObservation>& devices,
    std::map<MacAddress, std::size_t>& device_indices,
    std::vector<WirelessDeviceRelationship>& relationships,
    std::map<std::pair<MacAddress, MacAddress>, std::size_t>& relationship_indices,
    const WirelessRelationshipEvidence& evidence) {
    const auto usable = [](const std::optional<MacAddress>& address) {
        return address && !is_group_mac(*address);
    };
    std::map<MacAddress, std::array<bool, 4U>> roles;
    const auto add_role = [&](const std::optional<MacAddress>& address, std::size_t role) {
        if (usable(address)) roles[*address][role] = true;
    };
    add_role(evidence.bssid, 0U);
    add_role(evidence.station, 1U);
    add_role(evidence.transmitter, 2U);
    add_role(evidence.receiver, 3U);
    for (const auto& [address, observed_roles] : roles) {
        auto [it, inserted] = device_indices.try_emplace(address, devices.size());
        if (inserted) {
            WirelessDeviceObservation observation;
            observation.address = address;
            observation.first_packet_number = evidence.packet_number;
            observation.last_packet_number = evidence.packet_number;
            devices.push_back(observation);
        }
        auto& observation = devices[it->second];
        observation.observed_as_bssid |= observed_roles[0U];
        observation.observed_as_station |= observed_roles[1U];
        observation.observed_as_transmitter |= observed_roles[2U];
        observation.observed_as_receiver |= observed_roles[3U];
        if (observation.evidence_count != std::numeric_limits<std::uint64_t>::max())
            ++observation.evidence_count;
        observation.last_packet_number = evidence.packet_number;
    }

    if (!usable(evidence.station) || !usable(evidence.bssid)) return;
    const auto key = std::pair{*evidence.station, *evidence.bssid};
    auto [it, inserted] = relationship_indices.try_emplace(key, relationships.size());
    if (inserted) {
        WirelessDeviceRelationship relationship;
        relationship.station = *evidence.station;
        relationship.bssid = *evidence.bssid;
        relationship.first_packet_number = evidence.packet_number;
        relationship.last_packet_number = evidence.packet_number;
        relationships.push_back(std::move(relationship));
    }
    auto& relationship = relationships[it->second];
    relationship.last_packet_number = evidence.packet_number;
    relationship.evidence_packet_numbers.push_back(evidence.packet_number);
    relationship.evidence_kinds.push_back(evidence.kind);
    relationship.evidence_sequence_numbers.push_back(evidence.sequence_number);
    relationship.evidence_retries.push_back(evidence.retry);

    std::vector<std::pair<std::optional<std::uint16_t>, std::uint64_t>> attempts;
    relationship.state = WirelessRelationshipState::ObservedInteraction;
    for (std::size_t index = 0U; index < relationship.evidence_kinds.size(); ++index) {
        const auto kind = relationship.evidence_kinds[index];
        switch (kind) {
        case WirelessEvidenceKind::AssociationRequest:
            if (index < relationship.evidence_packet_numbers.size()) {
                const auto packet_number = relationship.evidence_packet_numbers[index];
                const auto sequence = relationship.evidence_sequence_numbers[index];
                const bool retry_of_known_attempt = relationship.evidence_retries[index] &&
                        sequence && std::any_of(
                            attempts.begin(), attempts.end(), [&](const auto& attempt) {
                                constexpr std::uint64_t retry_identity_window_packets = 64U;
                                return attempt.first == sequence &&
                                    packet_number >= attempt.second &&
                                    packet_number - attempt.second <= retry_identity_window_packets;
                            });
                if (!retry_of_known_attempt) attempts.emplace_back(sequence, packet_number);
            }
            relationship.state = WirelessRelationshipState::AttemptIncomplete;
            break;
        case WirelessEvidenceKind::AssociationResponseAccepted:
            relationship.state = attempts.empty()
                ? WirelessRelationshipState::ResponseWithoutAttempt
                : (attempts.size() == 1U
                    ? WirelessRelationshipState::AssociationAccepted
                    : WirelessRelationshipState::ResponseAmbiguous);
            attempts.clear();
            break;
        case WirelessEvidenceKind::AssociationResponseRejected:
            relationship.state = attempts.empty()
                ? WirelessRelationshipState::ResponseWithoutAttempt
                : (attempts.size() == 1U
                    ? WirelessRelationshipState::AssociationRejected
                    : WirelessRelationshipState::ResponseAmbiguous);
            attempts.clear();
            break;
        case WirelessEvidenceKind::DisassociationNotice:
        case WirelessEvidenceKind::DeauthenticationNotice:
            relationship.state = WirelessRelationshipState::TeardownObserved;
            break;
        default:
            if (relationship.state == WirelessRelationshipState::ObservedInteraction)
                relationship.state = WirelessRelationshipState::ObservedInteraction;
            break;
        }
    }
}

void accumulate_wireless_packet(
    WirelessStatistics& statistics,
    std::map<std::pair<std::uint8_t, std::uint8_t>, std::size_t>& frame_indices,
    std::map<MacAddress, std::size_t>& bssid_indices,
    const PacketSummary& packet) {
    if (!packet.wireless || !packet.wireless->ieee80211) return;
    const auto& wireless = *packet.wireless;
    const auto& frame = *wireless.ieee80211;
    if (frame.status != Ieee80211ParseStatus::Ok) return;

    const auto frame_key = std::pair{
        static_cast<std::uint8_t>(frame.type), frame.subtype};
    auto [frame_index, new_frame] = frame_indices.try_emplace(
        frame_key, statistics.frame_counts.size());
    if (new_frame) {
        statistics.frame_counts.push_back({frame.type, frame.subtype, 1U});
    } else {
        auto& count = statistics.frame_counts[frame_index->second].packets;
        if (count != std::numeric_limits<std::uint64_t>::max()) ++count;
    }

    if (!frame.bssid || is_group_mac(*frame.bssid)) return;
    auto [bssid_index, new_bssid] = bssid_indices.try_emplace(
        *frame.bssid, statistics.bssids.size());
    if (new_bssid) {
        WirelessBssidStatistics bssid_statistics;
        bssid_statistics.bssid = *frame.bssid;
        bssid_statistics.packets = 1U;
        statistics.bssids.push_back(std::move(bssid_statistics));
    } else {
        auto& count = statistics.bssids[bssid_index->second].packets;
        if (count != std::numeric_limits<std::uint64_t>::max()) ++count;
    }

    auto& bssid_statistics = statistics.bssids[bssid_index->second];
    if (frame.ssid && std::find(bssid_statistics.observed_ssids.begin(),
                                bssid_statistics.observed_ssids.end(), *frame.ssid) ==
                          bssid_statistics.observed_ssids.end()) {
        bssid_statistics.observed_ssids.push_back(*frame.ssid);
    }
    if (wireless.channel_frequency_mhz) {
        auto& count = bssid_statistics.channel_frequency_counts[*wireless.channel_frequency_mhz];
        if (count != std::numeric_limits<std::uint64_t>::max()) ++count;
    }
    if (wireless.signal_dbm &&
        bssid_statistics.signal_samples != std::numeric_limits<std::uint64_t>::max()) {
        const double sample = static_cast<double>(*wireless.signal_dbm);
        if (!bssid_statistics.minimum_signal_dbm ||
            *wireless.signal_dbm < *bssid_statistics.minimum_signal_dbm) {
            bssid_statistics.minimum_signal_dbm = *wireless.signal_dbm;
        }
        if (!bssid_statistics.maximum_signal_dbm ||
            *wireless.signal_dbm > *bssid_statistics.maximum_signal_dbm) {
            bssid_statistics.maximum_signal_dbm = *wireless.signal_dbm;
        }
        const std::uint64_t next_samples = bssid_statistics.signal_samples + 1U;
        if (bssid_statistics.mean_signal_dbm) {
            *bssid_statistics.mean_signal_dbm +=
                (sample - *bssid_statistics.mean_signal_dbm) / static_cast<double>(next_samples);
        } else {
            bssid_statistics.mean_signal_dbm = sample;
        }
        bssid_statistics.signal_samples = next_samples;
    }
}

} // namespace

AnalysisEngine::AnalysisEngine(std::uint64_t tcp_idle_timeout_us)
    : tcp_idle_timeout_us_(tcp_idle_timeout_us) {}

bool AnalysisEngine::ingest(CapturedPacket packet) {
    try {
        PacketRecord record;
        record.number = next_packet_number_++;
        record.decoded = decode_packet(packet.link_type, packet.bytes, packet.wire_length);
        record.captured = std::move(packet);
        record.protocol = packet_protocol_name(record.decoded);
        record.info = packet_info_string(record.decoded);

        if (record.decoded.ipv4) {
            record.source.address = record.decoded.ipv4->source_address;
            record.destination.address = record.decoded.ipv4->destination_address;
        } else if (record.decoded.ipv6) {
            record.source.address = record.decoded.ipv6->source_address;
            record.destination.address = record.decoded.ipv6->destination_address;
        }

        const std::uint64_t timestamp = record.captured.timestamp_us;
        tcp_tracker_.observe(record.decoded, timestamp);
        static_cast<void>(tcp_tracker_.expire_idle(timestamp, tcp_idle_timeout_us_));

        const auto tcp_payload = extract_payload(record.decoded, record.captured.bytes, true);
        if (tcp_payload) {
            if (const auto* tcp_transport = transport_of(record.decoded)) {
                if (const auto* tcp = std::get_if<TcpInfo>(tcp_transport)) {
                    record.source = tcp_payload->source;
                    record.destination = tcp_payload->destination;
                    tcp_reassembler_.observe(
                        tcp_payload->source,
                        tcp_payload->destination,
                        *tcp,
                        tcp_payload->bytes,
                        timestamp
                    );
                }
            }
        }

        const auto udp_payload = extract_payload(record.decoded, record.captured.bytes, false);
        if (udp_payload && !udp_payload->bytes.empty()) {
            const auto* transport = transport_of(record.decoded);
            const auto* udp = transport == nullptr ? nullptr : std::get_if<UdpInfo>(transport);
            if (udp != nullptr) {
                record.source = udp_payload->source;
                record.destination = udp_payload->destination;
                if (udp->source_port == 53U || udp->destination_port == 53U ||
                    udp->source_port == 5353U || udp->destination_port == 5353U) {
                    const DnsResult dns = parse_dns(udp_payload->bytes);
                    if (dns) dns_messages_.push_back({record.number, udp_payload->source, udp_payload->destination, *dns.message});
                }
            }
        }

        if (record.source.address.empty() && record.decoded.ipv4) {
            record.source.address = record.decoded.ipv4->source_address;
            record.destination.address = record.decoded.ipv4->destination_address;
        } else if (record.source.address.empty() && record.decoded.ipv6) {
            record.source.address = record.decoded.ipv6->source_address;
            record.destination.address = record.decoded.ipv6->destination_address;
        }

        if (record.decoded.ipv4 && record.decoded.ipv4->transport) {
            if (const auto* tcp = std::get_if<TcpInfo>(&*record.decoded.ipv4->transport)) {
                record.source.port = tcp->source_port;
                record.destination.port = tcp->destination_port;
            } else if (const auto* udp = std::get_if<UdpInfo>(&*record.decoded.ipv4->transport)) {
                record.source.port = udp->source_port;
                record.destination.port = udp->destination_port;
            }
        } else if (record.decoded.ipv6 && record.decoded.ipv6->transport) {
            if (const auto* tcp = std::get_if<TcpInfo>(&*record.decoded.ipv6->transport)) {
                record.source.port = tcp->source_port;
                record.destination.port = tcp->destination_port;
            } else if (const auto* udp = std::get_if<UdpInfo>(&*record.decoded.ipv6->transport)) {
                record.source.port = udp->source_port;
                record.destination.port = udp->destination_port;
            }
        }

        const std::uint64_t wire = record.captured.wire_length;
        if (wire > std::numeric_limits<std::uint64_t>::max() - total_wire_bytes_)
            total_wire_bytes_ = std::numeric_limits<std::uint64_t>::max();
        else
            total_wire_bytes_ += wire;

        packets_.push_back(std::move(record));
        const std::size_t evidence_before = wireless_relationship_evidence_.size();
        accumulate_relationship_evidence(wireless_relationship_evidence_, packets_.back());
        if (wireless_relationship_evidence_.size() > evidence_before) {
            accumulate_wireless_relationships(
                wireless_devices_, wireless_device_indices_, wireless_relationships_,
                wireless_relationship_indices_, wireless_relationship_evidence_.back());
        }
        if (wireless_statistics_cache_valid_) {
            try {
                accumulate_wireless_packet(
                    wireless_statistics_cache_, wireless_frame_count_indices_,
                    wireless_bssid_indices_, packets_.back().decoded);
            } catch (...) {
                wireless_statistics_cache_ = WirelessStatistics{};
                wireless_frame_count_indices_.clear();
                wireless_bssid_indices_.clear();
                wireless_statistics_cache_valid_ = false;
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

void AnalysisEngine::expire_idle_connections(std::uint64_t now_us) {
    static_cast<void>(tcp_tracker_.expire_idle(now_us, tcp_idle_timeout_us_));
}

void AnalysisEngine::clear() {
    packets_.clear();
    dns_messages_.clear();
    wireless_relationship_evidence_.clear();
    wireless_devices_.clear();
    wireless_relationships_.clear();
    wireless_device_indices_.clear();
    wireless_relationship_indices_.clear();
    tcp_tracker_ = TcpConnectionTracker{};
    tcp_reassembler_ = TcpStreamReassembler{};
    wireless_statistics_cache_ = WirelessStatistics{};
    wireless_frame_count_indices_.clear();
    wireless_bssid_indices_.clear();
    wireless_statistics_cache_valid_ = false;
    next_packet_number_ = 1U;
    total_wire_bytes_ = 0U;
}

void AnalysisEngine::set_tcp_idle_timeout(std::uint64_t timeout_us) noexcept {
    tcp_idle_timeout_us_ = timeout_us;
}

const std::vector<PacketRecord>& AnalysisEngine::packets() const noexcept { return packets_; }
const TcpConnectionTracker& AnalysisEngine::tcp_connections() const noexcept { return tcp_tracker_; }
const TcpStreamReassembler& AnalysisEngine::tcp_streams() const noexcept { return tcp_reassembler_; }
const std::vector<DnsObservation>& AnalysisEngine::dns_messages() const noexcept { return dns_messages_; }
const std::vector<WirelessRelationshipEvidence>&
AnalysisEngine::wireless_relationship_evidence() const noexcept {
    return wireless_relationship_evidence_;
}
const std::vector<WirelessDeviceObservation>& AnalysisEngine::wireless_devices() const noexcept {
    return wireless_devices_;
}
const std::vector<WirelessDeviceRelationship>& AnalysisEngine::wireless_relationships() const noexcept {
    return wireless_relationships_;
}

std::vector<ApplicationStreamAnalysis> AnalysisEngine::application_streams() const {
    std::vector<ApplicationStreamAnalysis> result;
    const auto& streams = tcp_reassembler_.streams();
    result.reserve(streams.size());
    for (std::size_t index = 0U; index < streams.size(); ++index) {
        const auto& stream = streams[index];
        ApplicationStreamAnalysis analysis;
        analysis.index = index + 1U;
        analysis.source = stream.source;
        analysis.destination = stream.destination;
        analysis.http_messages = parse_http_stream(stream.payload);
        analysis.tls_client_hello = parse_tls_client_hello(stream.payload);
        if (!analysis.http_messages.empty() || analysis.tls_client_hello) {
            result.push_back(std::move(analysis));
        }
    }
    return result;
}

const WirelessStatistics& AnalysisEngine::wireless_statistics() const {
    if (!wireless_statistics_cache_valid_) {
        WirelessStatistics statistics;
        std::map<std::pair<std::uint8_t, std::uint8_t>, std::size_t> frame_indices;
        std::map<MacAddress, std::size_t> bssid_indices;
        for (const auto& packet : packets_) {
            accumulate_wireless_packet(
                statistics, frame_indices, bssid_indices, packet.decoded);
        }
        wireless_statistics_cache_ = std::move(statistics);
        wireless_frame_count_indices_ = std::move(frame_indices);
        wireless_bssid_indices_ = std::move(bssid_indices);
        wireless_statistics_cache_valid_ = true;
    }
    return wireless_statistics_cache_;
}

std::uint64_t AnalysisEngine::total_wire_bytes() const noexcept { return total_wire_bytes_; }

std::uint64_t AnalysisEngine::protocol_packet_count(const std::string& protocol) const noexcept {
    return static_cast<std::uint64_t>(std::count_if(
        packets_.begin(), packets_.end(), [&](const PacketRecord& record) {
            return record.protocol == protocol;
        }
    ));
}

bool packet_matches_filter(const PacketRecord& packet, const std::string& expression, std::string& error) {
    error.clear();
    std::istringstream input(expression);
    std::vector<std::string> words;
    for (std::string word; input >> word;) words.push_back(std::move(word));
    if (words.empty()) return true;

    const bool ipv4 = packet.decoded.ipv4.has_value();
    const bool ipv6 = packet.decoded.ipv6.has_value();
    const std::uint8_t ip_protocol = ipv4 ? packet.decoded.ipv4->protocol :
        (ipv6 ? packet.decoded.ipv6->upper_layer_protocol : 0U);
    const auto* transport = transport_of(packet.decoded);
    const bool tcp = transport != nullptr && std::holds_alternative<TcpInfo>(*transport);
    const bool udp = transport != nullptr && std::holds_alternative<UdpInfo>(*transport);
    const std::uint16_t source_port = packet.source.port;
    const std::uint16_t destination_port = packet.destination.port;

    bool matches = true;
    for (std::size_t index = 0U; index < words.size();) {
        if (words[index] == "and") { ++index; continue; }
        const std::string term = words[index++];
        if (term == "tcp" && !tcp) matches = false;
        if (term == "udp" && !udp) matches = false;
        if (term == "ip" && !ipv4) matches = false;
        if (term == "ip6" && !ipv6) matches = false;
        if (term == "icmp6" && ip_protocol != 58U) matches = false;
        if (term == "port" || term == "src" || term == "dst" || term == "host") {
            if (index >= words.size()) { error = "missing value after '" + term + "'"; return false; }
            if (term == "src" || term == "dst") {
                if (words[index++] != "port" || index >= words.size()) {
                    error = "expected 'src port N' or 'dst port N'"; return false;
                }
                const std::string value = words[index++];
                std::uint16_t port = 0U;
                if (!parse_port(value, port)) { error = "invalid port: " + value; return false; }
                if ((packet.decoded.wireless && !packet.decoded.wireless->network_payload_offset) ||
                    (term == "src" && source_port != port) ||
                    (term == "dst" && destination_port != port)) matches = false;
            } else if (term == "port") {
                const std::string value = words[index++];
                std::uint16_t port = 0U;
                if (!parse_port(value, port)) { error = "invalid port: " + value; return false; }
                if ((packet.decoded.wireless && !packet.decoded.wireless->network_payload_offset) ||
                    (source_port != port && destination_port != port)) matches = false;
            } else {
                const std::string& address = words[index++];
                if (packet.source.address != address && packet.destination.address != address) matches = false;
            }
        } else if (term != "tcp" && term != "udp" && term != "ip" && term != "ip6" && term != "icmp6") {
            error = "unsupported filter token: " + term;
            return false;
        }
    }
    return matches;
}

} // namespace wirescope
