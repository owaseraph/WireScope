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
    std::deque<WirelessRelationshipEvidence>& evidence,
    const PacketRecord& packet) {
    if (!packet.decoded.wireless || !packet.decoded.wireless->ieee80211) return;
    if (!packet.decoded.wireless->evidence_eligible) return;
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
            frame.sequence_number, frame.fragment_number, frame.retry, frame.body_status,
            frame.protected_frame, packet.decoded.wireless->fcs_validation});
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
        // Header roles do not establish a plaintext management transaction.
        if (frame.body_status != InterpretationStatus::FullyInterpreted) return;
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
            if (frame.management_status_code && bssid && frame.transmitter == bssid) {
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
    const WirelessRelationshipEvidence& evidence,
    const AnalysisRetentionPolicy& retention,
    AnalysisCounters& counters) {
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
            if (devices.size() >= retention.max_wireless_devices) {
                device_indices.erase(it);
                if (counters.wireless_devices_not_tracked !=
                    std::numeric_limits<std::uint64_t>::max())
                    ++counters.wireless_devices_not_tracked;
                continue;
            }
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
        if (relationships.size() >= retention.max_wireless_relationships) {
            relationship_indices.erase(it);
            if (counters.wireless_relationships_not_tracked !=
                std::numeric_limits<std::uint64_t>::max())
                ++counters.wireless_relationships_not_tracked;
            return;
        }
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
    if (relationship.observed_evidence_count != std::numeric_limits<std::uint64_t>::max())
        ++relationship.observed_evidence_count;
    constexpr std::size_t per_relationship_history_limit = 128U;
    if (relationship.evidence_packet_numbers.size() > per_relationship_history_limit) {
        relationship.evidence_packet_numbers.erase(relationship.evidence_packet_numbers.begin());
        relationship.evidence_kinds.erase(relationship.evidence_kinds.begin());
        relationship.evidence_sequence_numbers.erase(relationship.evidence_sequence_numbers.begin());
        relationship.evidence_retries.erase(relationship.evidence_retries.begin());
    }

    switch (evidence.kind) {
    case WirelessEvidenceKind::AssociationRequest: {
        constexpr std::uint64_t retry_identity_window_packets = 64U;
        const bool retry_of_known_attempt = evidence.retry && evidence.sequence_number &&
            relationship.most_recent_attempt_sequence == evidence.sequence_number &&
            evidence.packet_number >= relationship.most_recent_attempt_packet &&
            evidence.packet_number - relationship.most_recent_attempt_packet <=
                retry_identity_window_packets;
        if (!retry_of_known_attempt) {
            if (relationship.pending_attempt_count != std::numeric_limits<std::uint64_t>::max())
                ++relationship.pending_attempt_count;
            relationship.most_recent_attempt_sequence = evidence.sequence_number;
            relationship.most_recent_attempt_packet = evidence.packet_number;
        }
        relationship.state = WirelessRelationshipState::AttemptIncomplete;
        break;
    }
    case WirelessEvidenceKind::AssociationResponseAccepted:
    case WirelessEvidenceKind::AssociationResponseRejected:
        relationship.state = relationship.pending_attempt_count == 0U
            ? WirelessRelationshipState::ResponseWithoutAttempt
            : (relationship.pending_attempt_count == 1U
                ? (evidence.kind == WirelessEvidenceKind::AssociationResponseAccepted
                    ? WirelessRelationshipState::AssociationAccepted
                    : WirelessRelationshipState::AssociationRejected)
                : WirelessRelationshipState::ResponseAmbiguous);
        relationship.pending_attempt_count = 0U;
        relationship.most_recent_attempt_sequence.reset();
        relationship.most_recent_attempt_packet = 0U;
        break;
    case WirelessEvidenceKind::DisassociationNotice:
    case WirelessEvidenceKind::DeauthenticationNotice:
        relationship.state = WirelessRelationshipState::TeardownObserved;
        break;
    default:
        if (relationship.observed_evidence_count == 1U)
            relationship.state = WirelessRelationshipState::ObservedInteraction;
        break;
    }
}

void accumulate_wireless_packet(
    WirelessStatistics& statistics,
    std::map<std::pair<std::uint8_t, std::uint8_t>, std::size_t>& frame_indices,
    std::map<MacAddress, std::size_t>& bssid_indices,
    const PacketSummary& packet,
    const AnalysisRetentionPolicy& retention,
    AnalysisCounters& counters) {
    if (!packet.wireless || !packet.wireless->ieee80211) return;
    const auto& wireless = *packet.wireless;
    if (!wireless.evidence_eligible) return;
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
    if (!bssid_indices.contains(*frame.bssid) &&
        statistics.bssids.size() >= retention.max_wireless_bssids) {
        ++counters.wireless_bssids_not_tracked;
        return;
    }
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
    if (frame.body_status == InterpretationStatus::FullyInterpreted && frame.ssid && std::find(bssid_statistics.observed_ssids.begin(),
                                bssid_statistics.observed_ssids.end(), *frame.ssid) ==
                          bssid_statistics.observed_ssids.end() &&
        bssid_statistics.observed_ssids.size() < retention.max_ssids_per_bssid) {
        bssid_statistics.observed_ssids.push_back(*frame.ssid);
    } else if (frame.body_status == InterpretationStatus::FullyInterpreted && frame.ssid &&
               std::find(bssid_statistics.observed_ssids.begin(),
                         bssid_statistics.observed_ssids.end(), *frame.ssid) ==
                   bssid_statistics.observed_ssids.end() &&
               counters.wireless_ssids_not_tracked !=
                   std::numeric_limits<std::uint64_t>::max()) {
        ++counters.wireless_ssids_not_tracked;
    }
    if (wireless.channel_frequency_mhz) {
        const bool already_tracked = bssid_statistics.channel_frequency_counts.contains(
            *wireless.channel_frequency_mhz);
        if (already_tracked || bssid_statistics.channel_frequency_counts.size() <
                                   retention.max_channel_frequencies_per_bssid) {
            auto& count = bssid_statistics.channel_frequency_counts[*wireless.channel_frequency_mhz];
            if (count != std::numeric_limits<std::uint64_t>::max()) ++count;
        } else if (counters.wireless_channel_frequencies_not_tracked !=
                   std::numeric_limits<std::uint64_t>::max()) {
            ++counters.wireless_channel_frequencies_not_tracked;
        }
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

AnalysisEngine::AnalysisEngine(std::uint64_t tcp_idle_timeout_us,
                               AnalysisRetentionPolicy retention)
    : tcp_idle_timeout_us_(tcp_idle_timeout_us), retention_(retention),
       wireless_reassembler_(retention.wireless_reassembly),
      wireless_statistics_cache_valid_(true) {
    tcp_tracker_.set_history_limits(retention_.max_tcp_connections,
                                    retention_.max_active_tcp_connections);
    tcp_reassembler_.set_history_limits(retention_.max_tcp_streams,
                                        retention_.max_tcp_stream_payload_bytes);
}

bool AnalysisEngine::ingest(CapturedPacket packet) {
    try {
        PacketRecord record;
        record.number = next_packet_number_++;
        record.decoded = decode_packet(packet.link_type, packet.bytes, packet.wire_length);
        record.wireless_fragment = wireless_reassembler_.observe(record.number, packet, record.decoded);
        record.captured = std::move(packet);
        record.protocol = packet_protocol_name(record.decoded);
        const std::string protocol = record.protocol;
        record.info = packet_info_string(record.decoded);

        if (record.decoded.ipv4) {
            record.source.address = record.decoded.ipv4->source_address;
            record.destination.address = record.decoded.ipv4->destination_address;
        } else if (record.decoded.ipv6) {
            record.source.address = record.decoded.ipv6->source_address;
            record.destination.address = record.decoded.ipv6->destination_address;
        }

        const std::uint64_t timestamp = record.captured.timestamp_us;
        const std::uint64_t tcp_rejected_before = tcp_tracker_.active_limit_rejected_count();
        tcp_tracker_.observe(record.decoded, timestamp);
        const std::uint64_t tcp_rejected_after = tcp_tracker_.active_limit_rejected_count();
        if (tcp_rejected_after > tcp_rejected_before &&
            counters_.tcp_connection_flows_not_tracked != std::numeric_limits<std::uint64_t>::max())
            ++counters_.tcp_connection_flows_not_tracked;
        static_cast<void>(tcp_tracker_.expire_idle(timestamp, tcp_idle_timeout_us_));
        static_cast<void>(tcp_reassembler_.expire_idle(timestamp, tcp_idle_timeout_us_));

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
                    if (dns) {
                        std::size_t estimated_bytes = sizeof(DnsObservation);
                        const auto add_size = [&estimated_bytes](std::size_t value) {
                            estimated_bytes = value > std::numeric_limits<std::size_t>::max() -
                                                          estimated_bytes
                                ? std::numeric_limits<std::size_t>::max()
                                : estimated_bytes + value;
                        };
                        const auto estimate_records = [&add_size](const auto& records) {
                            for (const auto& item : records) {
                                add_size(item.name.size());
                                add_size(item.value.size());
                            }
                        };
                        for (const auto& question : dns.message->questions) {
                            add_size(sizeof(DnsQuestion));
                            add_size(question.name.size());
                        }
                        estimate_records(dns.message->answers);
                        estimate_records(dns.message->authorities);
                        estimate_records(dns.message->additional);
                        dns_messages_.push_back({record.number, udp_payload->source,
                                                 udp_payload->destination, *dns.message});
                        dns_observation_estimated_bytes_.push_back(estimated_bytes);
                        dns_retained_estimated_bytes_ = estimated_bytes >
                            std::numeric_limits<std::size_t>::max() - dns_retained_estimated_bytes_
                            ? std::numeric_limits<std::size_t>::max()
                            : dns_retained_estimated_bytes_ + estimated_bytes;
                        while (dns_messages_.size() > retention_.max_dns_observations ||
                               dns_retained_estimated_bytes_ > retention_.max_dns_observation_bytes) {
                            dns_messages_.pop_front();
                            dns_retained_estimated_bytes_ -= std::min(
                                dns_retained_estimated_bytes_, dns_observation_estimated_bytes_.front());
                            dns_observation_estimated_bytes_.pop_front();
                            if (counters_.dns_observations_evicted !=
                                std::numeric_limits<std::uint64_t>::max())
                                ++counters_.dns_observations_evicted;
                        }
                    }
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
        const std::size_t captured_bytes = record.captured.bytes.size();
        if (wire > std::numeric_limits<std::uint64_t>::max() - total_wire_bytes_)
            total_wire_bytes_ = std::numeric_limits<std::uint64_t>::max();
        else
            total_wire_bytes_ += wire;

        const std::size_t evidence_before = wireless_relationship_evidence_.size();
        accumulate_relationship_evidence(wireless_relationship_evidence_, record);
        if (wireless_relationship_evidence_.size() > evidence_before) {
            accumulate_wireless_relationships(
                wireless_devices_, wireless_device_indices_, wireless_relationships_,
                wireless_relationship_indices_, wireless_relationship_evidence_.back(),
                retention_, counters_);
        }
        while (wireless_relationship_evidence_.size() > retention_.max_wireless_evidence) {
            wireless_relationship_evidence_.pop_front();
            if (counters_.wireless_evidence_evicted !=
                std::numeric_limits<std::uint64_t>::max())
                ++counters_.wireless_evidence_evicted;
        }
        if (wireless_statistics_cache_valid_) {
            try {
                accumulate_wireless_packet(
                    wireless_statistics_cache_, wireless_frame_count_indices_,
                    wireless_bssid_indices_, record.decoded, retention_, counters_);
            } catch (...) {
                wireless_statistics_cache_ = WirelessStatistics{};
                wireless_frame_count_indices_.clear();
                wireless_bssid_indices_.clear();
                wireless_statistics_cache_valid_ = false;
            }
        }
        if (wire > std::numeric_limits<std::uint64_t>::max() - counters_.wire_bytes_analyzed)
            counters_.wire_bytes_analyzed = std::numeric_limits<std::uint64_t>::max();
        else
            counters_.wire_bytes_analyzed += wire;
        auto& protocol_count = lifetime_protocol_packet_counts_[protocol];
        if (protocol_count != std::numeric_limits<std::uint64_t>::max()) ++protocol_count;
        auto& protocol_bytes = lifetime_protocol_wire_bytes_[protocol];
        protocol_bytes = wire > std::numeric_limits<std::uint64_t>::max() - protocol_bytes
            ? std::numeric_limits<std::uint64_t>::max() : protocol_bytes + wire;
        if (counters_.packets_analyzed != std::numeric_limits<std::uint64_t>::max())
            ++counters_.packets_analyzed;
        if (!counters_.first_packet_timestamp_us ||
            timestamp < *counters_.first_packet_timestamp_us)
            counters_.first_packet_timestamp_us = timestamp;
        if (!counters_.last_packet_timestamp_us || timestamp > *counters_.last_packet_timestamp_us)
            counters_.last_packet_timestamp_us = timestamp;

        if (captured_bytes > retention_.max_captured_packet_bytes ||
            retention_.max_packet_records == 0U) {
            if (counters_.packet_records_not_retained != std::numeric_limits<std::uint64_t>::max())
                ++counters_.packet_records_not_retained;
        } else {
            while (!packets_.empty() &&
                   (packets_.size() >= retention_.max_packet_records ||
                    captured_bytes > retention_.max_captured_packet_bytes - retained_packet_bytes_)) {
            const auto removed_bytes = packets_.front().captured.bytes.size();
            retained_packet_bytes_ -= std::min(retained_packet_bytes_, removed_bytes);
            if (counters_.packet_records_evicted != std::numeric_limits<std::uint64_t>::max())
                ++counters_.packet_records_evicted;
            if (removed_bytes > std::numeric_limits<std::uint64_t>::max() -
                                    counters_.captured_bytes_evicted)
                counters_.captured_bytes_evicted = std::numeric_limits<std::uint64_t>::max();
            else
                counters_.captured_bytes_evicted += static_cast<std::uint64_t>(removed_bytes);
            packets_.pop_front();
            }
            packets_.push_back(std::move(record));
            retained_packet_bytes_ += captured_bytes;
        }
        return true;
    } catch (...) {
        return false;
    }
}

std::size_t AnalysisEngine::expire_idle_connections(std::uint64_t now_us) {
    const auto wireless_sessions = wireless_reassembler_.session_count();
    expire_wireless_fragments(now_us);
    const auto wireless_expired = wireless_sessions - wireless_reassembler_.session_count();
    const std::size_t connections = tcp_tracker_.expire_idle(now_us, tcp_idle_timeout_us_);
    const std::size_t streams = tcp_reassembler_.expire_idle(now_us, tcp_idle_timeout_us_);
    return connections + streams + wireless_expired;
}

void AnalysisEngine::expire_wireless_fragments(std::uint64_t now_us) {
    wireless_reassembler_.expire(now_us);
}

void AnalysisEngine::finish_wireless_reassembly() {
    wireless_reassembler_.finish();
}

const WirelessReassembler& AnalysisEngine::wireless_reassembly() const noexcept {
    return wireless_reassembler_;
}

void AnalysisEngine::clear() {
    wireless_reassembler_.clear();
    packets_.clear();
    dns_messages_.clear();
    dns_observation_estimated_bytes_.clear();
    dns_retained_estimated_bytes_ = 0U;
    wireless_relationship_evidence_.clear();
    wireless_devices_.clear();
    wireless_relationships_.clear();
    wireless_device_indices_.clear();
    wireless_relationship_indices_.clear();
    counters_ = AnalysisCounters{};
    retained_packet_bytes_ = 0U;
    lifetime_protocol_packet_counts_.clear();
    lifetime_protocol_wire_bytes_.clear();
    tcp_tracker_ = TcpConnectionTracker{};
    tcp_reassembler_ = TcpStreamReassembler{};
    tcp_tracker_.set_history_limits(retention_.max_tcp_connections,
                                    retention_.max_active_tcp_connections);
    tcp_reassembler_.set_history_limits(retention_.max_tcp_streams,
                                        retention_.max_tcp_stream_payload_bytes);
    wireless_statistics_cache_ = WirelessStatistics{};
    wireless_frame_count_indices_.clear();
    wireless_bssid_indices_.clear();
    wireless_statistics_cache_valid_ = true;
    next_packet_number_ = 1U;
    total_wire_bytes_ = 0U;
}

void AnalysisEngine::set_tcp_idle_timeout(std::uint64_t timeout_us) noexcept {
    tcp_idle_timeout_us_ = timeout_us;
}

const std::deque<PacketRecord>& AnalysisEngine::packets() const noexcept { return packets_; }
const PacketRecord* AnalysisEngine::packet_by_number(std::uint64_t number) const noexcept {
    const auto found = std::lower_bound(packets_.begin(), packets_.end(), number,
        [](const PacketRecord& packet, std::uint64_t target) { return packet.number < target; });
    return found == packets_.end() || found->number != number ? nullptr : &*found;
}
const TcpConnectionTracker& AnalysisEngine::tcp_connections() const noexcept { return tcp_tracker_; }
const TcpStreamReassembler& AnalysisEngine::tcp_streams() const noexcept { return tcp_reassembler_; }
const std::deque<DnsObservation>& AnalysisEngine::dns_messages() const noexcept { return dns_messages_; }
const std::deque<WirelessRelationshipEvidence>&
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
        // The cache is updated during ingestion so it remains valid after packet eviction.
        wireless_statistics_cache_valid_ = true;
    }
    return wireless_statistics_cache_;
}

std::uint64_t AnalysisEngine::total_wire_bytes() const noexcept { return total_wire_bytes_; }
const AnalysisCounters& AnalysisEngine::counters() const noexcept { return counters_; }
const AnalysisRetentionPolicy& AnalysisEngine::retention_policy() const noexcept { return retention_; }
std::size_t AnalysisEngine::retained_packet_bytes() const noexcept { return retained_packet_bytes_; }
std::uint64_t AnalysisEngine::next_packet_number() const noexcept { return next_packet_number_; }

std::uint64_t AnalysisEngine::protocol_packet_count(const std::string& protocol) const noexcept {
    const auto found = lifetime_protocol_packet_counts_.find(protocol);
    return found == lifetime_protocol_packet_counts_.end() ? 0U : found->second;
}
const std::map<std::string, std::uint64_t>&
AnalysisEngine::lifetime_protocol_packet_counts() const noexcept {
    return lifetime_protocol_packet_counts_;
}
const std::map<std::string, std::uint64_t>&
AnalysisEngine::lifetime_protocol_wire_bytes() const noexcept {
    return lifetime_protocol_wire_bytes_;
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
