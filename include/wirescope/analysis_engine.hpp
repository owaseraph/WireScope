#pragma once

#include "wirescope/common.hpp"
#include "wirescope/decoder.hpp"
#include "wirescope/dns_parser.hpp"
#include "wirescope/http_parser.hpp"
#include "wirescope/pcap_io.hpp"
#include "wirescope/tcp_reassembler.hpp"
#include "wirescope/tcp_tracker.hpp"
#include "wirescope/tls_parser.hpp"
#include "wirescope/wireless_reassembler.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wirescope {

struct PacketRecord {
    std::uint64_t number{};
    CapturedPacket captured;
    PacketSummary decoded;
    Endpoint source;
    Endpoint destination;
    std::string protocol{"OTHER"};
    std::string info;
    std::optional<WirelessFragmentObservation> wireless_fragment;
};

struct DnsObservation {
    std::uint64_t packet_number{};
    Endpoint source;
    Endpoint destination;
    DnsMessage message;
};

struct ApplicationStreamAnalysis {
    std::size_t index{};
    Endpoint source;
    Endpoint destination;
    std::vector<HttpMessage> http_messages;
    std::optional<TlsClientHello> tls_client_hello;
};

struct WirelessFrameCount {
    Ieee80211FrameType type{Ieee80211FrameType::Management};
    std::uint8_t subtype{};
    std::uint64_t packets{};
};

struct WirelessBssidStatistics {
    MacAddress bssid{};
    std::uint64_t packets{};
    std::vector<std::vector<std::uint8_t>> observed_ssids;
    std::map<std::uint16_t, std::uint64_t> channel_frequency_counts;
    std::uint64_t signal_samples{};
    std::optional<std::int8_t> minimum_signal_dbm;
    std::optional<std::int8_t> maximum_signal_dbm;
    std::optional<double> mean_signal_dbm;
};

struct WirelessStatistics {
    std::vector<WirelessFrameCount> frame_counts;
    std::vector<WirelessBssidStatistics> bssids;
};

// History limits are independent from lifetime counters and accumulated summary
// statistics. A packet larger than the byte budget is analyzed but not retained.
struct AnalysisRetentionPolicy {
    std::size_t max_packet_records{100'000U};
    std::size_t max_captured_packet_bytes{128U * 1024U * 1024U};
    std::size_t max_dns_observations{10'000U};
    std::size_t max_dns_observation_bytes{16U * 1024U * 1024U};
    std::size_t max_wireless_evidence{20'000U};
    std::size_t max_wireless_devices{20'000U};
    std::size_t max_wireless_relationships{20'000U};
    std::size_t max_wireless_bssids{20'000U};
    std::size_t max_ssids_per_bssid{16U};
    std::size_t max_channel_frequencies_per_bssid{16U};
    std::size_t max_tcp_connections{10'000U};
    std::size_t max_active_tcp_connections{2'000U};
    std::size_t max_tcp_streams{2'000U};
    std::size_t max_tcp_stream_payload_bytes{64U * 1024U * 1024U};
    WirelessReassemblyLimits wireless_reassembly;
};

struct AnalysisCounters {
    std::uint64_t packets_analyzed{};
    std::uint64_t wire_bytes_analyzed{};
    std::uint64_t packet_records_evicted{};
    std::uint64_t captured_bytes_evicted{};
    std::uint64_t packet_records_not_retained{};
    std::uint64_t dns_observations_evicted{};
    std::uint64_t wireless_evidence_evicted{};
    std::uint64_t wireless_devices_not_tracked{};
    std::uint64_t wireless_relationships_not_tracked{};
    std::uint64_t wireless_bssids_not_tracked{};
    std::uint64_t wireless_ssids_not_tracked{};
    std::uint64_t wireless_channel_frequencies_not_tracked{};
    std::uint64_t tcp_connection_flows_not_tracked{};
    std::optional<std::uint64_t> first_packet_timestamp_us;
    std::optional<std::uint64_t> last_packet_timestamp_us;
};

enum class WirelessEvidenceKind {
    BeaconAdvertisement,
    ProbeRequest,
    ProbeResponse,
    AssociationRequest,
    AssociationResponseAccepted,
    AssociationResponseRejected,
    AuthenticationFrame,
    DisassociationNotice,
    DeauthenticationNotice,
    DataToBssid,
    DataFromBssid,
};

struct WirelessRelationshipEvidence {
    std::uint64_t packet_number{};
    std::uint64_t timestamp_us{};
    WirelessEvidenceKind kind{WirelessEvidenceKind::BeaconAdvertisement};
    std::optional<MacAddress> station;
    std::optional<MacAddress> bssid;
    std::optional<MacAddress> transmitter;
    std::optional<MacAddress> receiver;
    std::optional<std::vector<std::uint8_t>> ssid;
    std::optional<std::uint16_t> status_code;
    std::optional<std::uint16_t> reason_code;
    std::optional<std::uint16_t> sequence_number;
    std::optional<std::uint8_t> fragment_number;
    bool retry{};
    InterpretationStatus body_interpretation{InterpretationStatus::MetadataUnavailable};
    bool protected_frame{};
    FcsValidation fcs_validation{FcsValidation::Unavailable};
};

enum class WirelessRelationshipState {
    ObservedInteraction,
    AttemptIncomplete,
    AssociationAccepted,
    AssociationRejected,
    ResponseWithoutAttempt,
    ResponseAmbiguous,
    TeardownObserved,
};

struct WirelessDeviceObservation {
    MacAddress address{};
    bool observed_as_bssid{};
    bool observed_as_station{};
    bool observed_as_transmitter{};
    bool observed_as_receiver{};
    std::uint64_t evidence_count{};
    std::uint64_t first_packet_number{};
    std::uint64_t last_packet_number{};
};

struct WirelessDeviceRelationship {
    MacAddress station{};
    MacAddress bssid{};
    WirelessRelationshipState state{WirelessRelationshipState::ObservedInteraction};
    std::uint64_t first_packet_number{};
    std::uint64_t last_packet_number{};
    std::vector<std::uint64_t> evidence_packet_numbers;
    std::vector<WirelessEvidenceKind> evidence_kinds;
    std::vector<std::optional<std::uint16_t>> evidence_sequence_numbers;
    std::vector<bool> evidence_retries;
    std::uint64_t observed_evidence_count{};
    std::uint64_t pending_attempt_count{};
    std::optional<std::uint16_t> most_recent_attempt_sequence;
    std::uint64_t most_recent_attempt_packet{};
};

class AnalysisEngine {
public:
    explicit AnalysisEngine(std::uint64_t tcp_idle_timeout_us = 300'000'000U,
                            AnalysisRetentionPolicy retention = {});

    // Consumes one captured packet and updates supported analysis state.
    // Unsupported link types are retained with an explicit decoder error.
    // Returns false only when the packet could not be retained due to an
    // allocation failure; malformed network packets are retained with their
    // decoder error instead of failing ingestion.
    [[nodiscard]] bool ingest(CapturedPacket packet);

    // Number of expired TCP connections/streams and wireless identities.
    // A nonzero value also signals that presentation state may have changed.
    [[nodiscard]] std::size_t expire_idle_connections(std::uint64_t now_us);
    void expire_wireless_fragments(std::uint64_t now_us);
    void finish_wireless_reassembly();
    [[nodiscard]] const WirelessReassembler& wireless_reassembly() const noexcept;
    void clear();
    void set_tcp_idle_timeout(std::uint64_t timeout_us) noexcept;

    [[nodiscard]] const std::deque<PacketRecord>& packets() const noexcept;
    [[nodiscard]] const PacketRecord* packet_by_number(std::uint64_t number) const noexcept;
    [[nodiscard]] const TcpConnectionTracker& tcp_connections() const noexcept;
    [[nodiscard]] const TcpStreamReassembler& tcp_streams() const noexcept;
    [[nodiscard]] const std::deque<DnsObservation>& dns_messages() const noexcept;
    [[nodiscard]] std::vector<ApplicationStreamAnalysis> application_streams() const;
    // Returns a cached aggregate, updated as packets are ingested. The reference
    // remains valid until the next ingest() or clear() call.
    [[nodiscard]] const WirelessStatistics& wireless_statistics() const;
    // Evidence is ordered by ingestion and refers to retained packet numbers.
    [[nodiscard]] const std::deque<WirelessRelationshipEvidence>&
    wireless_relationship_evidence() const noexcept;
    [[nodiscard]] const std::vector<WirelessDeviceObservation>&
    wireless_devices() const noexcept;
    [[nodiscard]] const std::vector<WirelessDeviceRelationship>&
    wireless_relationships() const noexcept;

    [[nodiscard]] std::uint64_t total_wire_bytes() const noexcept;
    [[nodiscard]] const AnalysisCounters& counters() const noexcept;
    [[nodiscard]] const AnalysisRetentionPolicy& retention_policy() const noexcept;
    [[nodiscard]] std::size_t retained_packet_bytes() const noexcept;
    [[nodiscard]] std::uint64_t next_packet_number() const noexcept;
    [[nodiscard]] std::uint64_t protocol_packet_count(const std::string& protocol) const noexcept;
    [[nodiscard]] const std::map<std::string, std::uint64_t>&
    lifetime_protocol_packet_counts() const noexcept;
    [[nodiscard]] const std::map<std::string, std::uint64_t>&
    lifetime_protocol_wire_bytes() const noexcept;

private:
    std::uint64_t tcp_idle_timeout_us_;
    AnalysisRetentionPolicy retention_;
    AnalysisCounters counters_;
    std::uint64_t next_packet_number_{1U};
    std::uint64_t total_wire_bytes_{};
    std::size_t retained_packet_bytes_{};
    std::deque<PacketRecord> packets_;
    std::deque<DnsObservation> dns_messages_;
    std::deque<std::size_t> dns_observation_estimated_bytes_;
    std::size_t dns_retained_estimated_bytes_{};
    std::deque<WirelessRelationshipEvidence> wireless_relationship_evidence_;
    std::vector<WirelessDeviceObservation> wireless_devices_;
    std::vector<WirelessDeviceRelationship> wireless_relationships_;
    std::map<MacAddress, std::size_t> wireless_device_indices_;
    std::map<std::pair<MacAddress, MacAddress>, std::size_t>
        wireless_relationship_indices_;
    TcpConnectionTracker tcp_tracker_;
    TcpStreamReassembler tcp_reassembler_;
    WirelessReassembler wireless_reassembler_;
    mutable WirelessStatistics wireless_statistics_cache_;
    mutable bool wireless_statistics_cache_valid_{};
    mutable std::map<std::pair<std::uint8_t, std::uint8_t>, std::size_t>
        wireless_frame_count_indices_;
    mutable std::map<MacAddress, std::size_t> wireless_bssid_indices_;
    std::map<std::string, std::uint64_t> lifetime_protocol_packet_counts_;
    std::map<std::string, std::uint64_t> lifetime_protocol_wire_bytes_;
};

// Display-filter subset also used by the GUI. Terms are ANDed, as in the
// built-in CLI filter grammar: tcp, udp, ip, ip6, icmp6, port N,
// src port N, dst port N, host ADDRESS.
[[nodiscard]] bool packet_matches_filter(
    const PacketRecord& packet,
    const std::string& expression,
    std::string& error
);

} // namespace wirescope
