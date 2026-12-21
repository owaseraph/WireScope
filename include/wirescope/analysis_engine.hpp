#pragma once

#include "wirescope/common.hpp"
#include "wirescope/decoder.hpp"
#include "wirescope/dns_parser.hpp"
#include "wirescope/http_parser.hpp"
#include "wirescope/pcap_io.hpp"
#include "wirescope/tcp_reassembler.hpp"
#include "wirescope/tcp_tracker.hpp"
#include "wirescope/tls_parser.hpp"

#include <cstddef>
#include <cstdint>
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
};

class AnalysisEngine {
public:
    explicit AnalysisEngine(std::uint64_t tcp_idle_timeout_us = 300'000'000U);

    // Consumes one captured packet and updates supported analysis state.
    // Unsupported link types are retained with an explicit decoder error.
    // Returns false only when the packet could not be retained due to an
    // allocation failure; malformed network packets are retained with their
    // decoder error instead of failing ingestion.
    [[nodiscard]] bool ingest(CapturedPacket packet);

    void expire_idle_connections(std::uint64_t now_us);
    void clear();
    void set_tcp_idle_timeout(std::uint64_t timeout_us) noexcept;

    [[nodiscard]] const std::vector<PacketRecord>& packets() const noexcept;
    [[nodiscard]] const TcpConnectionTracker& tcp_connections() const noexcept;
    [[nodiscard]] const TcpStreamReassembler& tcp_streams() const noexcept;
    [[nodiscard]] const std::vector<DnsObservation>& dns_messages() const noexcept;
    [[nodiscard]] std::vector<ApplicationStreamAnalysis> application_streams() const;
    // Returns a cached aggregate, updated as packets are ingested. The reference
    // remains valid until the next ingest() or clear() call.
    [[nodiscard]] const WirelessStatistics& wireless_statistics() const;
    // Evidence is ordered by ingestion and refers to retained packet numbers.
    [[nodiscard]] const std::vector<WirelessRelationshipEvidence>&
    wireless_relationship_evidence() const noexcept;
    [[nodiscard]] const std::vector<WirelessDeviceObservation>&
    wireless_devices() const noexcept;
    [[nodiscard]] const std::vector<WirelessDeviceRelationship>&
    wireless_relationships() const noexcept;

    [[nodiscard]] std::uint64_t total_wire_bytes() const noexcept;
    [[nodiscard]] std::uint64_t protocol_packet_count(const std::string& protocol) const noexcept;

private:
    std::uint64_t tcp_idle_timeout_us_;
    std::uint64_t next_packet_number_{1U};
    std::uint64_t total_wire_bytes_{};
    std::vector<PacketRecord> packets_;
    std::vector<DnsObservation> dns_messages_;
    std::vector<WirelessRelationshipEvidence> wireless_relationship_evidence_;
    std::vector<WirelessDeviceObservation> wireless_devices_;
    std::vector<WirelessDeviceRelationship> wireless_relationships_;
    std::map<MacAddress, std::size_t> wireless_device_indices_;
    std::map<std::pair<MacAddress, MacAddress>, std::size_t>
        wireless_relationship_indices_;
    TcpConnectionTracker tcp_tracker_;
    TcpStreamReassembler tcp_reassembler_;
    mutable WirelessStatistics wireless_statistics_cache_;
    mutable bool wireless_statistics_cache_valid_{};
    mutable std::map<std::pair<std::uint8_t, std::uint8_t>, std::size_t>
        wireless_frame_count_indices_;
    mutable std::map<MacAddress, std::size_t> wireless_bssid_indices_;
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
