#pragma once

#include "wirescope/decoder.hpp"
#include "wirescope/pcap_io.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace wirescope {

struct WirelessReassemblyLimits {
    std::size_t max_sessions{128U}; // Includes quarantine/completed identities.
    std::size_t max_fragments{1024U};
    std::size_t max_buffered_bytes{1024U * 1024U};
    std::size_t max_msdu_bytes{2304U};
    std::uint64_t lifetime_us{1'000'000U}; // Fixed from first observation, not retry-refreshed.
    std::uint64_t max_packet_age{4096U}; // Original packet IDs; bounds frozen capture clocks.
    std::size_t max_results{256U};
    std::size_t max_result_bytes{1024U * 1024U};
};

struct WirelessFragmentObservation {
    std::uint64_t reassembly_id{};
    InterpretationStatus status{InterpretationStatus::FragmentPending};
    std::string reason;
};

struct WirelessReassemblyResult {
    std::uint64_t id{};
    InterpretationStatus status{InterpretationStatus::Incomplete};
    std::string reason;
    std::uint64_t first_timestamp_us{};
    std::uint64_t last_timestamp_us{};
    MacAddress transmitter{};
    MacAddress receiver{};
    std::uint16_t sequence_number{};
    std::optional<std::uint8_t> qos_tid;
    // One original packet ID per unique fragment, in fragment-number order.
    std::vector<std::uint64_t> packet_numbers;
    std::vector<std::uint8_t> fragment_numbers; // Parallel provenance, even after raw-history eviction.
    // Incoming rejection/conflict event, not an accepted contributor or retry.
    // Empty for completion, timer expiry and end-of-capture results.
    std::optional<std::uint64_t> trigger_packet_number;
    std::optional<std::uint8_t> trigger_fragment_number;
    std::vector<std::uint8_t> missing_fragments;
    std::vector<std::uint8_t> payload; // Derived MSDU only; no fabricated MAC header/FCS.
    std::optional<PacketSummary> decoded;
};

struct WirelessReassemblyCounters {
    // Lifetime completion events, including results invalidated by a late
    // conflict. Consult retained result status for current usable completions.
    std::uint64_t completed{};
    std::uint64_t incomplete{};
    std::uint64_t ambiguous{};
    // Includes new identities suppressed by fail-closed admission recovery.
    std::uint64_t resource_rejected{};
    std::uint64_t duplicates{};
    std::uint64_t results_evicted{};
};

// Capture-scoped, conservative plaintext unicast reassembly. Derived MSDUs are
// never substituted for original frames or automatically fed to TCP/DNS state.
// Observe all original packet IDs (including non-wireless packets) so fixed
// packet-age expiry also bounds frozen timestamps. Regressing timestamps/IDs
// quarantine a fragment's trustworthy identity rather than joining its bytes.
// An identity-admission failure blocks ALL new identities until a full time or
// packet-age window passes without another untracked admission. Each further
// rejection restarts that quiet window; existing identities remain usable.
// This bounded, fail-closed policy can deny new analysis under sustained load.
class WirelessReassembler {
public:
    explicit WirelessReassembler(WirelessReassemblyLimits limits = {});
    [[nodiscard]] std::optional<WirelessFragmentObservation> observe(
        std::uint64_t packet_number, const CapturedPacket& captured,
        const PacketSummary& decoded);
    // Advances expiry only, never the observed-capture regression watermark.
    void expire(std::uint64_t now_us);
    void finish(); // End-of-capture pending assemblies become explicitly incomplete.
    void clear();
    [[nodiscard]] const std::deque<WirelessReassemblyResult>& results() const noexcept;
    [[nodiscard]] const WirelessReassemblyCounters& counters() const noexcept;
    // Includes completed fragments retained for late retry/conflict comparison.
    [[nodiscard]] std::size_t buffered_bytes() const noexcept;
    [[nodiscard]] std::size_t buffered_fragments() const noexcept;
    [[nodiscard]] std::size_t session_count() const noexcept;

private:
    struct Key {
        MacAddress transmitter{};
        MacAddress receiver{};
        std::uint16_t sequence{};
        std::optional<std::uint8_t> tid;
        friend auto operator<=>(const Key&, const Key&) = default;
    };
    struct Fragment {
        std::vector<std::uint8_t> bytes;
        std::uint64_t packet_number{};
        bool more{};
    };
    struct Session {
        std::uint64_t id{};
        std::uint64_t first_timestamp{};
        std::uint64_t first_packet_number{};
        std::uint64_t last_timestamp{};
        std::optional<std::uint64_t> trigger_packet_number;
        std::optional<std::uint8_t> trigger_fragment_number;
        std::array<std::optional<Fragment>, 16U> fragments;
        std::optional<std::uint8_t> terminal_fragment;
        MacAddress address3{};
        bool to_ds{};
        bool from_ds{};
        std::uint8_t subtype{};
        InterpretationStatus status{InterpretationStatus::FragmentPending};
        std::string reason;
        std::size_t bytes{};
        bool buffers_released{};
    };
    void publish(const Key& key, const Session& session,
                 InterpretationStatus status, const std::string& reason);
    void quarantine(const Key& key, Session& session, const std::string& reason);
    void terminate(const Key& key, Session& session, InterpretationStatus status,
                   const std::string& reason);
    void release(Session& session);
    WirelessReassemblyLimits limits_;
    WirelessReassemblyCounters counters_;
    std::map<Key, Session> sessions_;
    std::deque<WirelessReassemblyResult> results_;
    std::size_t buffered_bytes_{};
    std::size_t buffered_fragments_{};
    std::size_t result_bytes_{};
    std::uint64_t next_id_{1U};
    std::uint64_t clock_us_{};
    std::uint64_t last_observed_timestamp_us_{};
    std::uint64_t packet_clock_{};
    bool admission_quarantined_{};
    std::uint64_t last_untracked_timestamp_us_{};
    std::uint64_t last_untracked_packet_number_{};
};

} // namespace wirescope
