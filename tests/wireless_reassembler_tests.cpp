#include "wirescope/wireless_reassembler.hpp"

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using wirescope::InterpretationStatus;
using wirescope::WirelessReassembler;
using wirescope::WirelessReassemblyLimits;

struct Input {
    wirescope::CapturedPacket captured;
    wirescope::PacketSummary decoded;
};

[[nodiscard]] Input make_fragment(std::uint8_t number, bool more, Bytes body,
                                 std::uint16_t sequence = 7U,
                                 std::optional<std::uint8_t> tid = std::nullopt,
                                 std::uint64_t timestamp = 100U) {
    Input input;
    input.captured.timestamp_us = timestamp;
    input.captured.link_type = wirescope::pcap_link_type(105U);
    const std::size_t header_length = tid ? 26U : 24U;
    auto& bytes = input.captured.bytes;
    bytes.resize(header_length, 0U);
    bytes[0U] = tid ? 0x88U : 0x08U;
    bytes[1U] = more ? 0x04U : 0U;
    for (std::size_t index = 0U; index < 6U; ++index) {
        bytes[4U + index] = 0x10U;
        bytes[10U + index] = 0x20U;
        bytes[16U + index] = 0x30U;
    }
    const auto sequence_control = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(sequence << 4U) | number);
    bytes[22U] = static_cast<std::uint8_t>(sequence_control & 0xffU);
    bytes[23U] = static_cast<std::uint8_t>(sequence_control >> 8U);
    if (tid) bytes[24U] = *tid;
    bytes.insert(bytes.end(), body.begin(), body.end());
    input.captured.wire_length = static_cast<std::uint32_t>(bytes.size());

    wirescope::WirelessPacketInfo wireless;
    wireless.ieee80211 = wirescope::parse_ieee80211_frame(bytes);
    assert(wireless.ieee80211->status == wirescope::Ieee80211ParseStatus::Ok);
    assert(wireless.ieee80211->header_complete);
    assert(wireless.ieee80211->sequence_number == sequence);
    assert(wireless.ieee80211->fragment_number == number);
    assert(wireless.ieee80211->qos_tid == tid);
    wireless.fcs_presence = wirescope::FcsPresence::Absent;
    wireless.fcs_validation = wirescope::FcsValidation::NotChecked;
    wireless.body_complete = true;
    wireless.evidence_eligible = true;
    wireless.body_offset = header_length;
    wireless.body_end = bytes.size();
    input.decoded.captured_length = bytes.size();
    input.decoded.wire_length = bytes.size();
    input.decoded.wireless = std::move(wireless);
    return input;
}

[[nodiscard]] wirescope::Ieee80211Frame& frame(Input& input) {
    return *input.decoded.wireless->ieee80211;
}

[[nodiscard]] wirescope::WirelessFragmentObservation observe(
    WirelessReassembler& reassembler, std::uint64_t id, const Input& input) {
    const auto result = reassembler.observe(id, input.captured, input.decoded);
    assert(result);
    return *result;
}

[[nodiscard]] Bytes slice(const Bytes& bytes, std::size_t offset, std::size_t count) {
    const auto view = std::span<const std::uint8_t>(bytes).subspan(offset, count);
    return Bytes(view.begin(), view.end());
}

[[nodiscard]] Bytes dns_msdu() {
    return Bytes{
        0xaaU, 0xaaU, 0x03U, 0U, 0U, 0U, 0x08U, 0x00U,
        0x45U, 0U, 0U, 40U, 0U, 0U, 0U, 0U, 64U, 17U, 0U, 0U,
        192U, 0U, 2U, 1U, 192U, 0U, 2U, 2U,
        0U, 53U, 0xc0U, 1U, 0U, 20U, 0U, 0U,
        0x12U, 0x34U, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
}

void assert_no_derived_payload(const wirescope::WirelessReassemblyResult& result) {
    assert(result.status != InterpretationStatus::FragmentReassembled);
    assert(result.payload.empty());
    assert(!result.decoded);
}

void test_ordered_completion_and_derived_decode() {
    WirelessReassembler reassembler;
    const auto msdu = dns_msdu();
    auto first = make_fragment(0U, true, slice(msdu, 0U, 11U));
    auto last = make_fragment(1U, false, slice(msdu, 11U, msdu.size() - 11U));
    const auto first_bytes = first.captured.bytes;
    const auto last_bytes = last.captured.bytes;
    const auto pending = observe(reassembler, 10U, first);
    assert(pending.status == InterpretationStatus::FragmentPending);
    assert(reassembler.results().empty());
    const auto complete = observe(reassembler, 11U, last);
    assert(complete.reassembly_id == pending.reassembly_id);
    assert(complete.status == InterpretationStatus::FragmentReassembled);
    assert(reassembler.results().size() == 1U);
    const auto& result = reassembler.results().front();
    assert(result.payload == msdu);
    assert((result.packet_numbers == std::vector<std::uint64_t>{10U, 11U}));
    assert((result.fragment_numbers == Bytes{0U, 1U}));
    assert(result.missing_fragments.empty());
    assert(!result.trigger_packet_number && !result.trigger_fragment_number);
    assert(result.decoded && result.decoded->ipv4 && result.decoded->ipv4->transport);
    const auto* udp = std::get_if<wirescope::UdpInfo>(&*result.decoded->ipv4->transport);
    assert(udp && udp->source_port == 53U && udp->length == 20U);
    assert(!result.decoded->wireless); // No synthetic captured MAC frame.
    assert(first.captured.bytes == first_bytes && last.captured.bytes == last_bytes);
    assert(!first.decoded.ipv4 && !last.decoded.ipv4);
    assert(!first.decoded.wireless->network_payload_offset);
    assert(reassembler.counters().completed == 1U);
    assert(reassembler.buffered_bytes() == msdu.size());
    assert(reassembler.buffered_fragments() == 2U);
    assert(reassembler.session_count() == 1U); // Keep the terminal identity.
}

void test_original_frames_remain_wireless_only() {
    // Even a first fragment whose body resembles an entire IP datagram must
    // never enter the original packet's IP/TCP/DNS path on its own.
    const auto input = make_fragment(0U, true, dns_msdu());
    constexpr std::uint32_t pcap_explicit_no_fcs = 105U | 0x04000000U;
    const auto decoded = wirescope::decode_packet(
        wirescope::pcap_link_type(pcap_explicit_no_fcs), input.captured.bytes,
        input.captured.wire_length);
    assert(decoded.wireless && decoded.wireless->ieee80211);
    assert(!decoded.ipv4 && !decoded.ipv6);
    assert(!decoded.wireless->network_payload_offset);

    auto tcp_msdu = dns_msdu();
    tcp_msdu[17U] = 6U; // IPv4 protocol TCP; keep total length 40.
    std::fill(tcp_msdu.begin() + 28, tcp_msdu.end(), 0U);
    tcp_msdu[28U] = 0x30U;
    tcp_msdu[29U] = 0x39U; // Source port 12345.
    tcp_msdu[31U] = 80U;
    tcp_msdu[40U] = 0x50U; // TCP data offset, five words.
    WirelessReassembler reassembler;
    const auto first = make_fragment(0U, true, slice(tcp_msdu, 0U, 20U));
    const auto last = make_fragment(1U, false, slice(tcp_msdu, 20U, 28U));
    static_cast<void>(observe(reassembler, 1U, first));
    static_cast<void>(observe(reassembler, 2U, last));
    const auto& derived = *reassembler.results().front().decoded;
    assert(derived.ipv4 && derived.ipv4->transport);
    const auto* tcp = std::get_if<wirescope::TcpInfo>(&*derived.ipv4->transport);
    assert(tcp && tcp->source_port == 12345U && tcp->destination_port == 80U);
    assert(!first.decoded.ipv4 && !last.decoded.ipv4);
}

void test_reordered_fragments_and_orphans() {
    WirelessReassembler reassembler;
    const auto last = make_fragment(2U, false, Bytes{'c'});
    const auto first = make_fragment(0U, true, Bytes{'a'});
    const auto middle = make_fragment(1U, true, Bytes{'b'});
    assert(observe(reassembler, 1U, last).status == InterpretationStatus::FragmentPending);
    assert(observe(reassembler, 2U, first).status == InterpretationStatus::FragmentPending);
    assert(observe(reassembler, 3U, middle).status == InterpretationStatus::FragmentReassembled);
    const auto& result = reassembler.results().front();
    assert((result.payload == Bytes{'a', 'b', 'c'}));
    assert((result.packet_numbers == std::vector<std::uint64_t>{2U, 3U, 1U}));
    assert((result.fragment_numbers == Bytes{0U, 1U, 2U}));
    assert(result.first_timestamp_us == 100U && result.last_timestamp_us == 100U);
}

void test_retry_duplicates_pending_and_completed() {
    WirelessReassembler reassembler;
    auto first = make_fragment(0U, true, Bytes{'a'});
    auto last = make_fragment(1U, false, Bytes{'b'});
    const auto id = observe(reassembler, 1U, first).reassembly_id;
    frame(first).retry = true;
    assert(observe(reassembler, 2U, first).status == InterpretationStatus::FragmentPending);
    assert(reassembler.buffered_bytes() == 1U && reassembler.buffered_fragments() == 1U);
    assert(observe(reassembler, 3U, last).status == InterpretationStatus::FragmentReassembled);
    frame(last).retry = true;
    assert(observe(reassembler, 4U, last).reassembly_id == id);
    assert(reassembler.counters().duplicates == 2U);
    assert(reassembler.counters().completed == 1U);
    assert((reassembler.results().front().packet_numbers ==
        std::vector<std::uint64_t>{1U, 3U}));
    assert(!reassembler.results().front().trigger_packet_number);
    assert(!reassembler.results().front().trigger_fragment_number);
}

void test_conflicting_and_nonretry_duplicates_quarantine() {
    for (const bool conflicting : {false, true}) {
        WirelessReassembler reassembler;
        auto first = make_fragment(0U, true, Bytes{'a'});
        const auto id = observe(reassembler, 1U, first).reassembly_id;
        if (conflicting) {
            first.captured.bytes.back() = 'x';
            frame(first).retry = true;
        }
        assert(observe(reassembler, 2U, first).status == InterpretationStatus::Malformed);
        assert(reassembler.counters().ambiguous == 1U);
        assert(reassembler.buffered_bytes() == 0U && reassembler.buffered_fragments() == 0U);
        const auto last = make_fragment(1U, false, Bytes{'b'});
        assert(observe(reassembler, 3U, last).reassembly_id == id);
        assert_no_derived_payload(reassembler.results().front());
        assert(reassembler.counters().completed == 0U);
        assert(reassembler.session_count() == 1U);
    }
}

void test_late_conflict_invalidates_prior_derived_result() {
    WirelessReassembler reassembler;
    auto first = make_fragment(0U, true, Bytes{'a'});
    const auto last = make_fragment(1U, false, Bytes{'b'});
    const auto id = observe(reassembler, 1U, first).reassembly_id;
    assert(observe(reassembler, 2U, last).status == InterpretationStatus::FragmentReassembled);
    frame(first).retry = true;
    first.captured.bytes.back() = 'x';
    const auto conflict = observe(reassembler, 3U, first);
    assert(conflict.reassembly_id == id && conflict.status == InterpretationStatus::Malformed);
    assert(reassembler.results().size() == 1U);
    assert(reassembler.results().front().id == id);
    assert_no_derived_payload(reassembler.results().front());
    assert((reassembler.results().front().packet_numbers ==
        std::vector<std::uint64_t>{1U, 2U}));
    assert(reassembler.results().front().trigger_packet_number == 3U);
    assert(reassembler.results().front().trigger_fragment_number == 0U);
    assert(reassembler.buffered_bytes() == 0U);
    assert(reassembler.session_count() == 1U);
}

void test_missing_fragments_expire_and_finish() {
    WirelessReassembler reassembler;
    static_cast<void>(observe(reassembler, 1U, make_fragment(2U, false, Bytes{'c'})));
    static_cast<void>(observe(reassembler, 2U, make_fragment(0U, true, Bytes{'a'})));
    reassembler.expire(1'000'099U);
    assert(reassembler.results().empty());
    reassembler.expire(1'000'100U);
    assert(reassembler.session_count() == 0U && reassembler.buffered_bytes() == 0U);
    assert(reassembler.results().size() == 1U);
    assert((reassembler.results().front().missing_fragments == Bytes{1U}));
    assert((reassembler.results().front().fragment_numbers == Bytes{0U, 2U}));
    assert(!reassembler.results().front().trigger_packet_number);
    assert(!reassembler.results().front().trigger_fragment_number);
    assert_no_derived_payload(reassembler.results().front());

    reassembler.clear();
    static_cast<void>(observe(reassembler, 1U, make_fragment(0U, true, Bytes{'a'})));
    reassembler.finish();
    const auto& unfinished = reassembler.results().front();
    assert(unfinished.missing_fragments.size() == 15U);
    assert(unfinished.missing_fragments.front() == 1U && unfinished.missing_fragments.back() == 15U);
    assert(unfinished.reason.find("last fragment unknown") != std::string::npos);
    assert_no_derived_payload(unfinished);
    assert(!unfinished.trigger_packet_number && !unfinished.trigger_fragment_number);
    reassembler.finish();
    assert(reassembler.counters().incomplete == 1U);
    assert(reassembler.buffered_bytes() == 0U);
    // End-of-capture does not permit a late fragment to resurrect a generation.
    assert(observe(reassembler, 2U, make_fragment(1U, false, Bytes{'b'})).status ==
        InterpretationStatus::Incomplete);
}

void test_full_key_isolation() {
    for (unsigned dimension = 0U; dimension < 4U; ++dimension) {
        WirelessReassembler reassembler;
        auto first_a = make_fragment(0U, true, Bytes{'a'}, 7U, 1U);
        auto last_a = make_fragment(1U, false, Bytes{'b'}, 7U, 1U);
        auto first_b = make_fragment(0U, true, Bytes{'x'}, 7U, 1U);
        auto last_b = make_fragment(1U, false, Bytes{'y'}, 7U, 1U);
        for (auto* input : {&first_b, &last_b}) {
            if (dimension == 0U) frame(*input).transmitter->back() = 0x22U;
            else if (dimension == 1U) frame(*input).receiver->back() = 0x12U;
            else if (dimension == 2U) frame(*input).sequence_number = 8U;
            else frame(*input).qos_tid = 2U;
        }
        const auto id_a = observe(reassembler, 1U, first_a).reassembly_id;
        const auto id_b = observe(reassembler, 2U, first_b).reassembly_id;
        assert(id_a != id_b);
        assert(observe(reassembler, 3U, last_a).status == InterpretationStatus::FragmentReassembled);
        assert(observe(reassembler, 4U, last_b).status == InterpretationStatus::FragmentReassembled);
        assert(reassembler.results().size() == 2U);
        assert((reassembler.results()[0U].payload == Bytes{'a', 'b'}));
        assert((reassembler.results()[1U].payload == Bytes{'x', 'y'}));
    }
    WirelessReassembler reassembler;
    const auto nonqos = make_fragment(0U, true, Bytes{'a'});
    const auto qos_zero = make_fragment(0U, true, Bytes{'b'}, 7U, 0U);
    const auto nonqos_id = observe(reassembler, 1U, nonqos).reassembly_id;
    const auto qos_id = observe(reassembler, 2U, qos_zero).reassembly_id;
    assert(nonqos_id != qos_id);
    assert(reassembler.session_count() == 2U);
}

void test_collision_sensitive_invariants() {
    for (unsigned dimension = 0U; dimension < 4U; ++dimension) {
        WirelessReassembler reassembler;
        const auto first = make_fragment(0U, true, Bytes{'a'});
        auto last = make_fragment(1U, false, Bytes{'b'});
        if (dimension == 0U) frame(last).address3->back() = 0x32U;
        else if (dimension == 1U) frame(last).to_ds = true;
        else if (dimension == 2U) frame(last).from_ds = true;
        else frame(last).subtype = 1U;
        const auto id = observe(reassembler, 1U, first).reassembly_id;
        const auto collision = observe(reassembler, 2U, last);
        assert(collision.reassembly_id == id);
        assert(collision.status == InterpretationStatus::Malformed);
        assert(reassembler.counters().ambiguous == 1U);
        assert_no_derived_payload(reassembler.results().front());
    }
}

void test_terminal_conflicts_and_fragment_number_boundary() {
    for (unsigned scenario = 0U; scenario < 4U; ++scenario) {
        WirelessReassembler reassembler;
        auto first = make_fragment(2U, false, Bytes{'c'});
        auto conflict = make_fragment(3U, true, Bytes{'d'});
        if (scenario == 1U) conflict = make_fragment(1U, false, Bytes{'b'});
        if (scenario == 2U) {
            first = make_fragment(3U, true, Bytes{'d'});
            conflict = make_fragment(2U, false, Bytes{'c'});
        }
        if (scenario == 3U) {
            first = make_fragment(0U, true, Bytes{'a'});
            conflict = make_fragment(15U, true, Bytes{'p'});
        }
        static_cast<void>(observe(reassembler, 1U, first));
        assert(observe(reassembler, 2U, conflict).status == InterpretationStatus::Malformed);
        assert_no_derived_payload(reassembler.results().front());
    }
    WirelessReassembler sixteen;
    for (std::uint8_t number = 0U; number < 16U; ++number) {
        const auto result = observe(sixteen, static_cast<std::uint64_t>(number) + 1U,
            make_fragment(number, number != 15U, Bytes{number}));
        assert(result.status == (number == 15U ? InterpretationStatus::FragmentReassembled
                                               : InterpretationStatus::FragmentPending));
    }
    assert(sixteen.results().front().payload.size() == 16U);
}

void test_changed_more_flag_and_unfragmented_sequence_reuse() {
    for (const bool unfragmented : {false, true}) {
        WirelessReassembler reassembler;
        auto first = make_fragment(0U, true, Bytes{'a'});
        static_cast<void>(observe(reassembler, 1U, first));
        frame(first).more_fragments = false;
        frame(first).retry = !unfragmented;
        assert(observe(reassembler, 2U, first).status == InterpretationStatus::Malformed);
        assert_no_derived_payload(reassembler.results().front());
    }
}

void test_resource_caps_and_quarantine_admission() {
    for (unsigned dimension = 0U; dimension < 3U; ++dimension) {
        WirelessReassemblyLimits limits;
        if (dimension == 0U) limits.max_fragments = 1U;
        else if (dimension == 1U) limits.max_buffered_bytes = 1U;
        else limits.max_msdu_bytes = 1U;
        WirelessReassembler reassembler(limits);
        static_cast<void>(observe(reassembler, 1U, make_fragment(0U, true, Bytes{'a'})));
        assert(observe(reassembler, 2U, make_fragment(1U, false, Bytes{'b'})).status ==
            InterpretationStatus::Incomplete);
        assert(reassembler.counters().resource_rejected == 1U);
        assert(reassembler.session_count() == 1U);
        assert(reassembler.buffered_fragments() == 0U && reassembler.buffered_bytes() == 0U);
        assert((reassembler.results().front().missing_fragments == Bytes{1U}));
        assert_no_derived_payload(reassembler.results().front());
    }
    WirelessReassemblyLimits limits;
    limits.max_sessions = 1U;
    WirelessReassembler identities(limits);
    const auto first = make_fragment(0U, true, Bytes{'a'});
    const auto id = observe(identities, 1U, first).reassembly_id;
    // Quarantine consumes an identity even after releasing its payload.
    assert(observe(identities, 2U, first).status == InterpretationStatus::Malformed);
    const auto rejected = observe(identities, 3U, make_fragment(0U, true, Bytes{'x'}, 8U));
    assert(rejected.reassembly_id == 0U);
    assert(identities.session_count() == 1U);
    assert(observe(identities, 4U, make_fragment(1U, false, Bytes{'b'})).reassembly_id == id);
    assert(identities.counters().completed == 0U);

    WirelessReassembler completed(limits);
    static_cast<void>(observe(completed, 1U, first));
    static_cast<void>(observe(completed, 2U, make_fragment(1U, false, Bytes{'b'})));
    assert(observe(completed, 3U, make_fragment(0U, true, Bytes{'x'}, 8U)).reassembly_id == 0U);
    assert(completed.results().front().status == InterpretationStatus::FragmentReassembled);
}

void test_untracked_identity_admission_requires_a_quiet_recovery_window() {
    WirelessReassemblyLimits limits;
    limits.max_sessions = 1U;
    limits.lifetime_us = 100U;
    WirelessReassembler reassembler(limits);
    static_cast<void>(observe(reassembler, 1U,
        make_fragment(0U, true, Bytes{'A'}, 1U, std::nullopt, 0U)));
    const auto dropped = observe(reassembler, 2U,
        make_fragment(0U, true, Bytes{'a'}, 7U, std::nullopt, 90U));
    assert(dropped.reassembly_id == 0U);
    assert(dropped.reason.find("quarantined") != std::string::npos);
    assert(reassembler.session_count() == 1U && reassembler.buffered_bytes() == 1U);

    // A's expiry must not allow B's tail and a conflicting B first fragment
    // to be accepted after B's original first fragment was forgotten.
    assert(observe(reassembler, 3U,
        make_fragment(1U, false, Bytes{'b'}, 7U, std::nullopt, 100U)).reassembly_id == 0U);
    assert(reassembler.session_count() == 0U && reassembler.buffered_bytes() == 0U);
    assert(observe(reassembler, 4U,
        make_fragment(0U, true, Bytes{'x'}, 7U, std::nullopt, 101U)).reassembly_id == 0U);
    assert(reassembler.counters().completed == 0U);
    assert(reassembler.counters().resource_rejected == 3U);
    for (const auto& result : reassembler.results()) assert_no_derived_payload(result);

    // Recovery cannot occur at the initial rejection's deadline (90 + 100):
    // the later misses at 100 and 101 must also be covered. Rejecting this
    // arrival restarts the quiet window again, until 190 + 100.
    assert(observe(reassembler, 5U,
        make_fragment(1U, false, Bytes{'q'}, 7U, std::nullopt, 190U)).reassembly_id == 0U);
    assert(reassembler.counters().resource_rejected == 4U);
    reassembler.expire(289U);
    assert(reassembler.session_count() == 0U);
    reassembler.expire(290U);
    assert(observe(reassembler, 6U,
        make_fragment(0U, true, Bytes{'m'}, 7U, std::nullopt, 290U)).status ==
        InterpretationStatus::FragmentPending);
    assert(observe(reassembler, 7U,
        make_fragment(1U, false, Bytes{'n'}, 7U, std::nullopt, 291U)).status ==
        InterpretationStatus::FragmentReassembled);
    assert((reassembler.results().back().payload == Bytes{'m', 'n'}));
    assert(reassembler.counters().completed == 1U);
}

void test_admission_quarantine_preserves_tracked_identities() {
    WirelessReassemblyLimits limits;
    limits.max_sessions = 1U;
    limits.lifetime_us = 100U;
    WirelessReassembler reassembler(limits);
    const auto id = observe(reassembler, 1U,
        make_fragment(0U, true, Bytes{'a'}, 1U, std::nullopt, 0U)).reassembly_id;
    assert(observe(reassembler, 2U,
        make_fragment(0U, true, Bytes{'x'}, 7U, std::nullopt, 10U)).reassembly_id == 0U);
    const auto complete = observe(reassembler, 3U,
        make_fragment(1U, false, Bytes{'b'}, 1U, std::nullopt, 11U));
    assert(complete.reassembly_id == id);
    assert(complete.status == InterpretationStatus::FragmentReassembled);
    assert((reassembler.results().front().payload == Bytes{'a', 'b'}));
    auto retry = make_fragment(1U, false, Bytes{'b'}, 1U, std::nullopt, 12U);
    frame(retry).retry = true;
    assert(observe(reassembler, 4U, retry).status == InterpretationStatus::FragmentReassembled);
    assert(reassembler.counters().completed == 1U && reassembler.counters().duplicates == 1U);
    assert(reassembler.session_count() == 1U && reassembler.buffered_fragments() == 2U);
}

void test_frozen_timestamp_admission_quarantine_and_packet_age_recovery() {
    WirelessReassemblyLimits limits;
    limits.max_sessions = 1U;
    limits.max_packet_age = 3U;
    WirelessReassembler reassembler(limits);
    static_cast<void>(observe(reassembler, 10U,
        make_fragment(0U, true, Bytes{'A'}, 1U)));
    assert(observe(reassembler, 11U,
        make_fragment(0U, true, Bytes{'a'})).reassembly_id == 0U);
    // At original packet 13 A expires, but B's untracked evidence still
    // requires quarantine even though the identity map is now empty.
    assert(observe(reassembler, 13U,
        make_fragment(1U, false, Bytes{'b'})).reassembly_id == 0U);
    assert(reassembler.session_count() == 0U);
    assert(observe(reassembler, 14U,
        make_fragment(0U, true, Bytes{'x'})).reassembly_id == 0U);
    assert(reassembler.counters().completed == 0U && reassembler.buffered_bytes() == 0U);
    assert(reassembler.counters().resource_rejected == 3U);

    // Non-wireless original packets advance the quiet packet-age window even
    // with a completely frozen capture clock.
    wirescope::CapturedPacket other;
    other.timestamp_us = 100U;
    const wirescope::PacketSummary no_wireless;
    assert(!reassembler.observe(16U, other, no_wireless));
    assert(!reassembler.observe(17U, other, no_wireless));
    assert(observe(reassembler, 18U,
        make_fragment(0U, true, Bytes{'m'})).status == InterpretationStatus::FragmentPending);
    assert(observe(reassembler, 19U,
        make_fragment(1U, false, Bytes{'n'})).status == InterpretationStatus::FragmentReassembled);
    assert((reassembler.results().back().payload == Bytes{'m', 'n'}));
}

void test_repeated_admission_drops_at_uint64_boundaries_and_clear() {
    const auto max = std::numeric_limits<std::uint64_t>::max();
    WirelessReassemblyLimits limits;
    limits.max_sessions = 1U;
    limits.lifetime_us = max;
    limits.max_packet_age = max;
    WirelessReassembler reassembler(limits);
    static_cast<void>(observe(reassembler, max - 5U,
        make_fragment(0U, true, Bytes{'A'}, 1U, std::nullopt, max - 5U)));
    for (std::uint64_t remaining = 4U; remaining != 0U; --remaining) {
        const auto rejected = observe(reassembler, max - remaining,
            make_fragment(0U, true, Bytes{'x'}, 7U, std::nullopt, max - remaining));
        assert(rejected.reassembly_id == 0U);
        assert(reassembler.session_count() == 1U && reassembler.buffered_bytes() == 1U);
    }
    assert(observe(reassembler, max,
        make_fragment(1U, false, Bytes{'y'}, 7U, std::nullopt, max)).reassembly_id == 0U);
    reassembler.expire(max);
    assert(reassembler.session_count() == 1U && reassembler.counters().completed == 0U);
    assert(reassembler.counters().resource_rejected == 5U);
    reassembler.clear();
    assert(observe(reassembler, 0U,
        make_fragment(0U, true, Bytes{'a'}, 1U, std::nullopt, 0U)).status ==
        InterpretationStatus::FragmentPending);
    assert(reassembler.counters().resource_rejected == 0U);
}

void test_msdu_size_hard_limit_and_zero_limits() {
    WirelessReassemblyLimits limits;
    limits.max_msdu_bytes = std::numeric_limits<std::size_t>::max();
    WirelessReassembler maximum(limits);
    static_cast<void>(observe(maximum, 1U, make_fragment(0U, true, Bytes(2303U, 0x55U))));
    assert(observe(maximum, 2U, make_fragment(1U, false, Bytes{0x66U})).status ==
        InterpretationStatus::FragmentReassembled);
    assert(maximum.results().front().payload.size() == 2304U);
    WirelessReassembler oversized(limits);
    assert(observe(oversized, 1U, make_fragment(0U, true, Bytes(2305U, 0U))).status ==
        InterpretationStatus::Incomplete);
    assert(oversized.buffered_bytes() == 0U);

    for (unsigned dimension = 0U; dimension < 6U; ++dimension) {
        limits = WirelessReassemblyLimits{};
        if (dimension == 0U) limits.max_sessions = 0U;
        else if (dimension == 1U) limits.max_fragments = 0U;
        else if (dimension == 2U) limits.max_buffered_bytes = 0U;
        else if (dimension == 3U) limits.max_msdu_bytes = 0U;
        else if (dimension == 4U) limits.lifetime_us = 0U;
        else limits.max_packet_age = 0U;
        WirelessReassembler disabled(limits);
        assert(observe(disabled, 1U, make_fragment(0U, true, Bytes{'a'})).status ==
            InterpretationStatus::Incomplete);
        assert(disabled.buffered_bytes() == 0U && disabled.buffered_fragments() == 0U);
    }
}

void test_result_history_independent_of_terminal_identities() {
    WirelessReassemblyLimits limits;
    limits.max_results = 1U;
    WirelessReassembler reassembler(limits);
    for (std::uint16_t sequence = 0U; sequence < 2U; ++sequence) {
        const auto number = static_cast<std::uint64_t>(sequence) * 2U + 1U;
        static_cast<void>(observe(reassembler, number,
            make_fragment(0U, true, Bytes{'a'}, sequence)));
        static_cast<void>(observe(reassembler, number + 1U,
            make_fragment(1U, false, Bytes{'b'}, sequence)));
    }
    assert(reassembler.results().size() == 1U);
    assert(reassembler.results().front().sequence_number == 1U);
    assert(reassembler.session_count() == 2U);
    assert(reassembler.counters().results_evicted == 1U);
    // Eviction of presentation history must not resurrect a completed identity.
    assert(observe(reassembler, 5U, make_fragment(0U, true, Bytes{'x'}, 0U)).status ==
        InterpretationStatus::Malformed);
    assert(reassembler.results().front().sequence_number == 0U);
    assert_no_derived_payload(reassembler.results().front());

    for (unsigned history_limit = 0U; history_limit < 3U; ++history_limit) {
        limits = WirelessReassemblyLimits{};
        if (history_limit == 0U) limits.max_results = 0U;
        else if (history_limit == 1U) limits.max_result_bytes = 0U;
        else limits.max_result_bytes = 1U;
        WirelessReassembler no_history(limits);
        static_cast<void>(observe(no_history, 1U, make_fragment(0U, true, Bytes{'a'})));
        assert(observe(no_history, 2U, make_fragment(1U, false, Bytes{'b'})).status ==
            InterpretationStatus::FragmentReassembled);
        assert(no_history.results().empty());
        assert(no_history.session_count() == 1U);
        assert(no_history.counters().results_evicted == 1U);
    }
}

void test_fixed_lifetime_retry_and_sequence_reuse() {
    WirelessReassemblyLimits limits;
    limits.lifetime_us = 10U;
    WirelessReassembler reassembler(limits);
    auto first = make_fragment(0U, true, Bytes{'a'});
    const auto original_id = observe(reassembler, 1U, first).reassembly_id;
    frame(first).retry = true;
    first.captured.timestamp_us = 109U;
    assert(observe(reassembler, 2U, first).reassembly_id == original_id);
    reassembler.expire(110U);
    assert(reassembler.session_count() == 0U);
    assert(reassembler.counters().incomplete == 1U);
    first = make_fragment(0U, true, Bytes{'x'}, 7U, std::nullopt, 110U);
    const auto new_id = observe(reassembler, 3U, first).reassembly_id;
    assert(new_id != original_id);
    assert(observe(reassembler, 4U,
        make_fragment(1U, false, Bytes{'y'}, 7U, std::nullopt, 111U)).status ==
        InterpretationStatus::FragmentReassembled);
    assert((reassembler.results().back().payload == Bytes{'x', 'y'}));
}

void test_timestamp_regression_and_fixed_packet_age() {
    WirelessReassembler regressed;
    static_cast<void>(observe(regressed, 1U, make_fragment(0U, true, Bytes{'a'})));
    assert(observe(regressed, 2U,
        make_fragment(1U, false, Bytes{'b'}, 7U, std::nullopt, 99U)).status ==
        InterpretationStatus::Incomplete);
    assert_no_derived_payload(regressed.results().front());

    WirelessReassemblyLimits limits;
    limits.max_packet_age = 3U;
    WirelessReassembler frozen(limits);
    static_cast<void>(observe(frozen, 10U, make_fragment(0U, true, Bytes{'a'})));
    const wirescope::CapturedPacket other;
    const wirescope::PacketSummary no_wireless;
    assert(!frozen.observe(12U, other, no_wireless));
    assert(frozen.session_count() == 1U);
    assert(!frozen.observe(13U, other, no_wireless));
    assert(frozen.session_count() == 0U && frozen.buffered_bytes() == 0U);
    assert(frozen.counters().incomplete == 1U);
    assert_no_derived_payload(frozen.results().front());

    WirelessReassembler retry_age(limits);
    auto first = make_fragment(0U, true, Bytes{'a'});
    static_cast<void>(observe(retry_age, 10U, first));
    frame(first).retry = true;
    static_cast<void>(observe(retry_age, 12U, first));
    assert(!retry_age.observe(13U, other, no_wireless));
    assert(retry_age.session_count() == 0U);
}

void test_explicit_expiry_does_not_create_capture_timestamp_regression() {
    WirelessReassembler reassembler;
    const auto first = make_fragment(0U, true, Bytes{'a'}, 7U, std::nullopt, 100U);
    const auto id = observe(reassembler, 1U, first).reassembly_id;
    reassembler.expire(150U);
    const auto terminal = make_fragment(1U, false, Bytes{'b'}, 7U, std::nullopt, 120U);
    const auto complete = observe(reassembler, 2U, terminal);
    assert(complete.reassembly_id == id);
    assert(complete.status == InterpretationStatus::FragmentReassembled);
    const auto& result = reassembler.results().front();
    assert((result.payload == Bytes{'a', 'b'}));
    assert(result.first_timestamp_us == 100U && result.last_timestamp_us == 120U);
    assert(!result.trigger_packet_number && !result.trigger_fragment_number);

    // Only observed timestamps define capture-order regression: 110 < 120,
    // independently of the explicit expiry clock at 150.
    auto regressing = first;
    frame(regressing).retry = true;
    regressing.captured.timestamp_us = 110U;
    assert(observe(reassembler, 3U, regressing).status == InterpretationStatus::Incomplete);
    assert_no_derived_payload(reassembler.results().front());
    assert(reassembler.results().front().trigger_packet_number == 3U);
}

void test_new_arrivals_already_older_than_expiry_lifetime_are_not_buffered() {
    WirelessReassemblyLimits limits;
    limits.lifetime_us = 10U;
    WirelessReassembler stale(limits);
    stale.expire(150U);
    const auto rejected = observe(stale, 1U,
        make_fragment(0U, true, Bytes{'a'}, 7U, std::nullopt, 140U));
    assert(rejected.status == InterpretationStatus::Incomplete);
    assert(stale.buffered_bytes() == 0U && stale.buffered_fragments() == 0U);
    assert(stale.counters().completed == 0U);
    assert_no_derived_payload(stale.results().front());
    assert(stale.results().front().first_timestamp_us == 140U);
    assert(stale.results().front().trigger_packet_number == 1U);
    assert(stale.results().front().trigger_fragment_number == 0U);

    // A fresh queued arrival is accepted, but its deadline is capture-time
    // 145 + 10, not the already-advanced expiry watermark 150 + 10.
    WirelessReassembler queued(limits);
    queued.expire(150U);
    assert(observe(queued, 1U,
        make_fragment(0U, true, Bytes{'a'}, 7U, std::nullopt, 145U)).status ==
        InterpretationStatus::FragmentPending);
    queued.expire(154U);
    assert(queued.session_count() == 1U);
    queued.expire(155U);
    assert(queued.session_count() == 0U && queued.buffered_bytes() == 0U);
    assert_no_derived_payload(queued.results().front());
    assert(!queued.results().front().trigger_packet_number);
    assert(!queued.results().front().trigger_fragment_number);
}

void test_uint64_boundaries_and_reset() {
    const auto max = std::numeric_limits<std::uint64_t>::max();
    WirelessReassemblyLimits limits;
    limits.lifetime_us = max;
    limits.max_packet_age = max;
    limits.max_sessions = std::numeric_limits<std::size_t>::max();
    limits.max_fragments = std::numeric_limits<std::size_t>::max();
    limits.max_buffered_bytes = std::numeric_limits<std::size_t>::max();
    limits.max_result_bytes = std::numeric_limits<std::size_t>::max();
    WirelessReassembler reassembler(limits);
    static_cast<void>(observe(reassembler, max - 1U,
        make_fragment(0U, true, Bytes{'a'}, 4095U, std::nullopt, max - 1U)));
    assert(observe(reassembler, max,
        make_fragment(1U, false, Bytes{'b'}, 4095U, std::nullopt, max)).status ==
        InterpretationStatus::FragmentReassembled);
    reassembler.expire(max);
    assert(reassembler.session_count() == 1U);
    reassembler.clear();
    assert(reassembler.session_count() == 0U && reassembler.results().empty());
    assert(reassembler.buffered_bytes() == 0U && reassembler.buffered_fragments() == 0U);
    assert(reassembler.counters().completed == 0U && reassembler.counters().incomplete == 0U);
    assert(observe(reassembler, 0U, make_fragment(0U, true, Bytes{'a'})).reassembly_id == 1U);
}

void test_unusable_same_key_invalidates_incomplete_session() {
    for (unsigned scenario = 0U; scenario < 16U; ++scenario) {
        WirelessReassembler reassembler;
        static_cast<void>(observe(reassembler, 1U, make_fragment(0U, true, Bytes{'a'})));
        auto unusable = make_fragment(1U, true, Bytes{'b'});
        auto& wireless = *unusable.decoded.wireless;
        if (scenario == 0U) frame(unusable).protected_frame = true;
        else if (scenario == 1U) wireless.fcs_validation = wirescope::FcsValidation::ReportedBad;
        else if (scenario == 2U) wireless.body_complete = false;
        else if (scenario == 3U) frame(unusable).header_complete = false;
        else if (scenario == 4U) wireless.fcs_presence = wirescope::FcsPresence::Unknown;
        else if (scenario == 5U) wireless.body_end = unusable.captured.bytes.size() + 1U;
        else if (scenario == 6U) wireless.body_offset = wireless.body_end + 1U;
        else if (scenario == 7U) wireless.evidence_eligible = false;
        else if (scenario == 8U) {
            // Conflicting capture FCS declarations can leave all bytes present
            // while the decoder explicitly withholds body interpretation.
            frame(unusable).body_status = InterpretationStatus::Incomplete;
            wireless.interpretation_reason = "contradictory FCS metadata";
        } else if (scenario == 9U) {
            frame(unusable).body_status = InterpretationStatus::Unsupported;
            wireless.interpretation_reason = "unsupported FCS length";
        } else if (scenario == 10U) wireless.body_offset.reset();
        else if (scenario == 11U) wireless.frame_offset = *wireless.body_offset + 1U;
        else if (scenario == 12U) ++frame(unusable).payload_offset;
        else if (scenario == 13U) frame(unusable).header_length = *wireless.body_offset + 1U;
        else if (scenario == 14U) wireless.body_end = *wireless.body_offset;
        else frame(unusable).status = wirescope::Ieee80211ParseStatus::Truncated;
        const auto rejected = observe(reassembler, 2U, unusable);
        assert(rejected.status != InterpretationStatus::FragmentPending);
        assert(rejected.status != InterpretationStatus::FragmentReassembled);
        assert(reassembler.buffered_bytes() == 0U);
        static_cast<void>(observe(reassembler, 3U, make_fragment(1U, true, Bytes{'b'})));
        static_cast<void>(observe(reassembler, 4U, make_fragment(2U, false, Bytes{'c'})));
        assert(reassembler.counters().completed == 0U);
        assert_no_derived_payload(reassembler.results().front());
        assert(reassembler.results().front().trigger_packet_number == 2U);
        assert(reassembler.results().front().trigger_fragment_number == 1U);
    }
}

void test_unsupported_layouts_never_assemble() {
    for (unsigned scenario = 0U; scenario < 10U; ++scenario) {
        WirelessReassembler reassembler;
        auto input = make_fragment(0U, true, Bytes{'a'}, 7U, 1U);
        if (scenario == 0U) frame(input).amsdu_present = true;
        else if (scenario == 1U) frame(input).mesh_control_present = true;
        else if (scenario == 2U) frame(input).order = true;
        else if (scenario == 3U) frame(input).address4 = wirescope::MacAddress{};
        else if (scenario == 4U) frame(input).to_ds = frame(input).from_ds = true;
        else if (scenario == 5U) frame(input).receiver->front() = 0xffU;
        else if (scenario == 6U) frame(input).transmitter->front() = 0x01U;
        else if (scenario == 7U) frame(input).address3->front() = 0xffU;
        else if (scenario == 8U) frame(input).subtype = 12U; // QoS Null, not Data.
        else frame(input).type = wirescope::Ieee80211FrameType::Management;
        assert(observe(reassembler, 1U, input).status == InterpretationStatus::Unsupported);
        assert(reassembler.buffered_bytes() == 0U && reassembler.buffered_fragments() == 0U);
        assert(reassembler.counters().completed == 0U);
        for (const auto& result : reassembler.results()) assert_no_derived_payload(result);
    }
}

void test_known_fcs_and_absolute_body_offsets() {
    WirelessReassembler reassembler;
    auto first = make_fragment(0U, true, Bytes{'a'}, 7U, 3U);
    auto last = make_fragment(1U, false, Bytes{'b'}, 7U, 3U);
    for (auto* input : {&first, &last}) {
        auto& wireless = *input->decoded.wireless;
        // A QoS header padded from 26 to 28 bytes, behind an 8-byte
        // Radiotap prefix, with four FCS bytes after (not in) the body.
        input->captured.bytes.insert(input->captured.bytes.begin() + 26, 2U, 0x99U);
        input->captured.bytes.insert(input->captured.bytes.begin(), 8U, 0U);
        input->captured.bytes.insert(input->captured.bytes.end(), 4U, 0xeeU);
        input->captured.wire_length = static_cast<std::uint32_t>(input->captured.bytes.size());
        wireless.frame_offset = 8U;
        wireless.body_offset = 36U;
        wireless.body_end = input->captured.bytes.size() - 4U;
        wireless.fcs_presence = wirescope::FcsPresence::Present;
        wireless.captured_fcs_bytes = 4U;
        wireless.data_padding = true;
        frame(*input).payload_offset = 28U;
    }
    static_cast<void>(observe(reassembler, 1U, first));
    assert(observe(reassembler, 2U, last).status == InterpretationStatus::FragmentReassembled);
    assert((reassembler.results().front().payload == Bytes{'a', 'b'}));
}

void test_unfragmented_and_unidentified_frames() {
    WirelessReassembler reassembler;
    const auto unfragmented = make_fragment(0U, false, Bytes{'a'});
    assert(!reassembler.observe(1U, unfragmented.captured, unfragmented.decoded));
    auto missing_identity = make_fragment(0U, true, Bytes{'a'});
    frame(missing_identity).sequence_number.reset();
    assert(observe(reassembler, 2U, missing_identity).reassembly_id == 0U);
    assert(reassembler.session_count() == 0U);
    auto missing_qos = make_fragment(0U, true, Bytes{'a'}, 7U, 1U);
    frame(missing_qos).qos_tid.reset();
    assert(observe(reassembler, 3U, missing_qos).reassembly_id == 0U);
    assert(reassembler.session_count() == 0U);
}

} // namespace

int main() {
    test_ordered_completion_and_derived_decode();
    test_original_frames_remain_wireless_only();
    test_reordered_fragments_and_orphans();
    test_retry_duplicates_pending_and_completed();
    test_conflicting_and_nonretry_duplicates_quarantine();
    test_late_conflict_invalidates_prior_derived_result();
    test_missing_fragments_expire_and_finish();
    test_full_key_isolation();
    test_collision_sensitive_invariants();
    test_terminal_conflicts_and_fragment_number_boundary();
    test_changed_more_flag_and_unfragmented_sequence_reuse();
    test_resource_caps_and_quarantine_admission();
    test_untracked_identity_admission_requires_a_quiet_recovery_window();
    test_admission_quarantine_preserves_tracked_identities();
    test_frozen_timestamp_admission_quarantine_and_packet_age_recovery();
    test_repeated_admission_drops_at_uint64_boundaries_and_clear();
    test_msdu_size_hard_limit_and_zero_limits();
    test_result_history_independent_of_terminal_identities();
    test_fixed_lifetime_retry_and_sequence_reuse();
    test_timestamp_regression_and_fixed_packet_age();
    test_explicit_expiry_does_not_create_capture_timestamp_regression();
    test_new_arrivals_already_older_than_expiry_lifetime_are_not_buffered();
    test_uint64_boundaries_and_reset();
    test_unusable_same_key_invalidates_incomplete_session();
    test_unsupported_layouts_never_assemble();
    test_known_fcs_and_absolute_body_offsets();
    test_unfragmented_and_unidentified_frames();
    std::cout << "Wireless reassembly tests passed\n";
}
