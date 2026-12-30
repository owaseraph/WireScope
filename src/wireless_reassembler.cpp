#include "wirescope/wireless_reassembler.hpp"

#include <algorithm>
#include <limits>
#include <span>
#include <utility>

namespace wirescope {
namespace {

void increment(std::uint64_t& value) noexcept {
    if (value != std::numeric_limits<std::uint64_t>::max()) ++value;
}

[[nodiscard]] bool group_address(const MacAddress& address) noexcept {
    return (address.front() & 0x01U) != 0U;
}

void add_size(std::size_t& total, std::size_t value) noexcept {
    total = value > std::numeric_limits<std::size_t>::max() - total
        ? std::numeric_limits<std::size_t>::max() : total + value;
}

// Count owned result data, not allocator bookkeeping. Count limits additionally
// bound container nodes and the fixed metadata in each retained identity.
[[nodiscard]] std::size_t result_size(const WirelessReassemblyResult& result) noexcept {
    std::size_t bytes = sizeof(WirelessReassemblyResult);
    add_size(bytes, result.reason.size());
    add_size(bytes, result.packet_numbers.capacity() * sizeof(std::uint64_t));
    add_size(bytes, result.fragment_numbers.capacity());
    add_size(bytes, result.missing_fragments.capacity());
    add_size(bytes, result.payload.capacity());
    if (result.decoded) {
        const auto& decoded = *result.decoded;
        add_size(bytes, decoded.source_mac.size());
        add_size(bytes, decoded.destination_mac.size());
        add_size(bytes, decoded.parse_error.size());
        add_size(bytes, decoded.vlan_tags.capacity() * sizeof(VlanTag));
        if (decoded.ipv4) {
            add_size(bytes, decoded.ipv4->source_address.size());
            add_size(bytes, decoded.ipv4->destination_address.size());
        }
        if (decoded.ipv6) {
            add_size(bytes, decoded.ipv6->source_address.size());
            add_size(bytes, decoded.ipv6->destination_address.size());
            add_size(bytes, decoded.ipv6->extension_headers.capacity() * sizeof(Ipv6ExtensionInfo));
        }
    }
    return bytes;
}

} // namespace

WirelessReassembler::WirelessReassembler(WirelessReassemblyLimits limits)
    : limits_(limits) {
    // This implementation deliberately supports ordinary MSDUs, not aggregates
    // or the different fragmentation mechanisms in newer PHY amendments.
    limits_.max_msdu_bytes = std::min(limits_.max_msdu_bytes, std::size_t{2304U});
}

void WirelessReassembler::release(Session& session) {
    if (session.buffers_released) return;
    for (auto& fragment : session.fragments) {
        if (!fragment) continue;
        buffered_bytes_ -= fragment->bytes.size();
        --buffered_fragments_;
        // Preserve bounded packet-ID/slot metadata for an incomplete result,
        // while actually freeing payload capacity in a quarantined identity.
        std::vector<std::uint8_t>{}.swap(fragment->bytes);
    }
    session.bytes = 0U;
    session.buffers_released = true;
}

void WirelessReassembler::publish(const Key& key, const Session& session,
                                  InterpretationStatus status,
                                  const std::string& reason) {
    // A late conflict replaces, rather than coexists with, the earlier derived
    // result. Never leave a usable payload attached to an invalidated identity.
    const auto previous = std::find_if(results_.begin(), results_.end(),
        [&session](const auto& result) { return result.id == session.id; });
    if (previous != results_.end()) {
        result_bytes_ -= result_size(*previous);
        results_.erase(previous);
    }
    if (limits_.max_results == 0U || limits_.max_result_bytes == 0U) {
        increment(counters_.results_evicted);
        return;
    }

    WirelessReassemblyResult result;
    result.id = session.id;
    result.status = status;
    result.reason = reason;
    result.first_timestamp_us = session.first_timestamp;
    result.last_timestamp_us = session.last_timestamp;
    result.transmitter = key.transmitter;
    result.receiver = key.receiver;
    result.sequence_number = key.sequence;
    result.qos_tid = key.tid;
    result.trigger_packet_number = session.trigger_packet_number;
    result.trigger_fragment_number = session.trigger_fragment_number;
    const std::size_t last = session.terminal_fragment
        ? static_cast<std::size_t>(*session.terminal_fragment) : 15U;
    for (std::size_t index = 0U; index < session.fragments.size(); ++index) {
        if (session.fragments[index]) {
            result.packet_numbers.push_back(session.fragments[index]->packet_number);
            result.fragment_numbers.push_back(static_cast<std::uint8_t>(index));
        } else if (index <= last) {
            result.missing_fragments.push_back(static_cast<std::uint8_t>(index));
        }
    }
    if (!session.terminal_fragment) result.reason += "; last fragment unknown";
    if (status == InterpretationStatus::FragmentReassembled) {
        result.payload.reserve(session.bytes);
        for (std::size_t index = 0U; index <= last; ++index) {
            const auto& bytes = session.fragments[index]->bytes;
            result.payload.insert(result.payload.end(), bytes.begin(), bytes.end());
        }
        result.decoded = decode_wireless_msdu(result.payload);
    }

    const std::size_t bytes = result_size(result);
    if (bytes > limits_.max_result_bytes) {
        increment(counters_.results_evicted);
        return;
    }
    while (!results_.empty() &&
           (results_.size() >= limits_.max_results ||
            bytes > limits_.max_result_bytes - result_bytes_)) {
        result_bytes_ -= result_size(results_.front());
        results_.pop_front();
        increment(counters_.results_evicted);
    }
    results_.push_back(std::move(result));
    result_bytes_ += bytes;
}

void WirelessReassembler::terminate(const Key& key, Session& session,
                                    InterpretationStatus status,
                                    const std::string& reason) {
    session.status = status;
    session.reason = reason;
    increment(counters_.incomplete);
    publish(key, session, status, reason);
    release(session);
}

void WirelessReassembler::quarantine(const Key& key, Session& session,
                                     const std::string& reason) {
    increment(counters_.ambiguous);
    terminate(key, session, InterpretationStatus::Malformed, reason);
}

std::optional<WirelessFragmentObservation> WirelessReassembler::observe(
    std::uint64_t packet_number, const CapturedPacket& captured,
    const PacketSummary& decoded) {
    // Explicit expiry can advance beyond a queued packet's capture timestamp.
    // Detect actual capture-order regression independently from that clock.
    const bool timestamp_regressed = captured.timestamp_us < last_observed_timestamp_us_;
    last_observed_timestamp_us_ = std::max(last_observed_timestamp_us_, captured.timestamp_us);
    const bool packet_number_regressed = packet_number < packet_clock_;
    packet_clock_ = std::max(packet_clock_, packet_number);
    expire(captured.timestamp_us);
    if (!decoded.wireless || !decoded.wireless->ieee80211) return std::nullopt;
    const auto& wireless = *decoded.wireless;
    const auto& frame = *wireless.ieee80211;
    const bool fragmented = frame.more_fragments ||
        (frame.fragment_number && *frame.fragment_number != 0U);
    if (frame.type != Ieee80211FrameType::Data) {
        if (!fragmented) return std::nullopt;
        return WirelessFragmentObservation{0U, InterpretationStatus::Unsupported,
            "only plaintext Data MSDU fragmentation is supported"};
    }

    const bool qos = (frame.subtype & 0x08U) != 0U;
    // These fields can still be trustworthy when a later header/body field is
    // truncated. In that case invalidate an existing chain, not its identity.
    if (!frame.transmitter || !frame.receiver || !frame.sequence_number ||
        !frame.fragment_number || *frame.sequence_number > 4095U ||
        *frame.fragment_number > 15U ||
        (qos && (!frame.qos_tid || *frame.qos_tid > 15U))) {
        if (!fragmented) return std::nullopt;
        return WirelessFragmentObservation{0U, InterpretationStatus::Incomplete,
            "fragment identity unavailable or invalid"};
    }
    const Key key{*frame.transmitter, *frame.receiver, *frame.sequence_number,
                  qos ? frame.qos_tid : std::nullopt};
    auto found = sessions_.find(key);
    if (!fragmented && found == sessions_.end()) return std::nullopt;

    if (found == sessions_.end()) {
        if (admission_quarantined_ || sessions_.size() >= limits_.max_sessions ||
            next_id_ == std::numeric_limits<std::uint64_t>::max()) {
            // No per-identity slot is available to remember this evidence.
            // Forgetting it and admitting a later fragment after a slot frees
            // could splice different generations. One global quiet-window
            // barrier covers every untracked identity with constant metadata.
            // Every further untracked arrival renews the barrier: otherwise a
            // fragment rejected just before recovery could recreate that gap.
            const bool recovering = admission_quarantined_;
            admission_quarantined_ = true;
            last_untracked_timestamp_us_ = clock_us_;
            last_untracked_packet_number_ = packet_clock_;
            increment(counters_.resource_rejected);
            return WirelessFragmentObservation{0U, InterpretationStatus::Incomplete,
                recovering
                    ? "new reassembly identities quarantined after untracked fragments; quiet time/packet-age window restarted"
                    : "reassembly identity limit reached; new identities quarantined until a quiet time/packet-age window"};
        }
        Session session;
        session.id = next_id_++;
        session.first_timestamp = captured.timestamp_us;
        session.first_packet_number = packet_clock_;
        session.last_timestamp = captured.timestamp_us;
        if (frame.address3) session.address3 = *frame.address3;
        session.to_ds = frame.to_ds;
        session.from_ds = frame.from_ds;
        session.subtype = frame.subtype;
        found = sessions_.emplace(key, std::move(session)).first;
    }
    auto& session = found->second;
    if (session.status != InterpretationStatus::FragmentPending &&
        session.status != InterpretationStatus::FragmentReassembled) {
        return WirelessFragmentObservation{session.id, session.status, session.reason};
    }
    session.last_timestamp = std::max(session.last_timestamp, captured.timestamp_us);
    const auto reject = [&](InterpretationStatus observation_status,
                            const std::string& reason) {
        session.trigger_packet_number = packet_number;
        session.trigger_fragment_number = frame.fragment_number;
        terminate(key, session, InterpretationStatus::Incomplete, reason);
        return std::optional<WirelessFragmentObservation>{
            WirelessFragmentObservation{session.id, observation_status, reason}};
    };
    const auto ambiguous = [&](const std::string& reason) {
        session.trigger_packet_number = packet_number;
        session.trigger_fragment_number = frame.fragment_number;
        quarantine(key, session, reason);
        return std::optional<WirelessFragmentObservation>{
            WirelessFragmentObservation{session.id, session.status, session.reason}};
    };

    if (timestamp_regressed || packet_number_regressed) {
        return reject(InterpretationStatus::Incomplete,
            "capture timestamp or packet ID regressed behind the reassembly watermark");
    }
    if (limits_.lifetime_us == 0U || limits_.max_packet_age == 0U) {
        return reject(InterpretationStatus::Incomplete,
            "reassembly time/packet lifetime is zero; buffering disabled");
    }
    if (clock_us_ - captured.timestamp_us >= limits_.lifetime_us) {
        return reject(InterpretationStatus::Incomplete,
            "fragment capture timestamp already exceeds the fixed receive lifetime");
    }
    if (frame.address3 && (*frame.address3 != session.address3 ||
        frame.to_ds != session.to_ds || frame.from_ds != session.from_ds ||
        frame.subtype != session.subtype)) {
        return ambiguous("ambiguous fragment address3, DS flags or subtype collision");
    }
    if (frame.protected_frame) {
        return reject(InterpretationStatus::Protected,
            "protected fragment excluded; plaintext identity quarantined");
    }
    if (wireless.fcs_validation == FcsValidation::ReportedBad) {
        return reject(InterpretationStatus::Malformed,
            "bad-FCS fragment excluded; identity quarantined");
    }
    if (wireless.fcs_presence == FcsPresence::Unknown) {
        return reject(InterpretationStatus::MetadataUnavailable,
            "fragment FCS presence unknown; concatenation is unsafe");
    }
    if ((frame.subtype != 0U && frame.subtype != 8U) ||
        frame.address4 || (frame.to_ds && frame.from_ds) || frame.order ||
        frame.amsdu_present || frame.mesh_control_present ||
        !frame.address3 || group_address(key.transmitter) ||
        group_address(key.receiver) || group_address(*frame.address3)) {
        return reject(InterpretationStatus::Unsupported,
            "fragment layout unsupported: require unicast three-address Data/QoS Data without HT, mesh or A-MSDU");
    }
    if (!wireless.evidence_eligible ||
        (fragmented && frame.body_status != InterpretationStatus::FragmentPending) ||
        frame.status != Ieee80211ParseStatus::Ok || !frame.header_complete ||
        !wireless.body_complete || !wireless.body_offset ||
        wireless.frame_offset > *wireless.body_offset ||
        *wireless.body_offset > wireless.body_end ||
        wireless.body_end > captured.bytes.size() ||
        frame.header_length > *wireless.body_offset - wireless.frame_offset ||
        frame.payload_offset != *wireless.body_offset - wireless.frame_offset) {
        return reject(InterpretationStatus::Incomplete,
            "fragment metadata/header/body ineligible or captured body offsets invalid");
    }
    const auto body = std::span<const std::uint8_t>(captured.bytes).subspan(
        *wireless.body_offset, wireless.body_end - *wireless.body_offset);
    if (body.empty()) {
        return reject(InterpretationStatus::Malformed, "empty fragment body unsupported");
    }

    const std::uint8_t number = *frame.fragment_number;
    if (number == 15U && frame.more_fragments) {
        return ambiguous("fragment 15 cannot advertise a subsequent fragment");
    }
    if (session.terminal_fragment && number > *session.terminal_fragment) {
        return ambiguous("fragment number exceeds the observed terminal fragment");
    }
    if (!frame.more_fragments) {
        if (session.terminal_fragment && number != *session.terminal_fragment) {
            return ambiguous("conflicting terminal fragment numbers");
        }
        for (std::size_t index = static_cast<std::size_t>(number) + 1U;
             index < session.fragments.size(); ++index) {
            if (session.fragments[index]) {
                return ambiguous("terminal fragment precedes an already observed fragment");
            }
        }
    }
    auto& slot = session.fragments[number];
    if (slot) {
        const bool identical = slot->more == frame.more_fragments &&
            slot->bytes.size() == body.size() &&
            std::equal(slot->bytes.begin(), slot->bytes.end(), body.begin());
        if (!identical || !frame.retry) {
            return ambiguous(identical
                ? "repeated fragment without Retry is an ambiguous sequence reuse"
                : "conflicting bytes or More Fragments flag for the same fragment");
        }
        increment(counters_.duplicates);
        return WirelessFragmentObservation{session.id, session.status,
            "identical retry fragment; payload not duplicated"};
    }
    if (!frame.more_fragments) session.terminal_fragment = number;

    if (body.size() > limits_.max_msdu_bytes ||
        session.bytes > limits_.max_msdu_bytes - body.size() ||
        buffered_fragments_ >= limits_.max_fragments ||
        body.size() > limits_.max_buffered_bytes ||
        buffered_bytes_ > limits_.max_buffered_bytes - body.size()) {
        increment(counters_.resource_rejected);
        return reject(InterpretationStatus::Incomplete,
            "reassembly fragment/byte/MSDU limit reached; identity quarantined");
    }
    Fragment fragment;
    fragment.bytes.assign(body.begin(), body.end());
    fragment.packet_number = packet_number;
    fragment.more = frame.more_fragments;
    slot = std::move(fragment);
    session.bytes += body.size();
    buffered_bytes_ += body.size();
    ++buffered_fragments_;

    bool complete = session.terminal_fragment.has_value();
    if (complete) {
        for (std::size_t index = 0U; index <= *session.terminal_fragment; ++index) {
            if (!session.fragments[index]) {
                complete = false;
                break;
            }
        }
    }
    if (complete) {
        session.status = InterpretationStatus::FragmentReassembled;
        session.reason = "complete plaintext MSDU; derived bytes are not an original captured packet";
        increment(counters_.completed);
        publish(key, session, session.status, session.reason);
    }
    return WirelessFragmentObservation{session.id, session.status,
        complete ? session.reason : "waiting for the remaining MSDU fragments"};
}

void WirelessReassembler::expire(std::uint64_t now_us) {
    clock_us_ = std::max(clock_us_, now_us);
    // Subtract monotonic watermarks rather than adding a deadline, including
    // at UINT64_MAX. Only a quiet window permits new identity admission again.
    if (admission_quarantined_ &&
        (clock_us_ - last_untracked_timestamp_us_ >= limits_.lifetime_us ||
         packet_clock_ - last_untracked_packet_number_ >= limits_.max_packet_age)) {
        admission_quarantined_ = false;
    }
    for (auto current = sessions_.begin(); current != sessions_.end();) {
        auto& session = current->second;
        // Subtraction avoids overflow at UINT64_MAX and uses fixed age, not an
        // idle timeout. Retries and extra fragments never extend this lifetime.
        if (clock_us_ - session.first_timestamp < limits_.lifetime_us &&
            packet_clock_ - session.first_packet_number < limits_.max_packet_age) {
            ++current;
            continue;
        }
        if (session.status == InterpretationStatus::FragmentPending) {
            terminate(current->first, session, InterpretationStatus::Incomplete,
                "fragment assembly expired by fixed time/packet age before all fragments were observed");
        }
        release(session);
        current = sessions_.erase(current);
    }
}

void WirelessReassembler::finish() {
    for (auto& [key, session] : sessions_) {
        if (session.status == InterpretationStatus::FragmentPending) {
            terminate(key, session, InterpretationStatus::Incomplete,
                "capture ended before all fragments were observed");
        }
    }
}

void WirelessReassembler::clear() {
    sessions_.clear();
    results_.clear();
    counters_ = WirelessReassemblyCounters{};
    buffered_bytes_ = 0U;
    buffered_fragments_ = 0U;
    result_bytes_ = 0U;
    next_id_ = 1U;
    clock_us_ = 0U;
    last_observed_timestamp_us_ = 0U;
    packet_clock_ = 0U;
    admission_quarantined_ = false;
    last_untracked_timestamp_us_ = 0U;
    last_untracked_packet_number_ = 0U;
}

const std::deque<WirelessReassemblyResult>& WirelessReassembler::results() const noexcept {
    return results_;
}

const WirelessReassemblyCounters& WirelessReassembler::counters() const noexcept {
    return counters_;
}

std::size_t WirelessReassembler::buffered_bytes() const noexcept {
    return buffered_bytes_;
}

std::size_t WirelessReassembler::buffered_fragments() const noexcept {
    return buffered_fragments_;
}

std::size_t WirelessReassembler::session_count() const noexcept {
    return sessions_.size();
}

} // namespace wirescope
