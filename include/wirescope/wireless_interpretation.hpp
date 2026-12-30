#pragma once

namespace wirescope {

// Interpretation is separate from structural parser success and capture bytes.
// "Fully" means the supported interpretation, not complete protocol coverage
// or authenticated evidence.
enum class InterpretationStatus {
    FullyInterpreted,
    PartiallyInterpreted,
    Protected,
    FragmentPending,
    FragmentReassembled,
    Incomplete,
    Malformed,
    Unsupported,
    MetadataUnavailable,
};

[[nodiscard]] constexpr const char* interpretation_status_name(InterpretationStatus status) noexcept {
    switch (status) {
    case InterpretationStatus::FullyInterpreted: return "fully_interpreted";
    case InterpretationStatus::PartiallyInterpreted: return "partially_interpreted";
    case InterpretationStatus::Protected: return "protected";
    case InterpretationStatus::FragmentPending: return "fragment_pending";
    case InterpretationStatus::FragmentReassembled: return "fragment_reassembled";
    case InterpretationStatus::Incomplete: return "incomplete";
    case InterpretationStatus::Malformed: return "malformed";
    case InterpretationStatus::Unsupported: return "unsupported";
    case InterpretationStatus::MetadataUnavailable: return "metadata_unavailable";
    }
    return "unsupported";
}

enum class FcsPresence { Unknown, Absent, Present };
enum class FcsValidation { Unavailable, NotChecked, ReportedBad };

[[nodiscard]] constexpr const char* fcs_presence_name(FcsPresence presence) noexcept {
    switch (presence) {
    case FcsPresence::Unknown: return "unknown";
    case FcsPresence::Absent: return "absent";
    case FcsPresence::Present: return "present";
    }
    return "unknown";
}

[[nodiscard]] constexpr const char* fcs_validation_name(FcsValidation validation) noexcept {
    switch (validation) {
    case FcsValidation::Unavailable: return "unavailable";
    case FcsValidation::NotChecked: return "not_checked";
    case FcsValidation::ReportedBad: return "reported_bad";
    }
    return "unavailable";
}

} // namespace wirescope
