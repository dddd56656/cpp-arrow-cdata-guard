#include "arrow_cdata_guard/diagnostics.hpp"

#include <utility>

namespace arrow_cdata_guard {

const std::vector<RuleInfo>& rule_catalog() {
    static const std::vector<RuleInfo> kRules = {
        {
            "ACG001",
            "released-or-null-release",
            Severity::Error,
            "ArrowSchema or ArrowArray is released or uninitialized (release == nullptr).",
            "Ensure the producer sets a valid release callback before handing the structure to a consumer, and do not read or re-release structures with release == nullptr.",
        },
        {
            "ACG002",
            "invalid-or-unsupported-format",
            Severity::Error,
            "ArrowSchema format string is malformed or uses an unsupported format code.",
            "Use a valid Apache Arrow C Data Interface format string supported by this validator build.",
        },
        {
            "ACG003",
            "child-buffer-count-mismatch",
            Severity::Error,
            "Schema flags, dictionary pairing, child count, child pointers, or array n_buffers/buffers violate Arrow C ABI invariants.",
            "Verify flags use only defined ARROW_FLAG_* bits, children and buffers pointers are non-null and unique when required, and counts match the format specification.",
        },
        {
            "ACG004",
            "negative-or-overflow-extent",
            Severity::Error,
            "Array length/offset is negative, offset + length overflows, element byte multiplication overflows, or nested child lengths are insufficient.",
            "Use non-negative int64_t lengths and offsets, check arithmetic for overflow, and ensure child arrays cover the required parent span.",
        },
        {
            "ACG005",
            "buffer-truncation-or-oob-offsets",
            Severity::Error,
            "Buffer byte size is truncated, required buffer is null, or variable-length offsets are negative, non-monotonic, or exceed the data buffer.",
            "Allocate buffers to cover the full offset + length span and validate offset monotonicity and upper bounds before zero-copy consumption.",
        },
        {
            "ACG006",
            "misaligned-buffer-address",
            Severity::Warning,
            "Non-null buffer pointer/address is not aligned to the configured boundary.",
            "Align Arrow data buffers to at least 8 bytes (64 bytes recommended for SIMD portability and zero-copy interop).",
        },
        {
            "ACG007",
            "validity-bitmap-null-count-mismatch",
            Severity::Error,
            "Declared null_count is out of range, requires a missing validity bitmap, or disagrees with the validity bitmap popcount.",
            "Recompute null_count from the validity bitmap over [offset, offset + length) or set null_count to -1 when unknown.",
        },
        {
            "ACG008",
            "malformed-metadata-wire-format",
            Severity::Error,
            "ArrowSchema binary metadata violates length-prefixed int32 wire encoding bounds.",
            "Encode metadata as int32 pair_count followed by (int32 key_len, key, int32 val_len, val) pairs with exact byte length and no trailing bytes.",
        },
        {
            "ACG009",
            "schema-cycle-or-depth-limit",
            Severity::Error,
            "Cyclic pointer graph or recursion depth exceeding the configured limit.",
            "Ensure ArrowSchema and ArrowArray children/dictionary graphs are strictly acyclic trees within the safe recursion bound.",
        },
        {
            "ACG010",
            "lifecycle-contract-violation",
            Severity::Error,
            "Lifecycle audit detected double-release, leaked structure, skipped child release, or corrupted release/private_data contract.",
            "Invoke each imported structure's release callback exactly once without altering private_data or clearing release prior to invocation.",
        },
    };
    return kRules;
}

const RuleInfo* find_rule(std::string_view rule_id) {
    for (const auto& rule : rule_catalog()) {
        if (rule.id == rule_id) {
            return &rule;
        }
    }
    return nullptr;
}

std::string_view severity_to_string(Severity severity) noexcept {
    switch (severity) {
        case Severity::Error:
            return "error";
        case Severity::Warning:
            return "warning";
        case Severity::Note:
            return "note";
    }
    return "error";
}

std::string_view severity_to_sarif_level(Severity severity) noexcept {
    switch (severity) {
        case Severity::Error:
            return "error";
        case Severity::Warning:
            return "warning";
        case Severity::Note:
            return "note";
    }
    return "error";
}

void add_finding(std::vector<Finding>& findings,
                 std::string_view rule_id,
                 std::string location,
                 std::string message) {
    const RuleInfo* info = find_rule(rule_id);
    Severity sev = info != nullptr ? info->default_severity : Severity::Error;
    add_finding(findings, rule_id, sev, std::move(location), std::move(message));
}

void add_finding(std::vector<Finding>& findings,
                 std::string_view rule_id,
                 Severity severity,
                 std::string location,
                 std::string message) {
    findings.push_back(Finding{
        std::string(rule_id),
        severity,
        std::move(location),
        std::move(message),
    });
}

FindingCounts count_findings(const std::vector<Finding>& findings) noexcept {
    FindingCounts counts;
    for (const auto& f : findings) {
        switch (f.severity) {
            case Severity::Error:
                ++counts.errors;
                break;
            case Severity::Warning:
                ++counts.warnings;
                break;
            case Severity::Note:
                ++counts.notes;
                break;
        }
    }
    return counts;
}

} // namespace arrow_cdata_guard
