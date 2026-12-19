#ifndef ARROW_CDATA_GUARD_DIAGNOSTICS_HPP
#define ARROW_CDATA_GUARD_DIAGNOSTICS_HPP

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace arrow_cdata_guard {

enum class Severity {
    Error,
    Warning,
    Note,
};

struct RuleInfo {
    std::string_view id;
    std::string_view name;
    Severity default_severity;
    std::string_view short_description;
    std::string_view help;
};

struct Finding {
    std::string rule_id;
    Severity severity = Severity::Error;
    std::string location;
    std::string message;
};

struct ValidationOptions {
    std::size_t alignment = 8;
    std::size_t max_depth = 64;
    bool strict = false;
};

[[nodiscard]] const std::vector<RuleInfo>& rule_catalog();
[[nodiscard]] const RuleInfo* find_rule(std::string_view rule_id);
[[nodiscard]] std::string_view severity_to_string(Severity severity) noexcept;
[[nodiscard]] std::string_view severity_to_sarif_level(Severity severity) noexcept;

void add_finding(std::vector<Finding>& findings,
                 std::string_view rule_id,
                 std::string location,
                 std::string message);

void add_finding(std::vector<Finding>& findings,
                 std::string_view rule_id,
                 Severity severity,
                 std::string location,
                 std::string message);

struct FindingCounts {
    std::size_t errors = 0;
    std::size_t warnings = 0;
    std::size_t notes = 0;
    [[nodiscard]] std::size_t total() const noexcept { return errors + warnings + notes; }
};

[[nodiscard]] FindingCounts count_findings(const std::vector<Finding>& findings) noexcept;

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_DIAGNOSTICS_HPP
