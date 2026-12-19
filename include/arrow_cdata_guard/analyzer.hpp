#ifndef ARROW_CDATA_GUARD_ANALYZER_HPP
#define ARROW_CDATA_GUARD_ANALYZER_HPP

#include "arrow_cdata_guard/abi.hpp"
#include "arrow_cdata_guard/diagnostics.hpp"
#include "arrow_cdata_guard/lifecycle_guard.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace arrow_cdata_guard {

inline constexpr std::string_view kToolName = "arrow-cdata-guard";
inline constexpr std::string_view kToolVersion = "0.1.0";
inline constexpr std::string_view kSarifSchemaUrl =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

struct ManifestLoadResult {
    bool ok = false;
    Manifest manifest;
    std::string error;
};

struct DemoScenarioResult {
    std::string name;
    std::string description;
    FindingCounts counts;
    std::vector<Finding> findings;
    LifecycleReport lifecycle;
    bool has_lifecycle = false;
};

[[nodiscard]] ManifestLoadResult load_manifest_from_json(std::string_view json_text,
                                                         std::size_t max_depth = kDefaultMaxDepth);
[[nodiscard]] ManifestLoadResult load_manifest_from_file(const std::string& path,
                                                         std::size_t max_depth = kDefaultMaxDepth);

[[nodiscard]] std::vector<Finding> verify_manifest(const Manifest& manifest,
                                                   const ValidationOptions& options = {});

[[nodiscard]] std::vector<DemoScenarioResult> run_demo_scenarios(const ValidationOptions& options = {});

[[nodiscard]] std::string format_findings_text(std::string_view target,
                                               const std::vector<Finding>& findings);
[[nodiscard]] std::string format_findings_json(std::string_view target,
                                               const std::vector<Finding>& findings,
                                               const ValidationOptions& options);
[[nodiscard]] std::string format_findings_sarif(std::string_view target,
                                                const std::vector<Finding>& findings);

[[nodiscard]] std::string format_rules_text();
[[nodiscard]] std::string format_rules_json();

[[nodiscard]] std::string format_demo_text(const std::vector<DemoScenarioResult>& results);
[[nodiscard]] std::string format_demo_json(const std::vector<DemoScenarioResult>& results);

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_ANALYZER_HPP
