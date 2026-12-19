#ifndef ARROW_CDATA_GUARD_LIFECYCLE_GUARD_HPP
#define ARROW_CDATA_GUARD_LIFECYCLE_GUARD_HPP

#include "arrow_cdata_guard/abi.hpp"
#include "arrow_cdata_guard/diagnostics.hpp"

#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace arrow_cdata_guard {

struct TrackedNode {
    std::string label;
    void* original_release = nullptr;
    void* original_private_data = nullptr;
    std::size_t release_calls = 0;
    bool is_schema = false;
    bool finalized = false;
    bool contract_violated = false;
    void* schema_or_array_ptr = nullptr;
};

struct LifecycleReport {
    std::size_t tracked_nodes = 0;
    std::size_t released_nodes = 0;
    std::size_t live_nodes = 0;
    std::size_t double_release_count = 0;
    std::size_t contract_violations = 0;
    std::vector<std::string> leaked_labels;
};

class LifecycleGuard {
public:
    LifecycleGuard() = default;
    ~LifecycleGuard();

    LifecycleGuard(const LifecycleGuard&) = delete;
    LifecycleGuard& operator=(const LifecycleGuard&) = delete;
    LifecycleGuard(LifecycleGuard&&) = delete;
    LifecycleGuard& operator=(LifecycleGuard&&) = delete;

    // Wraps a producer-populated ArrowSchema (and its children/dictionary recursively)
    // with instrumented release trampolines. Returns false if schema is null, already
    // released, cyclic, or exceeds max_depth.
    bool wrap_schema(ArrowSchema* schema,
                     std::string label,
                     std::vector<Finding>& findings,
                     std::size_t max_depth = kDefaultMaxDepth);

    // Wraps a producer-populated ArrowArray (and its children/dictionary recursively)
    // with instrumented release trampolines. Returns false if array is null, already
    // released, cyclic, or exceeds max_depth.
    bool wrap_array(ArrowArray* array,
                    std::string label,
                    std::vector<Finding>& findings,
                    std::size_t max_depth = kDefaultMaxDepth);

    // Audits final state: flags leaked (un-released) nodes, double-release attempts,
    // and dropped/corrupted release or private_data fields.
    LifecycleReport finalize(std::vector<Finding>& findings);

    [[nodiscard]] std::size_t tracked_count() const noexcept { return nodes_.size(); }
    [[nodiscard]] std::size_t live_count() const noexcept;
    [[nodiscard]] std::size_t released_count() const noexcept;

private:
    struct SchemaSlot {
        LifecycleGuard* guard = nullptr;
        std::size_t index = 0;
        void (*orig_release)(ArrowSchema*) = nullptr;
        void* orig_private_data = nullptr;
        ArrowSchema* target = nullptr;
    };

    struct ArraySlot {
        LifecycleGuard* guard = nullptr;
        std::size_t index = 0;
        void (*orig_release)(ArrowArray*) = nullptr;
        void* orig_private_data = nullptr;
        ArrowArray* target = nullptr;
    };

    static void schema_trampoline(ArrowSchema* schema);
    static void array_trampoline(ArrowArray* array);

    bool wrap_schema_impl(ArrowSchema* schema,
                          const std::string& label,
                          std::vector<Finding>& findings,
                          std::vector<const ArrowSchema*>& active_stack,
                          std::vector<const ArrowSchema*>& seen_nodes,
                          std::size_t depth,
                          std::size_t max_depth);

    bool wrap_array_impl(ArrowArray* array,
                         const std::string& label,
                         std::vector<Finding>& findings,
                         std::vector<const ArrowArray*>& active_stack,
                         std::vector<const ArrowArray*>& seen_nodes,
                         std::size_t depth,
                         std::size_t max_depth);

    std::vector<TrackedNode> nodes_;
    std::vector<std::unique_ptr<SchemaSlot>> schema_slots_;
    std::vector<std::unique_ptr<ArraySlot>> array_slots_;
    std::vector<Finding> deferred_findings_;
};

void validate_lifecycle_descriptors(const std::vector<LifecycleEventDescriptor>& events,
                                    std::vector<Finding>& findings);

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_LIFECYCLE_GUARD_HPP
