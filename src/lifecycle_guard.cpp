#include "arrow_cdata_guard/lifecycle_guard.hpp"

#include <algorithm>
#include <mutex>
#include <unordered_map>

namespace arrow_cdata_guard {
namespace {

struct SlotRegistry {
    std::mutex mu;
    std::unordered_map<const ArrowSchema*, void*> schema_slots;
    std::unordered_map<const ArrowArray*, void*> array_slots;
};

SlotRegistry& registry() {
    static SlotRegistry r;
    return r;
}

} // namespace

LifecycleGuard::~LifecycleGuard() {
    auto& reg = registry();
    std::lock_guard<std::mutex> lock(reg.mu);
    for (const auto& s : schema_slots_) {
        auto it = reg.schema_slots.find(s->target);
        if (it != reg.schema_slots.end() && it->second == s.get()) {
            reg.schema_slots.erase(it);
        }
    }
    for (const auto& a : array_slots_) {
        auto it = reg.array_slots.find(a->target);
        if (it != reg.array_slots.end() && it->second == a.get()) {
            reg.array_slots.erase(it);
        }
    }
}

void LifecycleGuard::schema_trampoline(ArrowSchema* schema) {
    if (schema == nullptr) {
        return;
    }
    SchemaSlot* slot = nullptr;
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mu);
        auto it = reg.schema_slots.find(schema);
        if (it != reg.schema_slots.end()) {
            slot = static_cast<SchemaSlot*>(it->second);
        }
    }
    if (slot == nullptr || slot->guard == nullptr) {
        return;
    }

    LifecycleGuard* guard = slot->guard;
    TrackedNode& node = guard->nodes_[slot->index];
    ++node.release_calls;

    if (node.release_calls > 1) {
        add_finding(guard->deferred_findings_,
                    "ACG010",
                    node.label,
                    "double-release detected on ArrowSchema (call #" +
                        std::to_string(node.release_calls) + ")");
        return;
    }

    if (schema->private_data != static_cast<void*>(slot)) {
        node.contract_violated = true;
        add_finding(guard->deferred_findings_,
                    "ACG010",
                    node.label,
                    "ArrowSchema private_data was altered before release callback ran");
    }

    auto orig_release = slot->orig_release;
    void* orig_private = slot->orig_private_data;
    schema->private_data = orig_private;
    schema->release = orig_release;

    if (orig_release != nullptr) {
        orig_release(schema);
        // Safe to inspect only when caller passed a root/live struct that producer marked released.
        // Note: if parent released a heap-allocated child, reading child->release would risk UAF.
        if (node.is_schema && slot->target != nullptr && schema->release != nullptr) {
            // Check only when release pointer is still equal to orig_release; wait — do not
            // dereference if this is a nested child whose parent may free it.
            // So we mark root checks explicitly in slot? Actually orig_release for the node
            // itself is required to clear node->release before returning.
            if (schema->release == orig_release) {
                node.contract_violated = true;
                add_finding(guard->deferred_findings_,
                            "ACG010",
                            node.label,
                            "ArrowSchema producer release callback did not set release to nullptr");
            }
        }
    }
}

void LifecycleGuard::array_trampoline(ArrowArray* array) {
    if (array == nullptr) {
        return;
    }
    ArraySlot* slot = nullptr;
    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mu);
        auto it = reg.array_slots.find(array);
        if (it != reg.array_slots.end()) {
            slot = static_cast<ArraySlot*>(it->second);
        }
    }
    if (slot == nullptr || slot->guard == nullptr) {
        return;
    }

    LifecycleGuard* guard = slot->guard;
    TrackedNode& node = guard->nodes_[slot->index];
    ++node.release_calls;

    if (node.release_calls > 1) {
        add_finding(guard->deferred_findings_,
                    "ACG010",
                    node.label,
                    "double-release detected on ArrowArray (call #" +
                        std::to_string(node.release_calls) + ")");
        return;
    }

    if (array->private_data != static_cast<void*>(slot)) {
        node.contract_violated = true;
        add_finding(guard->deferred_findings_,
                    "ACG010",
                    node.label,
                    "ArrowArray private_data was altered before release callback ran");
    }

    auto orig_release = slot->orig_release;
    void* orig_private = slot->orig_private_data;
    array->private_data = orig_private;
    array->release = orig_release;

    if (orig_release != nullptr) {
        orig_release(array);
        if (array->release == orig_release) {
            node.contract_violated = true;
            add_finding(guard->deferred_findings_,
                        "ACG010",
                        node.label,
                        "ArrowArray producer release callback did not set release to nullptr");
        }
    }
}

bool LifecycleGuard::wrap_schema(ArrowSchema* schema,
                                 std::string label,
                                 std::vector<Finding>& findings,
                                 std::size_t max_depth) {
    std::vector<const ArrowSchema*> active_stack;
    std::vector<const ArrowSchema*> seen_nodes;
    return wrap_schema_impl(schema, label, findings, active_stack, seen_nodes, 0, max_depth);
}

bool LifecycleGuard::wrap_array(ArrowArray* array,
                                std::string label,
                                std::vector<Finding>& findings,
                                std::size_t max_depth) {
    std::vector<const ArrowArray*> active_stack;
    std::vector<const ArrowArray*> seen_nodes;
    return wrap_array_impl(array, label, findings, active_stack, seen_nodes, 0, max_depth);
}

bool LifecycleGuard::wrap_schema_impl(ArrowSchema* schema,
                                      const std::string& label,
                                      std::vector<Finding>& findings,
                                      std::vector<const ArrowSchema*>& active_stack,
                                      std::vector<const ArrowSchema*>& seen_nodes,
                                      std::size_t depth,
                                      std::size_t max_depth) {
    if (schema == nullptr) {
        add_finding(findings, "ACG001", label, "cannot wrap null ArrowSchema pointer");
        return false;
    }
    if (depth > max_depth) {
        add_finding(findings, "ACG009", label, "ArrowSchema exceeded maximum wrap depth");
        return false;
    }
    if (std::find(active_stack.begin(), active_stack.end(), schema) != active_stack.end()) {
        add_finding(findings, "ACG009", label, "cycle detected while wrapping ArrowSchema");
        return false;
    }
    if (std::find(seen_nodes.begin(), seen_nodes.end(), schema) != seen_nodes.end()) {
        add_finding(findings, "ACG003", label, "duplicate ArrowSchema pointer aliasing detected");
        return false;
    }
    if (schema->release == nullptr) {
        add_finding(findings, "ACG001", label, "ArrowSchema is already released or uninitialized");
        return false;
    }
    if (schema->release == &LifecycleGuard::schema_trampoline) {
        add_finding(findings, "ACG010", label, "ArrowSchema is already wrapped by LifecycleGuard");
        return false;
    }

    active_stack.push_back(schema);
    seen_nodes.push_back(schema);

    bool ok = true;
    if (schema->n_children > 0 && schema->children != nullptr) {
        for (int64_t i = 0; i < schema->n_children; ++i) {
            if (schema->children[i] == nullptr) {
                add_finding(findings,
                            "ACG003",
                            label + ".children[" + std::to_string(i) + "]",
                            "null child ArrowSchema pointer");
                ok = false;
                continue;
            }
            if (!wrap_schema_impl(schema->children[i],
                                  label + ".children[" + std::to_string(i) + "]",
                                  findings,
                                  active_stack,
                                  seen_nodes,
                                  depth + 1,
                                  max_depth)) {
                ok = false;
            }
        }
    }
    if (schema->dictionary != nullptr) {
        if (!wrap_schema_impl(schema->dictionary,
                              label + ".dictionary",
                              findings,
                              active_stack,
                              seen_nodes,
                              depth + 1,
                              max_depth)) {
            ok = false;
        }
    }

    const std::size_t idx = nodes_.size();
    nodes_.push_back(TrackedNode{
        label,
        reinterpret_cast<void*>(schema->release),
        schema->private_data,
        0,
        true,
        false,
        false,
        schema,
    });
    auto slot = std::make_unique<SchemaSlot>();
    slot->guard = this;
    slot->index = idx;
    slot->orig_release = schema->release;
    slot->orig_private_data = schema->private_data;
    slot->target = schema;

    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mu);
        reg.schema_slots[schema] = slot.get();
    }
    schema->private_data = slot.get();
    schema->release = &LifecycleGuard::schema_trampoline;
    schema_slots_.push_back(std::move(slot));

    active_stack.pop_back();
    return ok;
}

bool LifecycleGuard::wrap_array_impl(ArrowArray* array,
                                     const std::string& label,
                                     std::vector<Finding>& findings,
                                     std::vector<const ArrowArray*>& active_stack,
                                     std::vector<const ArrowArray*>& seen_nodes,
                                     std::size_t depth,
                                     std::size_t max_depth) {
    if (array == nullptr) {
        add_finding(findings, "ACG001", label, "cannot wrap null ArrowArray pointer");
        return false;
    }
    if (depth > max_depth) {
        add_finding(findings, "ACG009", label, "ArrowArray exceeded maximum wrap depth");
        return false;
    }
    if (std::find(active_stack.begin(), active_stack.end(), array) != active_stack.end()) {
        add_finding(findings, "ACG009", label, "cycle detected while wrapping ArrowArray");
        return false;
    }
    if (std::find(seen_nodes.begin(), seen_nodes.end(), array) != seen_nodes.end()) {
        add_finding(findings, "ACG003", label, "duplicate ArrowArray pointer aliasing detected");
        return false;
    }
    if (array->release == nullptr) {
        add_finding(findings, "ACG001", label, "ArrowArray is already released or uninitialized");
        return false;
    }
    if (array->release == &LifecycleGuard::array_trampoline) {
        add_finding(findings, "ACG010", label, "ArrowArray is already wrapped by LifecycleGuard");
        return false;
    }

    active_stack.push_back(array);
    seen_nodes.push_back(array);

    bool ok = true;
    if (array->n_children > 0 && array->children != nullptr) {
        for (int64_t i = 0; i < array->n_children; ++i) {
            if (array->children[i] == nullptr) {
                add_finding(findings,
                            "ACG003",
                            label + ".children[" + std::to_string(i) + "]",
                            "null child ArrowArray pointer");
                ok = false;
                continue;
            }
            if (!wrap_array_impl(array->children[i],
                                 label + ".children[" + std::to_string(i) + "]",
                                 findings,
                                 active_stack,
                                 seen_nodes,
                                 depth + 1,
                                 max_depth)) {
                ok = false;
            }
        }
    }
    if (array->dictionary != nullptr) {
        if (!wrap_array_impl(array->dictionary,
                             label + ".dictionary",
                             findings,
                             active_stack,
                             seen_nodes,
                             depth + 1,
                             max_depth)) {
            ok = false;
        }
    }

    const std::size_t idx = nodes_.size();
    nodes_.push_back(TrackedNode{
        label,
        reinterpret_cast<void*>(array->release),
        array->private_data,
        0,
        false,
        false,
        false,
        array,
    });
    auto slot = std::make_unique<ArraySlot>();
    slot->guard = this;
    slot->index = idx;
    slot->orig_release = array->release;
    slot->orig_private_data = array->private_data;
    slot->target = array;

    {
        auto& reg = registry();
        std::lock_guard<std::mutex> lock(reg.mu);
        reg.array_slots[array] = slot.get();
    }
    array->private_data = slot.get();
    array->release = &LifecycleGuard::array_trampoline;
    array_slots_.push_back(std::move(slot));

    active_stack.pop_back();
    return ok;
}

LifecycleReport LifecycleGuard::finalize(std::vector<Finding>& findings) {
    for (auto& df : deferred_findings_) {
        findings.push_back(std::move(df));
    }
    deferred_findings_.clear();

    LifecycleReport report;
    report.tracked_nodes = nodes_.size();

    for (auto& node : nodes_) {
        if (node.release_calls > 1) {
            report.double_release_count += (node.release_calls - 1);
        }
        if (node.release_calls >= 1) {
            ++report.released_nodes;
        } else {
            // Check whether release pointer was cleared directly without calling our trampoline.
            // We check only if this node's label does not descend from an already-released parent
            // to avoid reading memory freed by a parent's buggy release callback.
            bool ancestor_released = false;
            for (const auto& other : nodes_) {
                if (other.release_calls >= 1 && other.is_schema == node.is_schema &&
                    node.label.size() > other.label.size() &&
                    node.label.compare(0, other.label.size(), other.label) == 0 &&
                    node.label[other.label.size()] == '.') {
                    ancestor_released = true;
                    break;
                }
            }

            bool cleared_without_call = false;
            if (!ancestor_released) {
                if (node.is_schema) {
                    const auto* s = static_cast<const ArrowSchema*>(node.schema_or_array_ptr);
                    if (s->release == nullptr) {
                        cleared_without_call = true;
                    }
                } else {
                    const auto* a = static_cast<const ArrowArray*>(node.schema_or_array_ptr);
                    if (a->release == nullptr) {
                        cleared_without_call = true;
                    }
                }
            }

            if (cleared_without_call) {
                node.contract_violated = true;
                add_finding(findings,
                            "ACG010",
                            node.label,
                            "release pointer was cleared without invoking release callback");
            } else if (ancestor_released) {
                node.contract_violated = true;
                ++report.live_nodes;
                report.leaked_labels.push_back(node.label);
                add_finding(findings,
                            "ACG010",
                            node.label,
                            "parent was released without invoking child release callback (leak)");
            } else {
                ++report.live_nodes;
                report.leaked_labels.push_back(node.label);
                add_finding(findings,
                            "ACG010",
                            node.label,
                            "leaked Arrow structure: release callback was never invoked");
            }
        }
        if (node.contract_violated) {
            ++report.contract_violations;
        }
        node.finalized = true;
    }

    return report;
}

std::size_t LifecycleGuard::live_count() const noexcept {
    std::size_t live = 0;
    for (const auto& n : nodes_) {
        if (n.release_calls == 0) {
            ++live;
        }
    }
    return live;
}

std::size_t LifecycleGuard::released_count() const noexcept {
    std::size_t rel = 0;
    for (const auto& n : nodes_) {
        if (n.release_calls >= 1) {
            ++rel;
        }
    }
    return rel;
}

void validate_lifecycle_descriptors(const std::vector<LifecycleEventDescriptor>& events,
                                    std::vector<Finding>& findings) {
    for (const auto& ev : events) {
        const std::string loc = ev.target.empty() ? "lifecycle" : ("lifecycle." + ev.target);
        if (ev.release_calls < 0) {
            add_finding(findings, "ACG010", loc, "negative release_calls count in manifest");
            continue;
        }
        if (ev.release_calls > 1) {
            add_finding(findings,
                        "ACG010",
                        loc,
                        "double-release recorded (" + std::to_string(ev.release_calls) + " calls)");
        }
        if (ev.release_cleared_without_call) {
            add_finding(findings,
                        "ACG010",
                        loc,
                        "release pointer cleared without invoking release callback");
        }
        if (ev.private_data_corrupted) {
            add_finding(findings,
                        "ACG010",
                        loc,
                        "private_data pointer corrupted prior to release callback");
        }
        if (!ev.released_before_exit && ev.release_calls == 0 && !ev.release_cleared_without_call) {
            add_finding(findings,
                        "ACG010",
                        loc,
                        "leaked Arrow structure: release callback not called before scope exit");
        }
    }
}

} // namespace arrow_cdata_guard
