#include "arrow_cdata_guard/analyzer.hpp"

#include "arrow_cdata_guard/array_validator.hpp"
#include "arrow_cdata_guard/json.hpp"
#include "arrow_cdata_guard/schema_validator.hpp"

#include <charconv>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>

namespace arrow_cdata_guard {
namespace {

bool hex_nibble(char c, uint8_t& out) noexcept {
    if (c >= '0' && c <= '9') {
        out = static_cast<uint8_t>(c - '0');
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        out = static_cast<uint8_t>(c - 'a' + 10);
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        out = static_cast<uint8_t>(c - 'A' + 10);
        return true;
    }
    return false;
}

bool decode_hex(std::string_view hex, std::vector<uint8_t>& out, std::string& err) {
    out.clear();
    if ((hex.size() % 2) != 0) {
        err = "hex string must have even length";
        return false;
    }
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!hex_nibble(hex[i], hi) || !hex_nibble(hex[i + 1], lo)) {
            err = "invalid hex character in hex string";
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool parse_address_value(const JsonValue& v, uint64_t& out, std::string& err) {
    if (v.is_int()) {
        const int64_t val = v.as_int();
        if (val < 0) {
            err = "buffer address must be non-negative";
            return false;
        }
        out = static_cast<uint64_t>(val);
        return true;
    }
    if (v.is_string()) {
        std::string_view s = v.as_string();
        if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) {
            s.remove_prefix(2);
            if (s.empty()) {
                err = "empty hex address";
                return false;
            }
            uint64_t val = 0;
            auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val, 16);
            if (ec != std::errc{} || ptr != s.data() + s.size()) {
                err = "invalid hex address string";
                return false;
            }
            out = val;
            return true;
        }
        uint64_t val = 0;
        auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val, 10);
        if (ec != std::errc{} || ptr != s.data() + s.size()) {
            err = "invalid decimal address string";
            return false;
        }
        out = val;
        return true;
    }
    err = "buffer address must be an integer or hex string";
    return false;
}

bool parse_schema_desc(const JsonValue& v,
                       SchemaDescriptor& out,
                       std::string& err,
                       std::size_t depth,
                       std::size_t max_depth) {
    if (depth > max_depth) {
        err = "schema descriptor exceeded max nesting depth";
        return false;
    }
    if (!v.is_object()) {
        err = "schema descriptor must be a JSON object";
        return false;
    }
    if (const auto* f = v.find("id")) {
        if (!f->is_string()) { err = "schema.id must be a string"; return false; }
        out.id = f->as_string();
    }
    if (const auto* f = v.find("format")) {
        if (!f->is_string()) { err = "schema.format must be a string"; return false; }
        out.format = f->as_string();
    }
    if (const auto* f = v.find("name")) {
        if (!f->is_string()) { err = "schema.name must be a string"; return false; }
        out.name = f->as_string();
    }
    if (const auto* f = v.find("released")) {
        if (!f->is_bool()) { err = "schema.released must be a boolean"; return false; }
        out.released = f->as_bool();
    }
    if (const auto* f = v.find("flags")) {
        if (!f->is_int()) { err = "schema.flags must be an integer"; return false; }
        out.flags = f->as_int();
    }
    if (const auto* f = v.find("metadata_hex")) {
        if (!f->is_string()) { err = "schema.metadata_hex must be a hex string"; return false; }
        std::vector<uint8_t> bytes;
        if (!decode_hex(f->as_string(), bytes, err)) {
            err = "schema.metadata_hex: " + err;
            return false;
        }
        out.metadata_bytes = std::move(bytes);
    }
    if (const auto* f = v.find("n_children")) {
        if (!f->is_int()) { err = "schema.n_children must be an integer"; return false; }
        out.declared_n_children = f->as_int();
    }
    if (const auto* f = v.find("children_is_null")) {
        if (!f->is_bool()) { err = "schema.children_is_null must be a boolean"; return false; }
        out.children_is_null = f->as_bool();
    }
    if (const auto* f = v.find("child_refs")) {
        if (!f->is_array()) { err = "schema.child_refs must be an array"; return false; }
        for (const auto& elem : f->as_array()) {
            if (!elem.is_string()) { err = "schema.child_refs elements must be strings"; return false; }
            out.child_refs.push_back(elem.as_string());
        }
    }
    if (const auto* f = v.find("children")) {
        if (f->is_null()) {
            out.children_is_null = true;
        } else if (f->is_array()) {
            for (const auto& elem : f->as_array()) {
                SchemaDescriptor child;
                if (!parse_schema_desc(elem, child, err, depth + 1, max_depth)) {
                    return false;
                }
                out.children.push_back(std::move(child));
            }
        } else {
            err = "schema.children must be an array or null";
            return false;
        }
    }
    if (const auto* f = v.find("dictionary")) {
        if (!f->is_null()) {
            SchemaDescriptor dict;
            if (!parse_schema_desc(*f, dict, err, depth + 1, max_depth)) {
                return false;
            }
            out.dictionary.emplace();
            out.dictionary->push_back(std::move(dict));
        }
    }
    return true;
}

bool parse_buffer_desc(const JsonValue& v, BufferDescriptor& out, std::string& err) {
    if (!v.is_object()) {
        err = "buffer entry must be a JSON object";
        return false;
    }
    if (const auto* f = v.find("null")) {
        if (!f->is_bool()) { err = "buffer.null must be a boolean"; return false; }
        out.is_null = f->as_bool();
    }
    if (const auto* f = v.find("address")) {
        uint64_t addr = 0;
        if (!parse_address_value(*f, addr, err)) {
            return false;
        }
        out.address = addr;
    }
    if (const auto* f = v.find("size_bytes")) {
        if (!f->is_int() || f->as_int() < 0) {
            err = "buffer.size_bytes must be a non-negative integer";
            return false;
        }
        out.size_bytes = static_cast<uint64_t>(f->as_int());
    }
    if (const auto* f = v.find("data_hex")) {
        if (!f->is_string()) { err = "buffer.data_hex must be a hex string"; return false; }
        std::vector<uint8_t> bytes;
        if (!decode_hex(f->as_string(), bytes, err)) {
            err = "buffer.data_hex: " + err;
            return false;
        }
        out.bytes = std::move(bytes);
    }
    if (const auto* f = v.find("offsets")) {
        if (!f->is_array()) { err = "buffer.offsets must be an array of integers"; return false; }
        std::vector<int64_t> offs;
        offs.reserve(f->as_array().size());
        for (const auto& item : f->as_array()) {
            if (!item.is_int()) { err = "buffer.offsets elements must be integers"; return false; }
            offs.push_back(item.as_int());
        }
        out.offsets = std::move(offs);
    }
    return true;
}

bool parse_array_desc(const JsonValue& v,
                      ArrayDescriptor& out,
                      std::string& err,
                      std::size_t depth,
                      std::size_t max_depth) {
    if (depth > max_depth) {
        err = "array descriptor exceeded max nesting depth";
        return false;
    }
    if (!v.is_object()) {
        err = "array descriptor must be a JSON object";
        return false;
    }
    if (const auto* f = v.find("name")) {
        if (!f->is_string()) { err = "array.name must be a string"; return false; }
        out.name = f->as_string();
    }
    if (const auto* f = v.find("released")) {
        if (!f->is_bool()) { err = "array.released must be a boolean"; return false; }
        out.released = f->as_bool();
    }
    if (const auto* f = v.find("length")) {
        if (!f->is_int()) { err = "array.length must be an integer"; return false; }
        out.length = f->as_int();
    }
    if (const auto* f = v.find("null_count")) {
        if (!f->is_int()) { err = "array.null_count must be an integer"; return false; }
        out.null_count = f->as_int();
    }
    if (const auto* f = v.find("offset")) {
        if (!f->is_int()) { err = "array.offset must be an integer"; return false; }
        out.offset = f->as_int();
    }
    if (const auto* f = v.find("n_buffers")) {
        if (!f->is_int()) { err = "array.n_buffers must be an integer"; return false; }
        out.declared_n_buffers = f->as_int();
    }
    if (const auto* f = v.find("n_children")) {
        if (!f->is_int()) { err = "array.n_children must be an integer"; return false; }
        out.declared_n_children = f->as_int();
    }
    if (const auto* f = v.find("buffers_is_null")) {
        if (!f->is_bool()) { err = "array.buffers_is_null must be a boolean"; return false; }
        out.buffers_is_null = f->as_bool();
    }
    if (const auto* f = v.find("children_is_null")) {
        if (!f->is_bool()) { err = "array.children_is_null must be a boolean"; return false; }
        out.children_is_null = f->as_bool();
    }
    if (const auto* f = v.find("buffers")) {
        if (f->is_null()) {
            out.buffers_is_null = true;
        } else if (f->is_array()) {
            for (const auto& elem : f->as_array()) {
                BufferDescriptor bd;
                if (!parse_buffer_desc(elem, bd, err)) {
                    return false;
                }
                out.buffers.push_back(std::move(bd));
            }
        } else {
            err = "array.buffers must be an array or null";
            return false;
        }
    }
    if (const auto* f = v.find("children")) {
        if (f->is_null()) {
            out.children_is_null = true;
        } else if (f->is_array()) {
            for (const auto& elem : f->as_array()) {
                ArrayDescriptor child;
                if (!parse_array_desc(elem, child, err, depth + 1, max_depth)) {
                    return false;
                }
                out.children.push_back(std::move(child));
            }
        } else {
            err = "array.children must be an array or null";
            return false;
        }
    }
    if (const auto* f = v.find("dictionary")) {
        if (!f->is_null()) {
            ArrayDescriptor dict;
            if (!parse_array_desc(*f, dict, err, depth + 1, max_depth)) {
                return false;
            }
            out.dictionary.emplace();
            out.dictionary->push_back(std::move(dict));
        }
    }
    return true;
}

bool parse_lifecycle_event(const JsonValue& v, LifecycleEventDescriptor& out, std::string& err) {
    if (!v.is_object()) {
        err = "lifecycle event must be a JSON object";
        return false;
    }
    if (const auto* f = v.find("target")) {
        if (!f->is_string()) { err = "lifecycle.target must be a string"; return false; }
        out.target = f->as_string();
    }
    if (const auto* f = v.find("release_calls")) {
        if (!f->is_int()) { err = "lifecycle.release_calls must be an integer"; return false; }
        out.release_calls = static_cast<int>(f->as_int());
    }
    if (const auto* f = v.find("released_before_exit")) {
        if (!f->is_bool()) { err = "lifecycle.released_before_exit must be a boolean"; return false; }
        out.released_before_exit = f->as_bool();
    }
    if (const auto* f = v.find("release_cleared_without_call")) {
        if (!f->is_bool()) { err = "lifecycle.release_cleared_without_call must be a boolean"; return false; }
        out.release_cleared_without_call = f->as_bool();
    }
    if (const auto* f = v.find("private_data_corrupted")) {
        if (!f->is_bool()) { err = "lifecycle.private_data_corrupted must be a boolean"; return false; }
        out.private_data_corrupted = f->as_bool();
    }
    return true;
}

// Helper producer callbacks for in-memory demo scenarios
void noop_release_schema(ArrowSchema* s) {
    if (s != nullptr) {
        s->release = nullptr;
    }
}

void noop_release_array(ArrowArray* a) {
    if (a != nullptr) {
        a->release = nullptr;
    }
}

void parent_release_children_schema(ArrowSchema* s) {
    if (s == nullptr) {
        return;
    }
    if (s->children != nullptr) {
        for (int64_t i = 0; i < s->n_children; ++i) {
            if (s->children[i] != nullptr && s->children[i]->release != nullptr) {
                s->children[i]->release(s->children[i]);
            }
        }
    }
    s->release = nullptr;
}

void leaky_parent_release_schema(ArrowSchema* s) {
    // Intentionally omits child->release to demonstrate leak detection.
    if (s != nullptr) {
        s->release = nullptr;
    }
}

std::vector<uint8_t> make_metadata_header_truncated() {
    // Claims 1 pair, but stops after 2 bytes of key length.
    return {0x01, 0x00, 0x00, 0x00, 0x05, 0x00};
}

} // namespace

ManifestLoadResult load_manifest_from_json(std::string_view json_text, std::size_t max_depth) {
    ManifestLoadResult res;
    auto parsed = parse_json(json_text, max_depth);
    if (!parsed.ok) {
        res.error = "JSON parse error at byte " + std::to_string(parsed.error_pos) + ": " +
                    parsed.error;
        return res;
    }
    if (!parsed.value.is_object()) {
        res.error = "manifest root must be a JSON object";
        return res;
    }

    if (const auto* f = parsed.value.find("name")) {
        if (!f->is_string()) {
            res.error = "manifest.name must be a string";
            return res;
        }
        res.manifest.name = f->as_string();
    }
    if (const auto* f = parsed.value.find("schemas")) {
        if (!f->is_array()) {
            res.error = "manifest.schemas must be an array";
            return res;
        }
        for (const auto& elem : f->as_array()) {
            SchemaDescriptor s;
            if (!parse_schema_desc(elem, s, res.error, 0, max_depth)) {
                return res;
            }
            res.manifest.schemas.push_back(std::move(s));
        }
    }
    if (const auto* f = parsed.value.find("batches")) {
        if (!f->is_array()) {
            res.error = "manifest.batches must be an array";
            return res;
        }
        for (const auto& elem : f->as_array()) {
            if (!elem.is_object()) {
                res.error = "batch entry must be a JSON object";
                return res;
            }
            Manifest::BatchEntry b;
            if (const auto* nf = elem.find("name")) {
                if (!nf->is_string()) {
                    res.error = "batch.name must be a string";
                    return res;
                }
                b.name = nf->as_string();
            }
            const auto* sf = elem.find("schema");
            const auto* af = elem.find("array");
            if (sf == nullptr || af == nullptr) {
                res.error = "batch entry must contain both 'schema' and 'array' objects";
                return res;
            }
            if (!parse_schema_desc(*sf, b.schema, res.error, 0, max_depth) ||
                !parse_array_desc(*af, b.array, res.error, 0, max_depth)) {
                return res;
            }
            res.manifest.batches.push_back(std::move(b));
        }
    }
    if (const auto* f = parsed.value.find("lifecycle_events")) {
        if (!f->is_array()) {
            res.error = "manifest.lifecycle_events must be an array";
            return res;
        }
        for (const auto& elem : f->as_array()) {
            LifecycleEventDescriptor ev;
            if (!parse_lifecycle_event(elem, ev, res.error)) {
                return res;
            }
            res.manifest.lifecycle_events.push_back(std::move(ev));
        }
    }

    res.ok = true;
    return res;
}

ManifestLoadResult load_manifest_from_file(const std::string& path, std::size_t max_depth) {
    ManifestLoadResult res;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        res.error = "failed to open manifest file: " + path;
        return res;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return load_manifest_from_json(oss.str(), max_depth);
}

std::vector<Finding> verify_manifest(const Manifest& manifest, const ValidationOptions& options) {
    std::vector<Finding> findings;
    if (!manifest.schemas.empty()) {
        validate_schema_graph(manifest.schemas, findings, options);
    }
    for (std::size_t i = 0; i < manifest.batches.size(); ++i) {
        const auto& batch = manifest.batches[i];
        const std::string prefix = batch.name.empty()
                                       ? ("batches[" + std::to_string(i) + "]")
                                       : ("batches." + batch.name);
        validate_schema_descriptor(batch.schema, findings, options, prefix + ".schema");
        validate_array_descriptor(
            batch.schema, batch.array, findings, options, prefix + ".array");
    }
    if (!manifest.lifecycle_events.empty()) {
        validate_lifecycle_descriptors(manifest.lifecycle_events, findings);
    }
    return findings;
}

std::vector<DemoScenarioResult> run_demo_scenarios(const ValidationOptions& options) {
    std::vector<DemoScenarioResult> results;

    // 1. Clean zero-copy int64 batch + clean lifecycle handoff
    {
        DemoScenarioResult r;
        r.name = "clean_int64_batch";
        r.description = "Valid int64 ArrowSchema + ArrowArray handoff with single release.";
        alignas(64) int64_t values[4] = {10, 20, 30, 40};
        const void* bufs[2] = {nullptr, values};
        std::size_t sizes[2] = {0, sizeof(values)};
        ArrayBufferSizes bs{sizes, 2, nullptr, 0, nullptr};

        ArrowSchema schema{"l", "id", nullptr, ARROW_FLAG_NULLABLE, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowArray array{4, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};

        validate_schema(&schema, r.findings, options, "clean.schema");
        validate_array(&schema, &array, r.findings, options, &bs, "clean.array");
        LifecycleGuard guard;
        guard.wrap_schema(&schema, "clean.schema", r.findings);
        guard.wrap_array(&array, "clean.array", r.findings);
        schema.release(&schema);
        array.release(&array);
        r.lifecycle = guard.finalize(r.findings);
        r.has_lifecycle = true;
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 2. Non-monotonic & OOB utf8 int32 offsets
    {
        DemoScenarioResult r;
        r.name = "oob_non_monotonic_offsets";
        r.description = "UTF-8 ('u') array with decreasing int32 offsets exceeding data buffer.";
        alignas(64) int32_t offsets[4] = {0, 5, 3, 20};
        alignas(64) char data[8] = "abcdefg";
        const void* bufs[3] = {nullptr, offsets, data};
        std::size_t sizes[3] = {0, sizeof(offsets), 7};
        ArrayBufferSizes bs{sizes, 3, nullptr, 0, nullptr};

        ArrowSchema schema{"u", "msg", nullptr, ARROW_FLAG_NULLABLE, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowArray array{3, 0, 0, 3, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};

        validate_schema(&schema, r.findings, options, "utf8.schema");
        validate_array(&schema, &array, r.findings, options, &bs, "utf8.array");
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 3. Validity bitmap popcount vs declared null_count mismatch
    {
        DemoScenarioResult r;
        r.name = "null_count_mismatch";
        r.description = "Int32 array declares null_count=0 while validity bitmap has 2 null bits.";
        alignas(64) uint8_t bitmap[1] = {0b00001010}; // slots 0 and 2 are null
        alignas(64) int32_t values[4] = {0, 1, 0, 3};
        const void* bufs[2] = {bitmap, values};
        std::size_t sizes[2] = {sizeof(bitmap), sizeof(values)};
        ArrayBufferSizes bs{sizes, 2, nullptr, 0, nullptr};

        ArrowSchema schema{"i", "metric", nullptr, ARROW_FLAG_NULLABLE, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowArray array{4, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};

        validate_schema(&schema, r.findings, options, "metric.schema");
        validate_array(&schema, &array, r.findings, options, &bs, "metric.array");
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 4. Malformed binary metadata wire format
    {
        DemoScenarioResult r;
        r.name = "malformed_metadata";
        r.description = "ArrowSchema carries truncated binary metadata header claiming 1 pair.";
        std::vector<uint8_t> bad_meta = make_metadata_header_truncated();
        ArrowSchema schema{"i",
                           "bad_meta",
                           reinterpret_cast<const char*>(bad_meta.data()),
                           0,
                           0,
                           nullptr,
                           nullptr,
                           &noop_release_schema,
                           nullptr};
        validate_schema(&schema, r.findings, options, "meta.schema");
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 5. Cyclic ArrowSchema graph
    {
        DemoScenarioResult r;
        r.name = "cyclic_schema";
        r.description = "List schema whose child pointer cycles back to itself.";
        ArrowSchema node{};
        ArrowSchema* children[1] = {&node};
        node = {"+l", "self_cycle", nullptr, 0, 1, children, nullptr, &noop_release_schema, nullptr};
        validate_schema(&node, r.findings, options, "cycle.schema");
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 6. Misaligned buffer pointer
    {
        DemoScenarioResult r;
        r.name = "misaligned_buffer";
        r.description = "Int32 values buffer starts at +1 byte offset inside aligned backing memory.";
        alignas(64) uint8_t storage[32] = {};
        const void* bufs[2] = {nullptr, storage + 1};
        std::size_t sizes[2] = {0, 16};
        ArrayBufferSizes bs{sizes, 2, nullptr, 0, nullptr};

        ArrowSchema schema{"i", "unaligned", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowArray array{4, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};

        validate_schema(&schema, r.findings, options, "align.schema");
        validate_array(&schema, &array, r.findings, options, &bs, "align.array");
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 7. Double-release attempt intercepted safely
    {
        DemoScenarioResult r;
        r.name = "double_release_attempt";
        r.description = "Consumer caches trampoline pointer and invokes release twice.";
        ArrowSchema schema{"l", "dup_rel", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        LifecycleGuard guard;
        guard.wrap_schema(&schema, "dup_rel.schema", r.findings);
        auto saved_release = schema.release;
        saved_release(&schema);
        saved_release(&schema); // intercepted without double-free
        r.lifecycle = guard.finalize(r.findings);
        r.has_lifecycle = true;
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // 8. Leaked child schema
    {
        DemoScenarioResult r;
        r.name = "leaked_child_schema";
        r.description = "Parent release callback omits releasing its nested child ArrowSchema.";
        ArrowSchema child{"i", "item", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowSchema* children[1] = {&child};
        ArrowSchema parent{"+l", "items", nullptr, 0, 1, children, nullptr, &leaky_parent_release_schema, nullptr};
        LifecycleGuard guard;
        guard.wrap_schema(&parent, "items.schema", r.findings);
        parent.release(&parent);
        r.lifecycle = guard.finalize(r.findings);
        r.has_lifecycle = true;
        r.counts = count_findings(r.findings);
        results.push_back(std::move(r));
    }

    // Ensure helper symbol used cleanly in non-leaky scenario check if needed
    (void)&parent_release_children_schema;
    return results;
}

std::string format_findings_text(std::string_view target, const std::vector<Finding>& findings) {
    const auto counts = count_findings(findings);
    std::ostringstream oss;
    oss << "target: " << target << "\n";
    oss << "findings: " << counts.total()
        << " (error=" << counts.errors
        << ", warning=" << counts.warnings
        << ", note=" << counts.notes << ")\n";
    for (const auto& f : findings) {
        oss << "[" << severity_to_string(f.severity) << "] "
            << f.rule_id << " " << f.location << ": " << f.message << "\n";
    }
    return oss.str();
}

std::string format_findings_json(std::string_view target,
                                 const std::vector<Finding>& findings,
                                 const ValidationOptions& options) {
    const auto counts = count_findings(findings);
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"tool\": " << json_quote(kToolName) << ",\n";
    oss << "  \"version\": " << json_quote(kToolVersion) << ",\n";
    oss << "  \"target\": " << json_quote(target) << ",\n";
    oss << "  \"options\": {\"align\": " << options.alignment
        << ", \"max_depth\": " << options.max_depth
        << ", \"strict\": " << (options.strict ? "true" : "false") << "},\n";
    oss << "  \"summary\": {\"total\": " << counts.total()
        << ", \"error\": " << counts.errors
        << ", \"warning\": " << counts.warnings
        << ", \"note\": " << counts.notes << "},\n";
    oss << "  \"findings\": [";
    for (std::size_t i = 0; i < findings.size(); ++i) {
        const auto& f = findings[i];
        oss << (i == 0 ? "\n" : ",\n")
            << "    {\"ruleId\": " << json_quote(f.rule_id)
            << ", \"severity\": " << json_quote(severity_to_string(f.severity))
            << ", \"location\": " << json_quote(f.location)
            << ", \"message\": " << json_quote(f.message) << "}";
    }
    if (!findings.empty()) {
        oss << "\n  ";
    }
    oss << "]\n}\n";
    return oss.str();
}

std::string format_findings_sarif(std::string_view target, const std::vector<Finding>& findings) {
    const auto& rules = rule_catalog();
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"$schema\": " << json_quote(kSarifSchemaUrl) << ",\n";
    oss << "  \"version\": \"2.1.0\",\n";
    oss << "  \"runs\": [\n";
    oss << "    {\n";
    oss << "      \"tool\": {\n";
    oss << "        \"driver\": {\n";
    oss << "          \"name\": " << json_quote(kToolName) << ",\n";
    oss << "          \"version\": " << json_quote(kToolVersion) << ",\n";
    oss << "          \"rules\": [";
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& r = rules[i];
        oss << (i == 0 ? "\n" : ",\n")
            << "            {\n"
            << "              \"id\": " << json_quote(r.id) << ",\n"
            << "              \"name\": " << json_quote(r.name) << ",\n"
            << "              \"shortDescription\": {\"text\": " << json_quote(r.short_description) << "},\n"
            << "              \"help\": {\"text\": " << json_quote(r.help) << "},\n"
            << "              \"defaultConfiguration\": {\"level\": "
            << json_quote(severity_to_sarif_level(r.default_severity)) << "}\n"
            << "            }";
    }
    oss << "\n          ]\n";
    oss << "        }\n";
    oss << "      },\n";
    oss << "      \"results\": [";
    for (std::size_t i = 0; i < findings.size(); ++i) {
        const auto& f = findings[i];
        oss << (i == 0 ? "\n" : ",\n")
            << "        {\n"
            << "          \"ruleId\": " << json_quote(f.rule_id) << ",\n"
            << "          \"level\": " << json_quote(severity_to_sarif_level(f.severity)) << ",\n"
            << "          \"message\": {\"text\": " << json_quote(f.message) << "},\n"
            << "          \"locations\": [\n"
            << "            {\n"
            << "              \"physicalLocation\": {\n"
            << "                \"artifactLocation\": {\"uri\": " << json_quote(target) << "}\n"
            << "              },\n"
            << "              \"logicalLocations\": [\n"
            << "                {\"fullyQualifiedName\": " << json_quote(f.location) << "}\n"
            << "              ]\n"
            << "            }\n"
            << "          ]\n"
            << "        }";
    }
    if (!findings.empty()) {
        oss << "\n      ";
    }
    oss << "]\n";
    oss << "    }\n";
    oss << "  ]\n";
    oss << "}\n";
    return oss.str();
}

std::string format_rules_text() {
    std::ostringstream oss;
    for (const auto& r : rule_catalog()) {
        oss << r.id << " [" << severity_to_string(r.default_severity) << "] "
            << r.name << ": " << r.short_description << "\n";
    }
    return oss.str();
}

std::string format_rules_json() {
    const auto& rules = rule_catalog();
    std::ostringstream oss;
    oss << "{\n  \"rules\": [";
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& r = rules[i];
        oss << (i == 0 ? "\n" : ",\n")
            << "    {\"id\": " << json_quote(r.id)
            << ", \"name\": " << json_quote(r.name)
            << ", \"severity\": " << json_quote(severity_to_string(r.default_severity))
            << ", \"shortDescription\": " << json_quote(r.short_description)
            << ", \"help\": " << json_quote(r.help) << "}";
    }
    oss << "\n  ]\n}\n";
    return oss.str();
}

std::string format_demo_text(const std::vector<DemoScenarioResult>& results) {
    std::ostringstream oss;
    for (const auto& r : results) {
        oss << "== " << r.name << " ==\n"
            << "  " << r.description << "\n"
            << "  findings: total=" << r.counts.total()
            << " error=" << r.counts.errors
            << " warning=" << r.counts.warnings << "\n";
        if (r.has_lifecycle) {
            oss << "  lifecycle: tracked=" << r.lifecycle.tracked_nodes
                << " released=" << r.lifecycle.released_nodes
                << " live=" << r.lifecycle.live_nodes
                << " double_release=" << r.lifecycle.double_release_count
                << " contract_violations=" << r.lifecycle.contract_violations << "\n";
        }
        for (const auto& f : r.findings) {
            oss << "    [" << severity_to_string(f.severity) << "] "
                << f.rule_id << " " << f.location << ": " << f.message << "\n";
        }
    }
    return oss.str();
}

std::string format_demo_json(const std::vector<DemoScenarioResult>& results) {
    std::ostringstream oss;
    oss << "{\n  \"tool\": " << json_quote(kToolName)
        << ",\n  \"version\": " << json_quote(kToolVersion)
        << ",\n  \"scenarios\": [";
    for (std::size_t i = 0; i < results.size(); ++i) {
        const auto& r = results[i];
        oss << (i == 0 ? "\n" : ",\n")
            << "    {\n"
            << "      \"name\": " << json_quote(r.name) << ",\n"
            << "      \"description\": " << json_quote(r.description) << ",\n"
            << "      \"summary\": {\"total\": " << r.counts.total()
            << ", \"error\": " << r.counts.errors
            << ", \"warning\": " << r.counts.warnings
            << ", \"note\": " << r.counts.notes << "}";
        if (r.has_lifecycle) {
            oss << ",\n      \"lifecycle\": {\"tracked\": " << r.lifecycle.tracked_nodes
                << ", \"released\": " << r.lifecycle.released_nodes
                << ", \"live\": " << r.lifecycle.live_nodes
                << ", \"double_release\": " << r.lifecycle.double_release_count
                << ", \"contract_violations\": " << r.lifecycle.contract_violations
                << ", \"leaked\": [";
            for (std::size_t j = 0; j < r.lifecycle.leaked_labels.size(); ++j) {
                oss << (j == 0 ? "" : ", ") << json_quote(r.lifecycle.leaked_labels[j]);
            }
            oss << "]}";
        }
        oss << ",\n      \"findings\": [";
        for (std::size_t j = 0; j < r.findings.size(); ++j) {
            const auto& f = r.findings[j];
            oss << (j == 0 ? "" : ", ")
                << "{\"ruleId\": " << json_quote(f.rule_id)
                << ", \"severity\": " << json_quote(severity_to_string(f.severity))
                << ", \"location\": " << json_quote(f.location)
                << ", \"message\": " << json_quote(f.message) << "}";
        }
        oss << "]\n    }";
    }
    oss << "\n  ]\n}\n";
    return oss.str();
}

} // namespace arrow_cdata_guard
