#include "arrow_cdata_guard/schema_validator.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace arrow_cdata_guard {
namespace {

bool parse_strict_positive_int64(std::string_view s, int64_t& out) {
    if (s.empty()) {
        return false;
    }
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    int64_t val = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size() || val <= 0) {
        return false;
    }
    out = val;
    return true;
}

bool parse_strict_int(std::string_view s, int& out) {
    if (s.empty()) {
        return false;
    }
    std::size_t idx = 0;
    if (s[0] == '-') {
        if (s.size() == 1) {
            return false;
        }
        idx = 1;
    }
    for (std::size_t i = idx; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    int val = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return false;
    }
    out = val;
    return true;
}

bool parse_union_type_ids(std::string_view s, std::vector<int>& ids, std::string& err) {
    if (s.empty()) {
        err = "union format requires at least one type ID after ':'";
        return false;
    }
    std::unordered_set<int> seen;
    std::size_t pos = 0;
    while (true) {
        const std::size_t comma = s.find(',', pos);
        const std::string_view tok =
            comma == std::string_view::npos ? s.substr(pos) : s.substr(pos, comma - pos);
        if (tok.empty()) {
            err = "empty type ID in union format string";
            return false;
        }
        for (char c : tok) {
            if (c < '0' || c > '9') {
                err = "union type ID must be a non-negative decimal integer in [0, 127]";
                return false;
            }
        }
        int id = 0;
        if (!parse_strict_int(tok, id) || id < 0 || id > 127) {
            err = "union type ID out of range [0, 127]";
            return false;
        }
        if (!seen.insert(id).second) {
            err = "duplicate union type ID: " + std::to_string(id);
            return false;
        }
        ids.push_back(id);
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }
    return true;
}

int32_t read_i32_host_unaligned(const std::uint8_t* p) noexcept {
    // Arrow C Data Interface metadata uses host-endian int32 lengths (little-endian on x86/x64/ARM64 LE).
    uint32_t v = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16) |
                 (static_cast<uint32_t>(p[3]) << 24);
    int32_t out = 0;
    std::memcpy(&out, &v, sizeof(out));
    return out;
}

void validate_schema_semantics(const ParsedFormat& pf,
                               int64_t flags,
                               int64_t n_children,
                               bool has_dictionary,
                               const std::string& loc,
                               std::vector<Finding>& findings) {
    if ((flags & ~kArrowFlagAllKnown) != 0) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowSchema.flags contains unknown bits: " + std::to_string(flags));
    }
    if ((flags & ARROW_FLAG_DICTIONARY_ORDERED) != 0 && !has_dictionary) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ARROW_FLAG_DICTIONARY_ORDERED is set without a dictionary schema");
    }
    if ((flags & ARROW_FLAG_MAP_KEYS_SORTED) != 0 && pf.valid && pf.kind != FormatKind::Map) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ARROW_FLAG_MAP_KEYS_SORTED is set on non-map format '" + pf.raw + "'");
    }
    if (has_dictionary && pf.valid && !is_integer_format(pf.kind)) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "dictionary-encoded ArrowSchema index format must be an integer type, got '" +
                        pf.raw + "'");
    }

    if (!pf.valid) {
        return;
    }

    if (pf.expected_children >= 0 && n_children != pf.expected_children) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "format '" + pf.raw + "' expects " + std::to_string(pf.expected_children) +
                        " children, got " + std::to_string(n_children));
    }
}

void validate_map_child_abi(const ParsedFormat& child_pf,
                            int64_t child_flags,
                            int64_t child_n_children,
                            bool key_is_nullable,
                            const std::string& loc,
                            std::vector<Finding>& findings) {
    if (!child_pf.valid || child_pf.kind != FormatKind::Struct || child_n_children != 2) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "map (+m) child must be a struct (+s) with exactly 2 children (key, value)");
        return;
    }
    if ((child_flags & ARROW_FLAG_NULLABLE) != 0) {
        add_finding(findings,
                    "ACG003",
                    loc + ".children[0]",
                    "map (+m) entries struct must not have ARROW_FLAG_NULLABLE set");
    }
    if (key_is_nullable) {
        add_finding(findings,
                    "ACG003",
                    loc + ".children[0].children[0]",
                    "map (+m) key field must not have ARROW_FLAG_NULLABLE set");
    }
}

void validate_schema_impl(const ArrowSchema* schema,
                          std::vector<Finding>& findings,
                          const ValidationOptions& options,
                          const std::string& loc,
                          std::vector<const ArrowSchema*>& active_stack,
                          std::vector<const ArrowSchema*>& seen_nodes,
                          std::size_t depth) {
    if (schema == nullptr) {
        add_finding(findings, "ACG001", loc, "null ArrowSchema pointer");
        return;
    }
    if (depth > options.max_depth) {
        add_finding(findings,
                    "ACG009",
                    loc,
                    "ArrowSchema recursion depth exceeded max_depth=" +
                        std::to_string(options.max_depth));
        return;
    }
    if (std::find(active_stack.begin(), active_stack.end(), schema) != active_stack.end()) {
        add_finding(findings, "ACG009", loc, "cycle detected in ArrowSchema pointer graph");
        return;
    }
    if (std::find(seen_nodes.begin(), seen_nodes.end(), schema) != seen_nodes.end()) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "duplicate ArrowSchema pointer shared across nodes (double-release risk)");
        return;
    }
    if (schema->release == nullptr) {
        add_finding(findings,
                    "ACG001",
                    loc,
                    "ArrowSchema.release is nullptr (released or uninitialized schema)");
        return;
    }

    active_stack.push_back(schema);
    seen_nodes.push_back(schema);

    ParsedFormat pf;
    if (schema->format == nullptr) {
        add_finding(findings, "ACG002", loc, "ArrowSchema.format is nullptr");
    } else {
        pf = parse_format_string(schema->format);
        if (!pf.valid) {
            add_finding(findings, "ACG002", loc, pf.error);
        }
    }

    if (schema->metadata != nullptr) {
        const auto total_len = measure_metadata_wire_length(schema->metadata);
        if (!total_len.has_value()) {
            add_finding(findings,
                        "ACG008",
                        loc,
                        "ArrowSchema.metadata wire format is malformed, negative-length, or exceeds safety bound");
        } else {
            BufferSpan span{reinterpret_cast<const std::uint8_t*>(schema->metadata), *total_len};
            auto meta = parse_metadata_wire(span);
            if (!meta.ok) {
                add_finding(findings, "ACG008", loc, meta.error);
            }
        }
    }

    if (schema->n_children < 0) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowSchema.n_children is negative: " + std::to_string(schema->n_children));
    } else if (schema->n_children > 0 && schema->children == nullptr) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowSchema.children is nullptr while n_children=" +
                        std::to_string(schema->n_children));
    }

    validate_schema_semantics(
        pf, schema->flags, schema->n_children, schema->dictionary != nullptr, loc, findings);

    if (pf.valid && pf.kind == FormatKind::Map && schema->n_children == 1 &&
        schema->children != nullptr && schema->children[0] != nullptr &&
        schema->children[0]->release != nullptr && schema->children[0]->format != nullptr) {
        const ArrowSchema* entry = schema->children[0];
        ParsedFormat entry_pf = parse_format_string(entry->format);
        bool key_nullable = false;
        if (entry->n_children == 2 && entry->children != nullptr && entry->children[0] != nullptr) {
            key_nullable = (entry->children[0]->flags & ARROW_FLAG_NULLABLE) != 0;
        }
        validate_map_child_abi(
            entry_pf, entry->flags, entry->n_children, key_nullable, loc, findings);
    }

    if (schema->n_children > 0 && schema->children != nullptr) {
        for (int64_t i = 0; i < schema->n_children; ++i) {
            const std::string child_loc = loc + ".children[" + std::to_string(i) + "]";
            if (schema->children[i] == nullptr) {
                add_finding(findings, "ACG003", child_loc, "null child ArrowSchema pointer");
                continue;
            }
            validate_schema_impl(
                schema->children[i], findings, options, child_loc, active_stack, seen_nodes, depth + 1);
        }
    }

    if (schema->dictionary != nullptr) {
        validate_schema_impl(schema->dictionary,
                             findings,
                             options,
                             loc + ".dictionary",
                             active_stack,
                             seen_nodes,
                             depth + 1);
    }

    active_stack.pop_back();
}

void validate_schema_desc_impl(const SchemaDescriptor& schema,
                               std::vector<Finding>& findings,
                               const ValidationOptions& options,
                               const std::string& loc,
                               const std::unordered_map<std::string, const SchemaDescriptor*>& by_id,
                               std::vector<std::string>& active_ids,
                               std::size_t depth) {
    if (depth > options.max_depth) {
        add_finding(findings,
                    "ACG009",
                    loc,
                    "schema recursion depth exceeded max_depth=" +
                        std::to_string(options.max_depth));
        return;
    }
    if (!schema.id.empty()) {
        if (std::find(active_ids.begin(), active_ids.end(), schema.id) != active_ids.end()) {
            add_finding(findings,
                        "ACG009",
                        loc,
                        "cycle detected in schema graph at id '" + schema.id + "'");
            return;
        }
        active_ids.push_back(schema.id);
    }

    if (schema.released) {
        add_finding(findings,
                    "ACG001",
                    loc,
                    "schema is marked released (release == nullptr)");
        if (!schema.id.empty()) {
            active_ids.pop_back();
        }
        return;
    }

    ParsedFormat pf = parse_format_string(schema.format);
    if (!pf.valid) {
        add_finding(findings, "ACG002", loc, pf.error);
    }

    if (schema.metadata_bytes.has_value()) {
        const auto& bytes = *schema.metadata_bytes;
        BufferSpan span{bytes.empty() ? nullptr : bytes.data(), bytes.size()};
        auto meta = parse_metadata_wire(span);
        if (!meta.ok) {
            add_finding(findings, "ACG008", loc, meta.error);
        }
    }

    const int64_t actual_children =
        static_cast<int64_t>(schema.children.size() + schema.child_refs.size());
    const int64_t effective_n_children =
        schema.declared_n_children.has_value() ? *schema.declared_n_children : actual_children;

    if (effective_n_children < 0) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "n_children is negative: " + std::to_string(effective_n_children));
    } else if (effective_n_children > 0 && schema.children_is_null) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "children array is null while n_children=" +
                        std::to_string(effective_n_children));
    } else if (schema.declared_n_children.has_value() && actual_children != *schema.declared_n_children) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "declared n_children=" + std::to_string(*schema.declared_n_children) +
                        " does not match provided child count=" + std::to_string(actual_children));
    }

    const bool has_dict = schema.dictionary.has_value() && !schema.dictionary->empty();
    validate_schema_semantics(pf, schema.flags, effective_n_children, has_dict, loc, findings);

    if (pf.valid && pf.kind == FormatKind::Map && schema.children.size() == 1 &&
        schema.child_refs.empty()) {
        const auto& entry = schema.children[0];
        ParsedFormat entry_pf = parse_format_string(entry.format);
        const int64_t entry_n =
            entry.declared_n_children.has_value()
                ? *entry.declared_n_children
                : static_cast<int64_t>(entry.children.size() + entry.child_refs.size());
        bool key_nullable = false;
        if (!entry.children.empty()) {
            key_nullable = (entry.children[0].flags & ARROW_FLAG_NULLABLE) != 0;
        }
        validate_map_child_abi(entry_pf, entry.flags, entry_n, key_nullable, loc, findings);
    }

    // Check duplicate child_refs in same node
    std::unordered_set<std::string> sibling_refs;
    for (std::size_t i = 0; i < schema.child_refs.size(); ++i) {
        const std::string& ref = schema.child_refs[i];
        const std::string child_loc = loc + ".child_refs[" + std::to_string(i) + "]";
        if (!sibling_refs.insert(ref).second) {
            add_finding(findings,
                        "ACG003",
                        child_loc,
                        "duplicate child schema ref '" + ref + "' (double-release risk)");
            continue;
        }
        auto it = by_id.find(ref);
        if (it == by_id.end()) {
            add_finding(findings,
                        "ACG003",
                        child_loc,
                        "unresolved schema child_ref '" + ref + "'");
            continue;
        }
        validate_schema_desc_impl(
            *it->second, findings, options, child_loc, by_id, active_ids, depth + 1);
    }

    for (std::size_t i = 0; i < schema.children.size(); ++i) {
        validate_schema_desc_impl(schema.children[i],
                                  findings,
                                  options,
                                  loc + ".children[" + std::to_string(i) + "]",
                                  by_id,
                                  active_ids,
                                  depth + 1);
    }

    if (has_dict) {
        validate_schema_desc_impl((*schema.dictionary)[0],
                                  findings,
                                  options,
                                  loc + ".dictionary",
                                  by_id,
                                  active_ids,
                                  depth + 1);
    }

    if (!schema.id.empty()) {
        active_ids.pop_back();
    }
}

} // namespace

ParsedFormat parse_format_string(std::string_view fmt) {
    ParsedFormat pf;
    pf.raw = std::string(fmt);

    if (fmt.empty()) {
        pf.error = "format string is empty";
        return pf;
    }

    // Single-character primitives and variable-length binary/utf8
    if (fmt.size() == 1) {
        pf.valid = true;
        pf.expected_children = 0;
        switch (fmt[0]) {
            case 'n': pf.kind = FormatKind::Null; pf.expected_buffers = 0; return pf;
            case 'b': pf.kind = FormatKind::Bool; pf.expected_buffers = 2; return pf;
            case 'c': pf.kind = FormatKind::Int8; pf.expected_buffers = 2; pf.fixed_byte_width = 1; return pf;
            case 'C': pf.kind = FormatKind::UInt8; pf.expected_buffers = 2; pf.fixed_byte_width = 1; return pf;
            case 's': pf.kind = FormatKind::Int16; pf.expected_buffers = 2; pf.fixed_byte_width = 2; return pf;
            case 'S': pf.kind = FormatKind::UInt16; pf.expected_buffers = 2; pf.fixed_byte_width = 2; return pf;
            case 'i': pf.kind = FormatKind::Int32; pf.expected_buffers = 2; pf.fixed_byte_width = 4; return pf;
            case 'I': pf.kind = FormatKind::UInt32; pf.expected_buffers = 2; pf.fixed_byte_width = 4; return pf;
            case 'l': pf.kind = FormatKind::Int64; pf.expected_buffers = 2; pf.fixed_byte_width = 8; return pf;
            case 'L': pf.kind = FormatKind::UInt64; pf.expected_buffers = 2; pf.fixed_byte_width = 8; return pf;
            case 'e': pf.kind = FormatKind::Float16; pf.expected_buffers = 2; pf.fixed_byte_width = 2; return pf;
            case 'f': pf.kind = FormatKind::Float32; pf.expected_buffers = 2; pf.fixed_byte_width = 4; return pf;
            case 'g': pf.kind = FormatKind::Float64; pf.expected_buffers = 2; pf.fixed_byte_width = 8; return pf;
            case 'z': pf.kind = FormatKind::Binary; pf.expected_buffers = 3; return pf;
            case 'Z': pf.kind = FormatKind::LargeBinary; pf.expected_buffers = 3; return pf;
            case 'u': pf.kind = FormatKind::Utf8; pf.expected_buffers = 3; return pf;
            case 'U': pf.kind = FormatKind::LargeUtf8; pf.expected_buffers = 3; return pf;
            default:
                pf.valid = false;
                pf.error = "unrecognized format string: '" + pf.raw + "'";
                return pf;
        }
    }

    // Binary / UTF-8 view
    if (fmt == "vz") {
        pf.valid = true;
        pf.kind = FormatKind::BinaryView;
        pf.expected_buffers = 3;
        pf.variadic_buffers = true;
        pf.expected_children = 0;
        return pf;
    }
    if (fmt == "vu") {
        pf.valid = true;
        pf.kind = FormatKind::Utf8View;
        pf.expected_buffers = 3;
        pf.variadic_buffers = true;
        pf.expected_children = 0;
        return pf;
    }

    // Fixed-size binary: w:N
    if (fmt.size() >= 2 && fmt[0] == 'w' && fmt[1] == ':') {
        int64_t width = 0;
        if (!parse_strict_positive_int64(fmt.substr(2), width)) {
            pf.error = "invalid fixed-size binary width in format '" + pf.raw + "'";
            return pf;
        }
        pf.valid = true;
        pf.kind = FormatKind::FixedSizeBinary;
        pf.expected_buffers = 2;
        pf.expected_children = 0;
        pf.fixed_byte_width = static_cast<std::size_t>(width);
        return pf;
    }

    // Decimal: d:P,S[,B]
    if (fmt.size() >= 2 && fmt[0] == 'd' && fmt[1] == ':') {
        const std::string_view params = fmt.substr(2);
        const std::size_t c1 = params.find(',');
        if (c1 == std::string_view::npos) {
            pf.error = "decimal format requires precision,scale in '" + pf.raw + "'";
            return pf;
        }
        const std::string_view p_str = params.substr(0, c1);
        const std::string_view rest = params.substr(c1 + 1);
        const std::size_t c2 = rest.find(',');
        std::string_view s_str = rest;
        std::string_view b_str;
        if (c2 != std::string_view::npos) {
            s_str = rest.substr(0, c2);
            b_str = rest.substr(c2 + 1);
            if (b_str.find(',') != std::string_view::npos || b_str.empty()) {
                pf.error = "malformed decimal bitwidth in '" + pf.raw + "'";
                return pf;
            }
        }
        int precision = 0;
        int scale = 0;
        int bitwidth = 128;
        if (!parse_strict_int(p_str, precision) || !parse_strict_int(s_str, scale)) {
            pf.error = "invalid decimal precision or scale in '" + pf.raw + "'";
            return pf;
        }
        if (c2 != std::string_view::npos && !parse_strict_int(b_str, bitwidth)) {
            pf.error = "invalid decimal bitwidth in '" + pf.raw + "'";
            return pf;
        }
        int max_precision = 0;
        if (bitwidth == 32) {
            max_precision = 9;
        } else if (bitwidth == 64) {
            max_precision = 18;
        } else if (bitwidth == 128) {
            max_precision = 38;
        } else if (bitwidth == 256) {
            max_precision = 76;
        } else {
            pf.error = "unsupported decimal bitwidth (must be 32, 64, 128, or 256): '" + pf.raw + "'";
            return pf;
        }
        if (precision < 1 || precision > max_precision) {
            pf.error = "decimal precision out of range [1, " + std::to_string(max_precision) +
                       "] for bitwidth " + std::to_string(bitwidth);
            return pf;
        }
        if (scale < -128 || scale > 128 || scale > precision) {
            pf.error = "decimal scale out of supported range or exceeds precision in '" + pf.raw + "'";
            return pf;
        }
        pf.valid = true;
        pf.kind = FormatKind::Decimal;
        pf.expected_buffers = 2;
        pf.expected_children = 0;
        pf.decimal_precision = precision;
        pf.decimal_scale = scale;
        pf.decimal_bitwidth = bitwidth;
        pf.fixed_byte_width = static_cast<std::size_t>(bitwidth / 8);
        return pf;
    }

    // Temporal types starting with 't'
    if (fmt[0] == 't') {
        if (fmt == "tdD") {
            pf.valid = true; pf.kind = FormatKind::Date32; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 4; return pf;
        }
        if (fmt == "tdm") {
            pf.valid = true; pf.kind = FormatKind::Date64; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 8; return pf;
        }
        if (fmt == "tts" || fmt == "ttm") {
            pf.valid = true; pf.kind = FormatKind::Time32; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 4; return pf;
        }
        if (fmt == "ttu" || fmt == "ttn") {
            pf.valid = true; pf.kind = FormatKind::Time64; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 8; return pf;
        }
        if (fmt.size() >= 4 && fmt[1] == 's' && fmt[3] == ':' &&
            (fmt[2] == 's' || fmt[2] == 'm' || fmt[2] == 'u' || fmt[2] == 'n')) {
            const std::string_view tz = fmt.substr(4);
            for (unsigned char c : tz) {
                if (c < 0x20u || c == 0x7Fu) {
                    pf.error = "timestamp timezone contains control characters in '" + pf.raw + "'";
                    return pf;
                }
            }
            pf.valid = true;
            pf.kind = FormatKind::Timestamp;
            pf.expected_buffers = 2;
            pf.expected_children = 0;
            pf.fixed_byte_width = 8;
            pf.timezone = std::string(tz);
            return pf;
        }
        if (fmt == "tDs" || fmt == "tDm" || fmt == "tDu" || fmt == "tDn") {
            pf.valid = true; pf.kind = FormatKind::Duration; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 8; return pf;
        }
        if (fmt == "tiM") {
            pf.valid = true; pf.kind = FormatKind::IntervalMonth; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 4; return pf;
        }
        if (fmt == "tiD") {
            pf.valid = true; pf.kind = FormatKind::IntervalDayTime; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 8; return pf;
        }
        if (fmt == "tin") {
            pf.valid = true; pf.kind = FormatKind::IntervalMonthDayNano; pf.expected_buffers = 2; pf.expected_children = 0; pf.fixed_byte_width = 16; return pf;
        }
        pf.error = "unrecognized temporal format string: '" + pf.raw + "'";
        return pf;
    }

    // Nested types starting with '+'
    if (fmt[0] == '+') {
        if (fmt == "+l") {
            pf.valid = true; pf.kind = FormatKind::List; pf.expected_buffers = 2; pf.expected_children = 1; return pf;
        }
        if (fmt == "+L") {
            pf.valid = true; pf.kind = FormatKind::LargeList; pf.expected_buffers = 2; pf.expected_children = 1; return pf;
        }
        if (fmt == "+s") {
            pf.valid = true; pf.kind = FormatKind::Struct; pf.expected_buffers = 1; pf.expected_children = -1; return pf;
        }
        if (fmt == "+m") {
            pf.valid = true; pf.kind = FormatKind::Map; pf.expected_buffers = 2; pf.expected_children = 1; return pf;
        }
        if (fmt.size() >= 3 && fmt[1] == 'w' && fmt[2] == ':') {
            int64_t list_size = 0;
            if (!parse_strict_positive_int64(fmt.substr(3), list_size)) {
                pf.error = "invalid fixed-size list size in format '" + pf.raw + "'";
                return pf;
            }
            pf.valid = true;
            pf.kind = FormatKind::FixedSizeList;
            pf.expected_buffers = 1;
            pf.expected_children = 1;
            pf.fixed_list_size = list_size;
            return pf;
        }
        if (fmt.rfind("+us:", 0) == 0) {
            std::vector<int> ids;
            std::string err;
            if (!parse_union_type_ids(fmt.substr(4), ids, err)) {
                pf.error = err;
                return pf;
            }
            pf.valid = true;
            pf.kind = FormatKind::SparseUnion;
            pf.expected_buffers = 1;
            pf.expected_children = static_cast<int64_t>(ids.size());
            pf.union_type_ids = std::move(ids);
            return pf;
        }
        if (fmt.rfind("+ud:", 0) == 0) {
            std::vector<int> ids;
            std::string err;
            if (!parse_union_type_ids(fmt.substr(4), ids, err)) {
                pf.error = err;
                return pf;
            }
            pf.valid = true;
            pf.kind = FormatKind::DenseUnion;
            pf.expected_buffers = 2;
            pf.expected_children = static_cast<int64_t>(ids.size());
            pf.union_type_ids = std::move(ids);
            return pf;
        }
        if (fmt == "+vl" || fmt == "+vL" || fmt == "+r") {
            pf.unsupported = true;
            pf.error = "format string '" + pf.raw + "' is recognized in Arrow spec but unsupported by this validator build";
            return pf;
        }
        pf.error = "unrecognized nested format string: '" + pf.raw + "'";
        return pf;
    }

    pf.error = "unrecognized or unsupported format string: '" + pf.raw + "'";
    return pf;
}

bool is_integer_format(FormatKind kind) noexcept {
    switch (kind) {
        case FormatKind::Int8:
        case FormatKind::UInt8:
        case FormatKind::Int16:
        case FormatKind::UInt16:
        case FormatKind::Int32:
        case FormatKind::UInt32:
        case FormatKind::Int64:
        case FormatKind::UInt64:
            return true;
        default:
            return false;
    }
}

bool has_validity_bitmap(FormatKind kind) noexcept {
    return kind != FormatKind::Null && kind != FormatKind::SparseUnion &&
           kind != FormatKind::DenseUnion;
}

bool is_offset32_var_binary(FormatKind kind) noexcept {
    return kind == FormatKind::Binary || kind == FormatKind::Utf8;
}

bool is_offset64_var_binary(FormatKind kind) noexcept {
    return kind == FormatKind::LargeBinary || kind == FormatKind::LargeUtf8;
}

bool is_binary_view(FormatKind kind) noexcept {
    return kind == FormatKind::BinaryView || kind == FormatKind::Utf8View;
}

MetadataParseResult parse_metadata_wire(BufferSpan metadata) {
    MetadataParseResult res;
    if (metadata.data == nullptr || metadata.size_bytes < 4) {
        res.error = "metadata wire buffer truncated before 4-byte pair count";
        return res;
    }
    const int32_t pair_count = read_i32_host_unaligned(metadata.data);
    if (pair_count < 0) {
        res.error = "metadata pair count is negative: " + std::to_string(pair_count);
        return res;
    }
    std::size_t pos = 4;
    for (int32_t i = 0; i < pair_count; ++i) {
        if (metadata.size_bytes - pos < 4) {
            res.error = "metadata truncated before key length at entry " + std::to_string(i);
            return res;
        }
        const int32_t key_len = read_i32_host_unaligned(metadata.data + pos);
        pos += 4;
        if (key_len < 0) {
            res.error = "negative metadata key length at entry " + std::to_string(i);
            return res;
        }
        if (static_cast<std::size_t>(key_len) > metadata.size_bytes - pos) {
            res.error = "metadata key length exceeds buffer bounds at entry " + std::to_string(i);
            return res;
        }
        std::string key(reinterpret_cast<const char*>(metadata.data + pos),
                        static_cast<std::size_t>(key_len));
        pos += static_cast<std::size_t>(key_len);

        if (metadata.size_bytes - pos < 4) {
            res.error = "metadata truncated before value length at entry " + std::to_string(i);
            return res;
        }
        const int32_t val_len = read_i32_host_unaligned(metadata.data + pos);
        pos += 4;
        if (val_len < 0) {
            res.error = "negative metadata value length at entry " + std::to_string(i);
            return res;
        }
        if (static_cast<std::size_t>(val_len) > metadata.size_bytes - pos) {
            res.error = "metadata value length exceeds buffer bounds at entry " + std::to_string(i);
            return res;
        }
        std::string val(reinterpret_cast<const char*>(metadata.data + pos),
                        static_cast<std::size_t>(val_len));
        pos += static_cast<std::size_t>(val_len);

        res.entries.emplace_back(std::move(key), std::move(val));
    }

    if (pos != metadata.size_bytes) {
        res.error = "metadata contains " + std::to_string(metadata.size_bytes - pos) +
                    " trailing unconsumed bytes";
        return res;
    }
    res.ok = true;
    return res;
}

std::optional<std::size_t> measure_metadata_wire_length(const char* metadata,
                                                        std::size_t max_bytes) {
    if (metadata == nullptr || max_bytes < 4) {
        return std::nullopt;
    }
    const auto* p = reinterpret_cast<const std::uint8_t*>(metadata);
    const int32_t pair_count = read_i32_host_unaligned(p);
    if (pair_count < 0) {
        return std::nullopt;
    }
    std::size_t pos = 4;
    for (int32_t i = 0; i < pair_count; ++i) {
        if (max_bytes - pos < 4) {
            return std::nullopt;
        }
        const int32_t key_len = read_i32_host_unaligned(p + pos);
        pos += 4;
        if (key_len < 0 || static_cast<std::size_t>(key_len) > max_bytes - pos) {
            return std::nullopt;
        }
        pos += static_cast<std::size_t>(key_len);
        if (max_bytes - pos < 4) {
            return std::nullopt;
        }
        const int32_t val_len = read_i32_host_unaligned(p + pos);
        pos += 4;
        if (val_len < 0 || static_cast<std::size_t>(val_len) > max_bytes - pos) {
            return std::nullopt;
        }
        pos += static_cast<std::size_t>(val_len);
    }
    return pos;
}

void validate_schema(const ArrowSchema* schema,
                     std::vector<Finding>& findings,
                     const ValidationOptions& options,
                     std::string_view root_location) {
    std::vector<const ArrowSchema*> active_stack;
    std::vector<const ArrowSchema*> seen_nodes;
    validate_schema_impl(
        schema, findings, options, std::string(root_location), active_stack, seen_nodes, 0);
}

void validate_schema_descriptor(const SchemaDescriptor& schema,
                                std::vector<Finding>& findings,
                                const ValidationOptions& options,
                                std::string_view root_location) {
    std::unordered_map<std::string, const SchemaDescriptor*> by_id;
    if (!schema.id.empty()) {
        by_id.emplace(schema.id, &schema);
    }
    std::vector<std::string> active_ids;
    validate_schema_desc_impl(
        schema, findings, options, std::string(root_location), by_id, active_ids, 0);
}

void validate_schema_graph(const std::vector<SchemaDescriptor>& schemas,
                           std::vector<Finding>& findings,
                           const ValidationOptions& options) {
    std::unordered_map<std::string, const SchemaDescriptor*> by_id;
    for (std::size_t i = 0; i < schemas.size(); ++i) {
        if (!schemas[i].id.empty()) {
            auto [it, inserted] = by_id.emplace(schemas[i].id, &schemas[i]);
            if (!inserted) {
                add_finding(findings,
                            "ACG003",
                            "schemas[" + std::to_string(i) + "]",
                            "duplicate schema id '" + schemas[i].id + "'");
            }
        }
    }
    for (std::size_t i = 0; i < schemas.size(); ++i) {
        const std::string loc = schemas[i].name.empty()
                                    ? ("schemas[" + std::to_string(i) + "]")
                                    : ("schemas." + schemas[i].name);
        std::vector<std::string> active_ids;
        validate_schema_desc_impl(schemas[i], findings, options, loc, by_id, active_ids, 0);
    }
}

} // namespace arrow_cdata_guard
