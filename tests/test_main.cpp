#include "arrow_cdata_guard/abi.hpp"
#include "arrow_cdata_guard/analyzer.hpp"
#include "arrow_cdata_guard/array_validator.hpp"
#include "arrow_cdata_guard/diagnostics.hpp"
#include "arrow_cdata_guard/json.hpp"
#include "arrow_cdata_guard/lifecycle_guard.hpp"
#include "arrow_cdata_guard/schema_validator.hpp"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

using namespace arrow_cdata_guard;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* expr, const char* test_name) {
    if (!cond) {
        std::cerr << "FAIL [" << test_name << "]: " << expr << "\n";
        ++g_failed;
    }
}

#define EXPECT(cond) check((cond), #cond, current_test)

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

void buggy_no_clear_release_schema(ArrowSchema*) {
    // Intentionally fails to set release = nullptr.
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
    if (s->dictionary != nullptr && s->dictionary->release != nullptr) {
        s->dictionary->release(s->dictionary);
    }
    s->release = nullptr;
}

void leaky_parent_release_schema(ArrowSchema* s) {
    if (s != nullptr) {
        s->release = nullptr;
    }
}

bool has_rule(const std::vector<Finding>& findings, std::string_view rule_id) {
    for (const auto& f : findings) {
        if (f.rule_id == rule_id) {
            return true;
        }
    }
    return false;
}

std::vector<uint8_t> encode_meta(const std::vector<std::pair<std::string, std::string>>& kvs) {
    std::vector<uint8_t> out;
    auto push_i32 = [&](int32_t v) {
        uint32_t u = 0;
        std::memcpy(&u, &v, sizeof(u));
        out.push_back(static_cast<uint8_t>(u & 0xFFu));
        out.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>((u >> 16) & 0xFFu));
        out.push_back(static_cast<uint8_t>((u >> 24) & 0xFFu));
    };
    push_i32(static_cast<int32_t>(kvs.size()));
    for (const auto& [k, v] : kvs) {
        push_i32(static_cast<int32_t>(k.size()));
        out.insert(out.end(), k.begin(), k.end());
        push_i32(static_cast<int32_t>(v.size()));
        out.insert(out.end(), v.begin(), v.end());
    }
    return out;
}

void test_abi_layout() {
    const char* current_test = "abi_layout";
    EXPECT(sizeof(int64_t) == 8);
    EXPECT(sizeof(int32_t) == 4);
    EXPECT(std::is_standard_layout_v<ArrowSchema>);
    EXPECT(std::is_standard_layout_v<ArrowArray>);
    EXPECT(std::is_standard_layout_v<ArrowArrayStream>);
    EXPECT(ARROW_FLAG_DICTIONARY_ORDERED == 1);
    EXPECT(ARROW_FLAG_NULLABLE == 2);
    EXPECT(ARROW_FLAG_MAP_KEYS_SORTED == 4);
    EXPECT(kArrowFlagAllKnown == 7);
    ++g_passed;
}

void test_format_valid_cases() {
    const char* current_test = "format_valid_cases";
    const char* valids[] = {
        "n", "b", "c", "C", "s", "S", "i", "I", "l", "L",
        "e", "f", "g", "z", "Z", "vz", "u", "U", "vu",
        "w:16", "w:1",
        "d:18,4", "d:9,2,32", "d:18,4,64", "d:38,10,128", "d:76,20,256", "d:10,-2",
        "tdD", "tdm", "tts", "ttm", "ttu", "ttn",
        "tss:", "tsm:UTC", "tsu:America/New_York", "tsn:Etc/UTC",
        "tDs", "tDm", "tDu", "tDn",
        "tiM", "tiD", "tin",
        "+l", "+L", "+s", "+w:4", "+m", "+us:0,1", "+ud:2,5,127",
    };
    for (const char* fmt : valids) {
        auto pf = parse_format_string(fmt);
        check(pf.valid, fmt, current_test);
        check(!pf.unsupported, fmt, current_test);
    }
    EXPECT(parse_format_string("n").expected_buffers == 0);
    EXPECT(parse_format_string("u").expected_buffers == 3);
    EXPECT(parse_format_string("vz").variadic_buffers);
    EXPECT(parse_format_string("+us:0,1").expected_buffers == 1);
    EXPECT(parse_format_string("+us:0,1").expected_children == 2);
    EXPECT(parse_format_string("+ud:0,1,2").expected_buffers == 2);
    EXPECT(parse_format_string("+ud:0,1,2").expected_children == 3);
    EXPECT(parse_format_string("d:18,4").decimal_bitwidth == 128);
    EXPECT(parse_format_string("d:18,4").fixed_byte_width == 16);
    ++g_passed;
}

void test_format_invalid_and_unsupported() {
    const char* current_test = "format_invalid_and_unsupported";
    const char* invalids[] = {
        "", "x", "bad:fmt", "w:0", "w:-4", "w:abc",
        "d:18", "d:0,0", "d:39,2", "d:10,2,48", "d:10,12", "d:10,2,128,1",
        "tsn", "tsq:UTC", "tdx", "ttx", "tDx", "tix",
        "+w:0", "+w:-2", "+us:", "+ud:1,1", "+ud:128", "+ud:-1", "+ud:1,", "+u",
    };
    for (const char* fmt : invalids) {
        auto pf = parse_format_string(fmt);
        check(!pf.valid, fmt, current_test);
    }
    // Explicitly recognized-but-unsupported codes must report unsupported == true and valid == false
    for (const char* fmt : {"+vl", "+vL", "+r"}) {
        auto pf = parse_format_string(fmt);
        check(!pf.valid, fmt, current_test);
        check(pf.unsupported, fmt, current_test);
    }
    ++g_passed;
}

void test_metadata_wire_format() {
    const char* current_test = "metadata_wire_format";
    auto good = encode_meta({{"ARROW:extension:name", "custom.id"}, {"k", "val"}});
    auto res = parse_metadata_wire({good.data(), good.size()});
    EXPECT(res.ok);
    EXPECT(res.entries.size() == 2);
    EXPECT(res.entries[0].first == "ARROW:extension:name");
    EXPECT(res.entries[0].second == "custom.id");

    // Empty metadata (0 pairs)
    auto empty = encode_meta({});
    EXPECT(parse_metadata_wire({empty.data(), empty.size()}).ok);

    // Truncated header (< 4 bytes)
    uint8_t short_hdr[2] = {0, 0};
    EXPECT(!parse_metadata_wire({short_hdr, sizeof(short_hdr)}).ok);

    // Negative pair count
    uint8_t neg_count[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    EXPECT(!parse_metadata_wire({neg_count, sizeof(neg_count)}).ok);

    // Key length overflows buffer
    uint8_t key_oob[8] = {1, 0, 0, 0, 100, 0, 0, 0};
    EXPECT(!parse_metadata_wire({key_oob, sizeof(key_oob)}).ok);

    // Negative value length
    uint8_t neg_val[13] = {1, 0, 0, 0, 1, 0, 0, 0, 'a', 0xFF, 0xFF, 0xFF, 0xFF};
    EXPECT(!parse_metadata_wire({neg_val, sizeof(neg_val)}).ok);

    // Trailing unconsumed byte
    good.push_back(0x00);
    EXPECT(!parse_metadata_wire({good.data(), good.size()}).ok);
    ++g_passed;
}

void test_schema_invariants_and_cycles() {
    const char* current_test = "schema_invariants_and_cycles";
    std::vector<Finding> findings;

    // Released schema
    ArrowSchema released{"i", "rel", nullptr, 0, 0, nullptr, nullptr, nullptr, nullptr};
    validate_schema(&released, findings);
    EXPECT(has_rule(findings, "ACG001"));

    // Invalid flags, negative n_children, null children with n_children > 0
    findings.clear();
    ArrowSchema bad_flags{"i", "f", nullptr, 16, -1, nullptr, nullptr, &noop_release_schema, nullptr};
    validate_schema(&bad_flags, findings);
    EXPECT(has_rule(findings, "ACG003"));

    findings.clear();
    ArrowSchema null_children{"+l", "lc", nullptr, 0, 1, nullptr, nullptr, &noop_release_schema, nullptr};
    validate_schema(&null_children, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Duplicate child pointer aliasing
    findings.clear();
    ArrowSchema shared_child{"i", "c", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* dup_arr[2] = {&shared_child, &shared_child};
    ArrowSchema dup_parent{"+s", "p", nullptr, 0, 2, dup_arr, nullptr, &noop_release_schema, nullptr};
    validate_schema(&dup_parent, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Self cycle
    findings.clear();
    ArrowSchema cycle{};
    ArrowSchema* cyc_children[1] = {&cycle};
    cycle = {"+l", "cyc", nullptr, 0, 1, cyc_children, nullptr, &noop_release_schema, nullptr};
    validate_schema(&cycle, findings);
    EXPECT(has_rule(findings, "ACG009"));

    // Valid map schema vs invalid nullable key
    findings.clear();
    ArrowSchema key_ok{"u", "key", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema val_ok{"i", "val", nullptr, ARROW_FLAG_NULLABLE, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* kv_ok[2] = {&key_ok, &val_ok};
    ArrowSchema entry_ok{"+s", "entries", nullptr, 0, 2, kv_ok, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* map_c_ok[1] = {&entry_ok};
    ArrowSchema map_ok{"+m", "dict_map", nullptr, ARROW_FLAG_MAP_KEYS_SORTED, 1, map_c_ok, nullptr, &noop_release_schema, nullptr};
    validate_schema(&map_ok, findings);
    EXPECT(findings.empty());

    findings.clear();
    key_ok.flags = ARROW_FLAG_NULLABLE;
    validate_schema(&map_ok, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Dictionary index must be integer
    findings.clear();
    ArrowSchema dict_vals{"u", "vals", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema dict_bad_idx{"f", "idx", nullptr, ARROW_FLAG_DICTIONARY_ORDERED, 0, nullptr, &dict_vals, &noop_release_schema, nullptr};
    validate_schema(&dict_bad_idx, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Depth limit check
    findings.clear();
    ArrowSchema leaf{"i", "leaf", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* l1_c[1] = {&leaf};
    ArrowSchema l1{"+l", "l1", nullptr, 0, 1, l1_c, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* l2_c[1] = {&l1};
    ArrowSchema l2{"+l", "l2", nullptr, 0, 1, l2_c, nullptr, &noop_release_schema, nullptr};
    ValidationOptions shallow;
    shallow.max_depth = 1;
    validate_schema(&l2, findings, shallow);
    EXPECT(has_rule(findings, "ACG009"));
    ++g_passed;
}

void test_array_bounds_offsets_bitmap_alignment() {
    const char* current_test = "array_bounds_offsets_bitmap_alignment";
    std::vector<Finding> findings;

    // Clean sliced int32 array with offset = 2, length = 3
    alignas(64) uint8_t bm[1] = {0b00010111}; // bit 3 is 0 (index 3 in [2,5) -> 1 null)
    alignas(64) int32_t vals[5] = {10, 20, 30, 0, 50};
    const void* bufs[2] = {bm, vals};
    std::size_t sizes[2] = {sizeof(bm), sizeof(vals)};
    ArrayBufferSizes bs{sizes, 2, nullptr, 0, nullptr};
    ArrowSchema s_i32{"i", "nums", nullptr, ARROW_FLAG_NULLABLE, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowArray a_i32{3, 1, 2, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_i32, &a_i32, findings, {64, 64, false}, &bs);
    EXPECT(findings.empty());

    // Wrong null_count
    findings.clear();
    a_i32.null_count = 0;
    validate_array(&s_i32, &a_i32, findings, {8, 64, false}, &bs);
    EXPECT(has_rule(findings, "ACG007"));

    // Offset + length overflow
    findings.clear();
    ArrowArray a_ovf{10, 0, std::numeric_limits<int64_t>::max() - 2, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_i32, &a_ovf, findings);
    EXPECT(has_rule(findings, "ACG004"));

    // Fixed-size binary multiplication overflow
    findings.clear();
    ArrowSchema s_fsb{"w:1000000000000", "blob", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowArray a_fsb{100000000, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_fsb, &a_fsb, findings, {8, 64, false}, &bs);
    EXPECT(has_rule(findings, "ACG004"));

    // Truncated values buffer
    findings.clear();
    std::size_t short_sizes[2] = {1, 8};
    ArrayBufferSizes short_bs{short_sizes, 2, nullptr, 0, nullptr};
    ArrowArray a_short{4, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_i32, &a_short, findings, {8, 64, false}, &short_bs);
    EXPECT(has_rule(findings, "ACG005"));

    // Non-monotonic / OOB utf8 offsets
    findings.clear();
    alignas(64) int32_t bad_off[4] = {0, 4, 2, 12};
    alignas(64) char str_data[6] = "hello";
    const void* str_bufs[3] = {nullptr, bad_off, str_data};
    std::size_t str_sizes[3] = {0, sizeof(bad_off), 5};
    ArrayBufferSizes str_bs{str_sizes, 3, nullptr, 0, nullptr};
    ArrowSchema s_utf8{"u", "txt", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowArray a_utf8{3, 0, 0, 3, 0, str_bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_utf8, &a_utf8, findings, {8, 64, false}, &str_bs);
    EXPECT(has_rule(findings, "ACG005"));

    // Misaligned buffer at 64-byte alignment
    findings.clear();
    alignas(64) uint8_t raw_storage[64] = {};
    const void* unaligned_bufs[2] = {nullptr, raw_storage + 8};
    std::size_t u_sizes[2] = {0, 16};
    ArrayBufferSizes u_bs{u_sizes, 2, nullptr, 0, nullptr};
    ArrowArray a_unaligned{4, 0, 0, 2, 0, unaligned_bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_i32, &a_unaligned, findings, {8, 64, false}, &u_bs);
    EXPECT(!has_rule(findings, "ACG006"));
    validate_array(&s_i32, &a_unaligned, findings, {64, 64, false}, &u_bs);
    EXPECT(has_rule(findings, "ACG006"));

    // BinaryView valid (1 variadic buffer => n_buffers = 4) vs invalid (2 buffers)
    findings.clear();
    ArrowSchema s_vu{"vu", "view", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    alignas(64) uint8_t views[32] = {};
    alignas(64) uint8_t variadic[16] = {};
    alignas(64) int64_t vsizes[1] = {16};
    const void* vu_bufs[4] = {nullptr, views, variadic, vsizes};
    std::size_t vu_sizes[4] = {0, sizeof(views), sizeof(variadic), sizeof(vsizes)};
    ArrayBufferSizes vu_bs{vu_sizes, 4, nullptr, 0, nullptr};
    ArrowArray a_vu{2, 0, 0, 4, 0, vu_bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&s_vu, &a_vu, findings, {64, 64, false}, &vu_bs);
    EXPECT(findings.empty());

    findings.clear();
    a_vu.n_buffers = 2;
    validate_array(&s_vu, &a_vu, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Dictionary pairing mismatch
    findings.clear();
    ArrowSchema dict_s{"u", "dict", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema idx_s{"i", "idx", nullptr, 0, 0, nullptr, &dict_s, &noop_release_schema, nullptr};
    ArrowArray idx_a{4, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    validate_array(&idx_s, &idx_a, findings);
    EXPECT(has_rule(findings, "ACG003"));

    // Struct child shorter than parent length
    findings.clear();
    ArrowSchema c_s{"i", "c", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
    ArrowSchema* scs[1] = {&c_s};
    ArrowSchema p_s{"+s", "p", nullptr, 0, 1, scs, nullptr, &noop_release_schema, nullptr};
    ArrowArray c_a{2, 0, 0, 2, 0, bufs, nullptr, nullptr, &noop_release_array, nullptr};
    ArrowArray* cas[1] = {&c_a};
    const void* p_bufs[1] = {nullptr};
    ArrowArray p_a{4, 0, 0, 1, 1, p_bufs, cas, nullptr, &noop_release_array, nullptr};
    validate_array(&p_s, &p_a, findings);
    EXPECT(has_rule(findings, "ACG004"));
    ++g_passed;
}

void test_lifecycle_guard() {
    const char* current_test = "lifecycle_guard";

    // Clean nested handoff
    {
        std::vector<Finding> findings;
        ArrowSchema child{"i", "c", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowSchema* ch[1] = {&child};
        ArrowSchema parent{"+l", "p", nullptr, 0, 1, ch, nullptr, &parent_release_children_schema, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_schema(&parent, "p", findings));
        EXPECT(guard.tracked_count() == 2);
        EXPECT(guard.live_count() == 2);
        parent.release(&parent);
        auto rep = guard.finalize(findings);
        EXPECT(findings.empty());
        EXPECT(rep.tracked_nodes == 2);
        EXPECT(rep.released_nodes == 2);
        EXPECT(rep.live_nodes == 0);
        EXPECT(rep.double_release_count == 0);
        EXPECT(rep.contract_violations == 0);
    }

    // Double-release intercepted safely
    {
        std::vector<Finding> findings;
        ArrowArray arr{0, 0, 0, 0, 0, nullptr, nullptr, nullptr, &noop_release_array, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_array(&arr, "arr", findings));
        auto saved = arr.release;
        saved(&arr);
        saved(&arr);
        auto rep = guard.finalize(findings);
        EXPECT(has_rule(findings, "ACG010"));
        EXPECT(rep.double_release_count == 1);
    }

    // Leaked child when parent omits releasing child
    {
        std::vector<Finding> findings;
        ArrowSchema child{"i", "item", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        ArrowSchema* ch[1] = {&child};
        ArrowSchema parent{"+l", "list", nullptr, 0, 1, ch, nullptr, &leaky_parent_release_schema, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_schema(&parent, "list", findings));
        parent.release(&parent);
        auto rep = guard.finalize(findings);
        EXPECT(has_rule(findings, "ACG010"));
        EXPECT(rep.live_nodes == 1);
        EXPECT(rep.leaked_labels.size() == 1);
        EXPECT(rep.contract_violations == 1);
    }

    // Consumer clears release without calling trampoline
    {
        std::vector<Finding> findings;
        ArrowSchema s{"i", "s", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_schema(&s, "s", findings));
        s.release = nullptr;
        auto rep = guard.finalize(findings);
        EXPECT(has_rule(findings, "ACG010"));
        EXPECT(rep.contract_violations == 1);
    }

    // Consumer corrupts private_data before release
    {
        std::vector<Finding> findings;
        int dummy = 42;
        ArrowSchema s{"i", "s", nullptr, 0, 0, nullptr, nullptr, &noop_release_schema, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_schema(&s, "s", findings));
        s.private_data = &dummy;
        s.release(&s);
        auto rep = guard.finalize(findings);
        EXPECT(has_rule(findings, "ACG010"));
        EXPECT(rep.contract_violations == 1);
    }

    // Producer release fails to clear release pointer
    {
        std::vector<Finding> findings;
        ArrowSchema s{"i", "s", nullptr, 0, 0, nullptr, nullptr, &buggy_no_clear_release_schema, nullptr};
        LifecycleGuard guard;
        EXPECT(guard.wrap_schema(&s, "s", findings));
        s.release(&s);
        auto rep = guard.finalize(findings);
        EXPECT(has_rule(findings, "ACG010"));
        EXPECT(rep.contract_violations == 1);
    }
    ++g_passed;
}

void test_json_parser_and_sarif() {
    const char* current_test = "json_parser_and_sarif";

    // Valid nested JSON with unicode escape
    auto ok = parse_json(R"({"a": [1, -2, 3.5, true, false, null], "b": "hi\n\"world\"\u0041"})");
    EXPECT(ok.ok);
    EXPECT(ok.value.find("a")->as_array().size() == 6);
    EXPECT(ok.value.find("b")->as_string() == "hi\n\"world\"A");

    // Errors: trailing garbage, trailing comma, duplicate key, excessive depth, unescaped control char
    EXPECT(!parse_json("{} trailing").ok);
    EXPECT(!parse_json("[1, 2,]").ok);
    EXPECT(!parse_json(R"({"k": 1, "k": 2})").ok);
    EXPECT(!parse_json("[[[[[]]]]]", 3).ok);
    EXPECT(!parse_json("{\"a\": \"x\ny\"}").ok);
    EXPECT(!parse_json("").ok);

    // Manifest rejecting negative size_bytes
    auto bad_manifest = load_manifest_from_json(R"({
        "batches": [{
            "name": "b",
            "schema": {"format": "i"},
            "array": {"length": 1, "buffers": [{"null": true}, {"size_bytes": -8}]}
        }]
    })");
    EXPECT(!bad_manifest.ok);

    // SARIF v2.1.0 structural validity via our strict JSON parser
    std::vector<Finding> findings;
    add_finding(findings, "ACG005", "batch.msg", "quoted \"msg\" with \\slash");
    const std::string sarif = format_findings_sarif("sample.json", findings);
    auto sp = parse_json(sarif);
    EXPECT(sp.ok);
    EXPECT(sp.value.find("$schema") != nullptr);
    EXPECT(sp.value.find("version")->as_string() == "2.1.0");
    const auto& runs = sp.value.find("runs")->as_array();
    EXPECT(runs.size() == 1);
    const auto& rules = runs[0].find("tool")->find("driver")->find("rules")->as_array();
    EXPECT(rules.size() == 10);
    const auto& results = runs[0].find("results")->as_array();
    EXPECT(results.size() == 1);
    EXPECT(results[0].find("ruleId")->as_string() == "ACG005");
    EXPECT(results[0].find("level")->as_string() == "error");
    ++g_passed;
}

void test_demo_scenarios_end_to_end() {
    const char* current_test = "demo_scenarios_end_to_end";
    auto demos = run_demo_scenarios({8, 64, false});
    EXPECT(demos.size() == 8);
    EXPECT(demos[0].name == "clean_int64_batch");
    EXPECT(demos[0].counts.total() == 0);
    EXPECT(demos[0].lifecycle.released_nodes == 2);
    EXPECT(has_rule(demos[1].findings, "ACG005"));
    EXPECT(has_rule(demos[2].findings, "ACG007"));
    EXPECT(has_rule(demos[3].findings, "ACG008"));
    EXPECT(has_rule(demos[4].findings, "ACG009"));
    EXPECT(has_rule(demos[5].findings, "ACG006"));
    EXPECT(has_rule(demos[6].findings, "ACG010"));
    EXPECT(demos[6].lifecycle.double_release_count == 1);
    EXPECT(has_rule(demos[7].findings, "ACG010"));
    EXPECT(demos[7].lifecycle.live_nodes == 1);

    // Ensure demo JSON output parses cleanly
    auto dj = parse_json(format_demo_json(demos));
    EXPECT(dj.ok);
    EXPECT(dj.value.find("scenarios")->as_array().size() == 8);
    ++g_passed;
}

void test_manifest_verification() {
    const char* current_test = "manifest_verification";
    const char* clean = R"({
      "name": "ok",
      "batches": [{
        "name": "ints",
        "schema": {"format": "i", "flags": 2, "metadata_hex": "01000000010000006b0100000076"},
        "array": {
          "length": 4,
          "null_count": 1,
          "offset": 0,
          "buffers": [
            {"address": "0x1000", "size_bytes": 1, "data_hex": "0d"},
            {"address": "0x1040", "size_bytes": 16}
          ]
        }
      }],
      "lifecycle_events": [{"target": "ints", "release_calls": 1, "released_before_exit": true}]
    })";
    auto lc = load_manifest_from_json(clean);
    EXPECT(lc.ok);
    auto f_clean = verify_manifest(lc.manifest, {64, 64, true});
    EXPECT(f_clean.empty());

    const char* cyclic = R"({
      "schemas": [
        {"id": "a", "format": "+l", "child_refs": ["b"]},
        {"id": "b", "format": "+l", "child_refs": ["a"]}
      ]
    })";
    auto lcyc = load_manifest_from_json(cyclic);
    EXPECT(lcyc.ok);
    auto f_cyc = verify_manifest(lcyc.manifest);
    EXPECT(has_rule(f_cyc, "ACG009"));
    ++g_passed;
}

} // namespace

int main() {
    test_abi_layout();
    test_format_valid_cases();
    test_format_invalid_and_unsupported();
    test_metadata_wire_format();
    test_schema_invariants_and_cycles();
    test_array_bounds_offsets_bitmap_alignment();
    test_lifecycle_guard();
    test_json_parser_and_sarif();
    test_demo_scenarios_end_to_end();
    test_manifest_verification();

    std::cout << "test suites passed: " << g_passed << ", failed assertions: " << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
