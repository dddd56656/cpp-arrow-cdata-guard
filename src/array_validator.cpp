#include "arrow_cdata_guard/array_validator.hpp"

#include "arrow_cdata_guard/schema_validator.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>

namespace arrow_cdata_guard {
namespace {

bool checked_add_i64(int64_t a, int64_t b, int64_t& out) noexcept {
    if (a < 0 || b < 0) {
        return false;
    }
    if (a > std::numeric_limits<int64_t>::max() - b) {
        return false;
    }
    out = a + b;
    return true;
}

bool checked_mul_u64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a > std::numeric_limits<uint64_t>::max() / b) {
        return false;
    }
    out = a * b;
    return true;
}

uint64_t ceil_div8_u64(uint64_t bits) noexcept {
    return bits == 0 ? 0 : ((bits - 1) / 8) + 1;
}

int32_t read_i32_le(const std::uint8_t* p) noexcept {
    uint32_t v = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16) |
                 (static_cast<uint32_t>(p[3]) << 24);
    int32_t out = 0;
    std::memcpy(&out, &v, sizeof(out));
    return out;
}

int64_t read_i64_le(const std::uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    }
    int64_t out = 0;
    std::memcpy(&out, &v, sizeof(out));
    return out;
}

int64_t count_nulls_in_bitmap(const std::uint8_t* bitmap, int64_t offset, int64_t length) noexcept {
    int64_t nulls = 0;
    for (int64_t i = 0; i < length; ++i) {
        const uint64_t bit_idx = static_cast<uint64_t>(offset + i);
        const uint8_t byte = bitmap[bit_idx >> 3];
        const bool is_valid = ((byte >> (bit_idx & 7u)) & 1u) != 0;
        if (!is_valid) {
            ++nulls;
        }
    }
    return nulls;
}

void check_alignment(uint64_t addr,
                     std::size_t align,
                     const std::string& buf_loc,
                     std::vector<Finding>& findings) {
    if (align > 1 && addr != 0 && (addr % align) != 0) {
        add_finding(findings,
                    "ACG006",
                    buf_loc,
                    "buffer address 0x" +
                        [addr]() {
                            static constexpr char kHex[] = "0123456789abcdef";
                            std::string s;
                            uint64_t v = addr;
                            do {
                                s.push_back(kHex[v & 0xFu]);
                                v >>= 4;
                            } while (v != 0);
                            std::reverse(s.begin(), s.end());
                            return s;
                        }() +
                        " is not aligned to " + std::to_string(align) + " bytes");
    }
}

void check_offsets_values(const std::vector<int64_t>& offsets,
                          int64_t required_count,
                          int64_t offset_start,
                          int64_t length,
                          bool is_i32,
                          std::optional<uint64_t> data_size,
                          const std::string& loc,
                          std::vector<Finding>& findings) {
    if (static_cast<int64_t>(offsets.size()) < required_count) {
        add_finding(findings,
                    "ACG005",
                    loc + ".buffers[1]",
                    "offsets buffer has " + std::to_string(offsets.size()) +
                        " entries, requires " + std::to_string(required_count));
        return;
    }

    const int64_t begin = offset_start;
    const int64_t end = offset_start + length; // caller verified no overflow
    for (int64_t i = begin; i <= end; ++i) {
        const int64_t v = offsets[static_cast<std::size_t>(i)];
        if (v < 0) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[1]",
                        "negative offset value " + std::to_string(v) + " at index " +
                            std::to_string(i));
            return;
        }
        if (is_i32 && v > std::numeric_limits<int32_t>::max()) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[1]",
                        "int32 offset value exceeds INT32_MAX at index " + std::to_string(i));
            return;
        }
        if (i > begin) {
            const int64_t prev = offsets[static_cast<std::size_t>(i - 1)];
            if (v < prev) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[1]",
                            "non-monotonic offsets: offsets[" + std::to_string(i) + "]=" +
                                std::to_string(v) + " < offsets[" + std::to_string(i - 1) + "]=" +
                                std::to_string(prev));
                return;
            }
        }
    }

    if (data_size.has_value()) {
        const int64_t max_off = offsets[static_cast<std::size_t>(end)];
        if (static_cast<uint64_t>(max_off) > *data_size) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[1]",
                        "maximum offset " + std::to_string(max_off) +
                            " exceeds data buffer size " + std::to_string(*data_size));
        }
    }
}

void check_buffer_count(const ParsedFormat& pf,
                        int64_t n_buffers,
                        const std::string& loc,
                        std::vector<Finding>& findings) {
    if (n_buffers < 0) {
        add_finding(findings, "ACG003", loc, "n_buffers is negative: " + std::to_string(n_buffers));
        return;
    }
    if (!pf.valid) {
        return;
    }
    if (pf.variadic_buffers) {
        if (n_buffers < pf.expected_buffers) {
            add_finding(findings,
                        "ACG003",
                        loc,
                        "view format '" + pf.raw + "' expects at least " +
                            std::to_string(pf.expected_buffers) + " buffers, got " +
                            std::to_string(n_buffers));
        }
    } else if (n_buffers != pf.expected_buffers) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "format '" + pf.raw + "' expects n_buffers=" +
                        std::to_string(pf.expected_buffers) + ", got " +
                        std::to_string(n_buffers));
    }
}

bool check_extents(int64_t length,
                   int64_t offset,
                   int64_t null_count,
                   const ParsedFormat& pf,
                   const std::string& loc,
                   std::vector<Finding>& findings,
                   int64_t& total_slots_out) {
    if (length < 0) {
        add_finding(findings, "ACG004", loc, "array length is negative: " + std::to_string(length));
    }
    if (offset < 0) {
        add_finding(findings, "ACG004", loc, "array offset is negative: " + std::to_string(offset));
    }
    if (null_count < -1) {
        add_finding(findings,
                    "ACG007",
                    loc,
                    "array null_count is less than -1: " + std::to_string(null_count));
    } else if (length >= 0 && null_count > length) {
        add_finding(findings,
                    "ACG007",
                    loc,
                    "array null_count=" + std::to_string(null_count) +
                        " exceeds length=" + std::to_string(length));
    }
    if (pf.valid && pf.kind == FormatKind::Null && length >= 0 &&
        null_count != -1 && null_count != length) {
        add_finding(findings,
                    "ACG007",
                    loc,
                    "null type ('n') array must have null_count == length (" +
                        std::to_string(length) + ") or -1, got " + std::to_string(null_count));
    }

    total_slots_out = 0;
    if (length >= 0 && offset >= 0) {
        if (!checked_add_i64(offset, length, total_slots_out)) {
            add_finding(findings,
                        "ACG004",
                        loc,
                        "offset + length overflows int64_t");
            return false;
        }
        return true;
    }
    return false;
}

void validate_buffer_bounds_common(const ParsedFormat& pf,
                                   int64_t length,
                                   int64_t offset,
                                   int64_t null_count,
                                   int64_t total_slots,
                                   bool extents_ok,
                                   int64_t n_buffers,
                                   const std::vector<BufferDescriptor>& bufs,
                                   const ValidationOptions& options,
                                   const std::string& loc,
                                   std::vector<Finding>& findings) {
    for (std::size_t i = 0; i < bufs.size(); ++i) {
        if (!bufs[i].is_null && bufs[i].address.has_value()) {
            check_alignment(*bufs[i].address,
                            options.alignment,
                            loc + ".buffers[" + std::to_string(i) + "]",
                            findings);
        }
    }

    if (!pf.valid || !extents_ok || bufs.empty()) {
        return;
    }

    const uint64_t slots = static_cast<uint64_t>(total_slots);

    // Validity bitmap check (buffer 0 for types with validity bitmap)
    if (has_validity_bitmap(pf.kind) && n_buffers >= 1 && !bufs.empty()) {
        const auto& validity = bufs[0];
        if (validity.is_null) {
            if (null_count > 0) {
                add_finding(findings,
                            "ACG007",
                            loc + ".buffers[0]",
                            "validity bitmap is null while null_count=" +
                                std::to_string(null_count));
            }
        } else {
            const uint64_t req_bitmap_bytes = ceil_div8_u64(slots);
            if (validity.size_bytes.has_value() && *validity.size_bytes < req_bitmap_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[0]",
                            "validity bitmap size " + std::to_string(*validity.size_bytes) +
                                " < required " + std::to_string(req_bitmap_bytes) + " bytes");
            }
            if (null_count >= 0 && validity.bytes.has_value()) {
                const auto& b = *validity.bytes;
                if (b.size() < req_bitmap_bytes) {
                    add_finding(findings,
                                "ACG005",
                                loc + ".buffers[0]",
                                "validity bitmap byte payload size " + std::to_string(b.size()) +
                                    " < required " + std::to_string(req_bitmap_bytes) + " bytes");
                } else if (length >= 0) {
                    const int64_t actual_nulls = count_nulls_in_bitmap(b.data(), offset, length);
                    if (actual_nulls != null_count) {
                        add_finding(findings,
                                    "ACG007",
                                    loc + ".buffers[0]",
                                    "validity bitmap popcount yields null_count=" +
                                        std::to_string(actual_nulls) +
                                        ", but declared null_count=" + std::to_string(null_count));
                    }
                }
            }
        }
    }

    // Boolean values bitmap
    if (pf.kind == FormatKind::Bool && bufs.size() >= 2) {
        const auto& val_buf = bufs[1];
        if (val_buf.is_null && length > 0 && null_count != length) {
            add_finding(findings, "ACG005", loc + ".buffers[1]", "boolean values buffer is null");
        } else if (!val_buf.is_null && val_buf.size_bytes.has_value()) {
            const uint64_t req_bytes = ceil_div8_u64(slots);
            if (*val_buf.size_bytes < req_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[1]",
                            "boolean values buffer size " + std::to_string(*val_buf.size_bytes) +
                                " < required " + std::to_string(req_bytes) + " bytes");
            }
        }
    }

    // Fixed-width values buffer (primitives, fixed-size binary, decimal, temporals)
    if (pf.fixed_byte_width > 0 && bufs.size() >= 2) {
        uint64_t req_bytes = 0;
        if (!checked_mul_u64(slots, static_cast<uint64_t>(pf.fixed_byte_width), req_bytes)) {
            add_finding(findings,
                        "ACG004",
                        loc + ".buffers[1]",
                        "fixed-width buffer byte size multiplication overflows uint64_t");
        } else {
            const auto& val_buf = bufs[1];
            if (val_buf.is_null && length > 0 && null_count != length) {
                add_finding(findings, "ACG005", loc + ".buffers[1]", "values buffer is null");
            } else if (!val_buf.is_null && val_buf.size_bytes.has_value() &&
                       *val_buf.size_bytes < req_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[1]",
                            "values buffer size " + std::to_string(*val_buf.size_bytes) +
                                " < required " + std::to_string(req_bytes) + " bytes");
            }
        }
    }

    // Variable-length binary/utf8 with 32-bit or 64-bit offsets
    if ((is_offset32_var_binary(pf.kind) || is_offset64_var_binary(pf.kind)) && bufs.size() >= 3) {
        const bool is_i32 = is_offset32_var_binary(pf.kind);
        const uint64_t off_elem_size = is_i32 ? 4u : 8u;
        int64_t off_count = 0;
        if (!checked_add_i64(total_slots, 1, off_count)) {
            add_finding(findings, "ACG004", loc + ".buffers[1]", "offset + length + 1 overflows int64_t");
            return;
        }
        uint64_t req_off_bytes = 0;
        if (!checked_mul_u64(static_cast<uint64_t>(off_count), off_elem_size, req_off_bytes)) {
            add_finding(findings,
                        "ACG004",
                        loc + ".buffers[1]",
                        "offsets buffer byte size overflows uint64_t");
            return;
        }
        const auto& off_buf = bufs[1];
        const auto& data_buf = bufs[2];
        if (off_buf.is_null) {
            add_finding(findings, "ACG005", loc + ".buffers[1]", "offsets buffer is null");
            return;
        }
        if (off_buf.size_bytes.has_value() && *off_buf.size_bytes < req_off_bytes) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[1]",
                        "offsets buffer size " + std::to_string(*off_buf.size_bytes) +
                            " < required " + std::to_string(req_off_bytes) + " bytes");
        }
        const std::optional<uint64_t> data_size =
            data_buf.is_null
                ? std::optional<uint64_t>(0)
                : (data_buf.size_bytes.has_value()
                       ? data_buf.size_bytes
                       : (data_buf.bytes.has_value()
                              ? std::optional<uint64_t>(static_cast<uint64_t>(data_buf.bytes->size()))
                              : std::nullopt));
        if (off_buf.offsets.has_value()) {
            check_offsets_values(
                *off_buf.offsets, off_count, offset, length, is_i32, data_size, loc, findings);
        } else if (off_buf.bytes.has_value()) {
            const auto& b = *off_buf.bytes;
            if (b.size() < req_off_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[1]",
                            "offsets payload size " + std::to_string(b.size()) +
                                " < required " + std::to_string(req_off_bytes) + " bytes");
            } else {
                std::vector<int64_t> decoded;
                decoded.reserve(static_cast<std::size_t>(off_count));
                for (int64_t i = 0; i < off_count; ++i) {
                    const std::size_t idx = static_cast<std::size_t>(i) * static_cast<std::size_t>(off_elem_size);
                    decoded.push_back(is_i32 ? static_cast<int64_t>(read_i32_le(b.data() + idx))
                                             : read_i64_le(b.data() + idx));
                }
                check_offsets_values(
                    decoded, off_count, offset, length, is_i32, data_size, loc, findings);
            }
        }
    }

    // BinaryView / Utf8View
    if (is_binary_view(pf.kind) && n_buffers >= 3 && bufs.size() >= 3) {
        uint64_t req_view_bytes = 0;
        if (!checked_mul_u64(slots, 16u, req_view_bytes)) {
            add_finding(findings, "ACG004", loc + ".buffers[1]", "view buffer byte size overflow");
        } else {
            const auto& views_buf = bufs[1];
            if (views_buf.is_null && length > 0 && null_count != length) {
                add_finding(findings, "ACG005", loc + ".buffers[1]", "views buffer is null");
            } else if (!views_buf.is_null && views_buf.size_bytes.has_value() &&
                       *views_buf.size_bytes < req_view_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[1]",
                            "views buffer size " + std::to_string(*views_buf.size_bytes) +
                                " < required " + std::to_string(req_view_bytes) + " bytes");
            }
        }
        const std::size_t variadic_count = static_cast<std::size_t>(n_buffers - 3);
        const std::size_t sizes_idx = static_cast<std::size_t>(n_buffers - 1);
        if (bufs.size() > sizes_idx) {
            const auto& sizes_buf = bufs[sizes_idx];
            const uint64_t req_sizes_bytes = static_cast<uint64_t>(variadic_count) * 8u;
            if (variadic_count > 0 && sizes_buf.is_null) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[" + std::to_string(sizes_idx) + "]",
                            "variadic buffer sizes buffer is null");
            } else if (!sizes_buf.is_null && sizes_buf.size_bytes.has_value() &&
                       *sizes_buf.size_bytes < req_sizes_bytes) {
                add_finding(findings,
                            "ACG005",
                            loc + ".buffers[" + std::to_string(sizes_idx) + "]",
                            "variadic buffer sizes buffer size " +
                                std::to_string(*sizes_buf.size_bytes) + " < required " +
                                std::to_string(req_sizes_bytes) + " bytes");
            }
        }
    }

    // List / LargeList / Map offsets buffer (buffer 1)
    if ((pf.kind == FormatKind::List || pf.kind == FormatKind::LargeList ||
         pf.kind == FormatKind::Map) &&
        bufs.size() >= 2) {
        const bool is_i32 = (pf.kind != FormatKind::LargeList);
        const uint64_t off_elem_size = is_i32 ? 4u : 8u;
        int64_t off_count = 0;
        if (!checked_add_i64(total_slots, 1, off_count)) {
            add_finding(findings, "ACG004", loc + ".buffers[1]", "offset + length + 1 overflows int64_t");
        } else {
            uint64_t req_off_bytes = 0;
            if (!checked_mul_u64(static_cast<uint64_t>(off_count), off_elem_size, req_off_bytes)) {
                add_finding(findings, "ACG004", loc + ".buffers[1]", "list offsets size overflow");
            } else {
                const auto& off_buf = bufs[1];
                if (off_buf.is_null) {
                    add_finding(findings, "ACG005", loc + ".buffers[1]", "list/map offsets buffer is null");
                } else if (off_buf.size_bytes.has_value() && *off_buf.size_bytes < req_off_bytes) {
                    add_finding(findings,
                                "ACG005",
                                loc + ".buffers[1]",
                                "list/map offsets buffer size " + std::to_string(*off_buf.size_bytes) +
                                    " < required " + std::to_string(req_off_bytes) + " bytes");
                }
            }
        }
    }

    // Sparse / Dense union buffers
    if (pf.kind == FormatKind::SparseUnion && bufs.size() >= 1) {
        const auto& types_buf = bufs[0];
        if (types_buf.is_null && length > 0) {
            add_finding(findings, "ACG005", loc + ".buffers[0]", "sparse union type_ids buffer is null");
        } else if (!types_buf.is_null && types_buf.size_bytes.has_value() &&
                   *types_buf.size_bytes < slots) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[0]",
                        "sparse union type_ids buffer size " +
                            std::to_string(*types_buf.size_bytes) + " < required " +
                            std::to_string(slots) + " bytes");
        }
    }
    if (pf.kind == FormatKind::DenseUnion && bufs.size() >= 2) {
        const auto& types_buf = bufs[0];
        const auto& off_buf = bufs[1];
        if (types_buf.is_null && length > 0) {
            add_finding(findings, "ACG005", loc + ".buffers[0]", "dense union type_ids buffer is null");
        } else if (!types_buf.is_null && types_buf.size_bytes.has_value() &&
                   *types_buf.size_bytes < slots) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[0]",
                        "dense union type_ids buffer size " +
                            std::to_string(*types_buf.size_bytes) + " < required " +
                            std::to_string(slots) + " bytes");
        }
        uint64_t req_off_bytes = 0;
        if (!checked_mul_u64(slots, 4u, req_off_bytes)) {
            add_finding(findings, "ACG004", loc + ".buffers[1]", "dense union offsets size overflow");
        } else if (off_buf.is_null && length > 0) {
            add_finding(findings, "ACG005", loc + ".buffers[1]", "dense union offsets buffer is null");
        } else if (!off_buf.is_null && off_buf.size_bytes.has_value() &&
                   *off_buf.size_bytes < req_off_bytes) {
            add_finding(findings,
                        "ACG005",
                        loc + ".buffers[1]",
                        "dense union offsets buffer size " +
                            std::to_string(*off_buf.size_bytes) + " < required " +
                            std::to_string(req_off_bytes) + " bytes");
        }
    }
}

void validate_child_lengths(const ParsedFormat& pf,
                            int64_t offset,
                            int64_t length,
                            int64_t total_slots,
                            bool extents_ok,
                            const std::vector<int64_t>& child_lengths,
                            const std::vector<BufferDescriptor>& bufs,
                            const std::string& loc,
                            std::vector<Finding>& findings) {
    if (!pf.valid || !extents_ok) {
        return;
    }
    if (pf.kind == FormatKind::Struct || pf.kind == FormatKind::SparseUnion) {
        for (std::size_t i = 0; i < child_lengths.size(); ++i) {
            if (child_lengths[i] < total_slots) {
                add_finding(findings,
                            "ACG004",
                            loc + ".children[" + std::to_string(i) + "]",
                            "child array length " + std::to_string(child_lengths[i]) +
                                " is less than parent offset + length (" +
                                std::to_string(total_slots) + ")");
            }
        }
    } else if (pf.kind == FormatKind::FixedSizeList && !child_lengths.empty()) {
        uint64_t req = 0;
        if (!checked_mul_u64(static_cast<uint64_t>(total_slots),
                             static_cast<uint64_t>(pf.fixed_list_size),
                             req)) {
            add_finding(findings,
                        "ACG004",
                        loc,
                        "fixed-size list child extent multiplication overflows uint64_t");
        } else if (child_lengths[0] < 0 || static_cast<uint64_t>(child_lengths[0]) < req) {
            add_finding(findings,
                        "ACG004",
                        loc + ".children[0]",
                        "fixed-size list child length " + std::to_string(child_lengths[0]) +
                            " < required " + std::to_string(req));
        }
    } else if ((pf.kind == FormatKind::List || pf.kind == FormatKind::LargeList ||
                pf.kind == FormatKind::Map) &&
               !child_lengths.empty() && bufs.size() >= 2 && !bufs[1].is_null) {
        const bool is_i32 = (pf.kind != FormatKind::LargeList);
        const int64_t off_count = total_slots + 1;
        std::optional<uint64_t> child_cap =
            child_lengths[0] >= 0 ? std::optional<uint64_t>(static_cast<uint64_t>(child_lengths[0]))
                                  : std::nullopt;
        if (bufs[1].offsets.has_value()) {
            check_offsets_values(*bufs[1].offsets,
                                 off_count,
                                 offset,
                                 length,
                                 is_i32,
                                 child_cap,
                                 loc,
                                 findings);
        } else if (bufs[1].bytes.has_value()) {
            const uint64_t off_elem_size = is_i32 ? 4u : 8u;
            const auto& b = *bufs[1].bytes;
            if (b.size() >= static_cast<uint64_t>(off_count) * off_elem_size) {
                std::vector<int64_t> decoded;
                decoded.reserve(static_cast<std::size_t>(off_count));
                for (int64_t i = 0; i < off_count; ++i) {
                    const std::size_t idx =
                        static_cast<std::size_t>(i) * static_cast<std::size_t>(off_elem_size);
                    decoded.push_back(is_i32 ? static_cast<int64_t>(read_i32_le(b.data() + idx))
                                             : read_i64_le(b.data() + idx));
                }
                check_offsets_values(
                    decoded, off_count, offset, length, is_i32, child_cap, loc, findings);
            }
        }
    }
}

void validate_array_impl(const ArrowSchema* schema,
                         const ArrowArray* array,
                         std::vector<Finding>& findings,
                         const ValidationOptions& options,
                         const ArrayBufferSizes* buffer_sizes,
                         const std::string& loc,
                         std::vector<const ArrowArray*>& active_stack,
                         std::vector<const ArrowArray*>& seen_nodes,
                         std::size_t depth) {
    if (array == nullptr) {
        add_finding(findings, "ACG001", loc, "null ArrowArray pointer");
        return;
    }
    if (depth > options.max_depth) {
        add_finding(findings,
                    "ACG009",
                    loc,
                    "ArrowArray recursion depth exceeded max_depth=" +
                        std::to_string(options.max_depth));
        return;
    }
    if (std::find(active_stack.begin(), active_stack.end(), array) != active_stack.end()) {
        add_finding(findings, "ACG009", loc, "cycle detected in ArrowArray pointer graph");
        return;
    }
    if (std::find(seen_nodes.begin(), seen_nodes.end(), array) != seen_nodes.end()) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "duplicate ArrowArray pointer shared across nodes (double-release risk)");
        return;
    }
    if (array->release == nullptr) {
        add_finding(findings,
                    "ACG001",
                    loc,
                    "ArrowArray.release is nullptr (released or uninitialized array)");
        return;
    }

    active_stack.push_back(array);
    seen_nodes.push_back(array);

    ParsedFormat pf;
    if (schema != nullptr && schema->release != nullptr && schema->format != nullptr) {
        pf = parse_format_string(schema->format);
    }

    check_buffer_count(pf, array->n_buffers, loc, findings);

    if (array->n_buffers > 0 && array->buffers == nullptr) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowArray.buffers is nullptr while n_buffers=" +
                        std::to_string(array->n_buffers));
    }

    if (array->n_children < 0) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowArray.n_children is negative: " + std::to_string(array->n_children));
    } else if (array->n_children > 0 && array->children == nullptr) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "ArrowArray.children is nullptr while n_children=" +
                        std::to_string(array->n_children));
    }

    if (schema != nullptr && schema->release != nullptr) {
        if (array->n_children != schema->n_children) {
            add_finding(findings,
                        "ACG003",
                        loc,
                        "ArrowArray.n_children=" + std::to_string(array->n_children) +
                            " does not match ArrowSchema.n_children=" +
                            std::to_string(schema->n_children));
        }
        const bool schema_has_dict = schema->dictionary != nullptr;
        const bool array_has_dict = array->dictionary != nullptr;
        if (schema_has_dict != array_has_dict) {
            add_finding(findings,
                        "ACG003",
                        loc,
                        schema_has_dict
                            ? "ArrowSchema expects a dictionary but ArrowArray.dictionary is nullptr"
                            : "ArrowArray has a dictionary while ArrowSchema.dictionary is nullptr");
        }
    }

    int64_t total_slots = 0;
    const bool extents_ok =
        check_extents(array->length, array->offset, array->null_count, pf, loc, findings, total_slots);

    std::vector<BufferDescriptor> bufs;
    if (array->n_buffers > 0 && array->buffers != nullptr) {
        bufs.reserve(static_cast<std::size_t>(array->n_buffers));
        for (int64_t i = 0; i < array->n_buffers; ++i) {
            BufferDescriptor bd;
            const void* ptr = array->buffers[i];
            bd.is_null = (ptr == nullptr);
            if (ptr != nullptr) {
                bd.address = static_cast<uint64_t>(reinterpret_cast<std::uintptr_t>(ptr));
            }
            if (buffer_sizes != nullptr && buffer_sizes->sizes != nullptr &&
                static_cast<std::size_t>(i) < buffer_sizes->count) {
                const std::size_t sz = buffer_sizes->sizes[i];
                bd.size_bytes = static_cast<uint64_t>(sz);
                if (ptr != nullptr && sz > 0) {
                    const auto* raw = static_cast<const std::uint8_t*>(ptr);
                    // Copy only bounded validity/offset buffers needed for inspection.
                    const bool need_validity = (i == 0 && has_validity_bitmap(pf.kind));
                    const bool need_offsets =
                        (i == 1 && (is_offset32_var_binary(pf.kind) ||
                                    is_offset64_var_binary(pf.kind) ||
                                    pf.kind == FormatKind::List ||
                                    pf.kind == FormatKind::LargeList ||
                                    pf.kind == FormatKind::Map));
                    if ((need_validity || need_offsets) && sz <= (16u << 20)) {
                        bd.bytes.emplace(raw, raw + sz);
                    }
                }
            }
            bufs.push_back(std::move(bd));
        }
    }

    validate_buffer_bounds_common(pf,
                                  array->length,
                                  array->offset,
                                  array->null_count,
                                  total_slots,
                                  extents_ok,
                                  array->n_buffers,
                                  bufs,
                                  options,
                                  loc,
                                  findings);

    std::vector<int64_t> child_lengths;
    if (array->n_children > 0 && array->children != nullptr) {
        child_lengths.reserve(static_cast<std::size_t>(array->n_children));
        for (int64_t i = 0; i < array->n_children; ++i) {
            const ArrowArray* child_arr = array->children[i];
            const std::string child_loc = loc + ".children[" + std::to_string(i) + "]";
            if (child_arr == nullptr) {
                add_finding(findings, "ACG003", child_loc, "null child ArrowArray pointer");
                child_lengths.push_back(-1);
                continue;
            }
            child_lengths.push_back(child_arr->length);
            const ArrowSchema* child_schema =
                (schema != nullptr && schema->release != nullptr &&
                 schema->children != nullptr && i < schema->n_children)
                    ? schema->children[i]
                    : nullptr;
            const ArrayBufferSizes* child_sizes =
                (buffer_sizes != nullptr && buffer_sizes->children != nullptr &&
                 static_cast<std::size_t>(i) < buffer_sizes->children_count)
                    ? &buffer_sizes->children[i]
                    : nullptr;
            validate_array_impl(child_schema,
                                child_arr,
                                findings,
                                options,
                                child_sizes,
                                child_loc,
                                active_stack,
                                seen_nodes,
                                depth + 1);
        }
    }

    validate_child_lengths(
        pf, array->offset, array->length, total_slots, extents_ok, child_lengths, bufs, loc, findings);

    if (array->dictionary != nullptr) {
        const ArrowSchema* dict_schema =
            (schema != nullptr && schema->release != nullptr) ? schema->dictionary : nullptr;
        const ArrayBufferSizes* dict_sizes =
            (buffer_sizes != nullptr) ? buffer_sizes->dictionary : nullptr;
        validate_array_impl(dict_schema,
                            array->dictionary,
                            findings,
                            options,
                            dict_sizes,
                            loc + ".dictionary",
                            active_stack,
                            seen_nodes,
                            depth + 1);
    }

    active_stack.pop_back();
}

void validate_array_desc_impl(const SchemaDescriptor& schema,
                              const ArrayDescriptor& array,
                              std::vector<Finding>& findings,
                              const ValidationOptions& options,
                              const std::string& loc,
                              std::size_t depth) {
    if (depth > options.max_depth) {
        add_finding(findings,
                    "ACG009",
                    loc,
                    "array descriptor recursion depth exceeded max_depth=" +
                        std::to_string(options.max_depth));
        return;
    }
    if (array.released) {
        add_finding(findings, "ACG001", loc, "array is marked released (release == nullptr)");
        return;
    }

    ParsedFormat pf = parse_format_string(schema.format);

    const int64_t actual_n_buffers = static_cast<int64_t>(array.buffers.size());
    const int64_t effective_n_buffers =
        array.declared_n_buffers.has_value() ? *array.declared_n_buffers : actual_n_buffers;
    check_buffer_count(pf, effective_n_buffers, loc, findings);

    if (effective_n_buffers > 0 && array.buffers_is_null) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "buffers array is null while n_buffers=" + std::to_string(effective_n_buffers));
    } else if (array.declared_n_buffers.has_value() && actual_n_buffers != *array.declared_n_buffers) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "declared n_buffers=" + std::to_string(*array.declared_n_buffers) +
                        " does not match provided buffers count=" +
                        std::to_string(actual_n_buffers));
    }

    const int64_t actual_n_children = static_cast<int64_t>(array.children.size());
    const int64_t effective_n_children =
        array.declared_n_children.has_value() ? *array.declared_n_children : actual_n_children;
    if (effective_n_children < 0) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "array n_children is negative: " + std::to_string(effective_n_children));
    } else if (effective_n_children > 0 && array.children_is_null) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "children array is null while n_children=" +
                        std::to_string(effective_n_children));
    } else if (array.declared_n_children.has_value() && actual_n_children != *array.declared_n_children) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "declared array n_children=" + std::to_string(*array.declared_n_children) +
                        " does not match provided child count=" +
                        std::to_string(actual_n_children));
    }

    const int64_t schema_n_children =
        schema.declared_n_children.has_value()
            ? *schema.declared_n_children
            : static_cast<int64_t>(schema.children.size() + schema.child_refs.size());
    if (!schema.released && effective_n_children != schema_n_children) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    "array n_children=" + std::to_string(effective_n_children) +
                        " does not match schema n_children=" + std::to_string(schema_n_children));
    }

    const bool schema_has_dict = schema.dictionary.has_value() && !schema.dictionary->empty();
    const bool array_has_dict = array.dictionary.has_value() && !array.dictionary->empty();
    if (!schema.released && schema_has_dict != array_has_dict) {
        add_finding(findings,
                    "ACG003",
                    loc,
                    schema_has_dict
                        ? "schema expects a dictionary array, but array.dictionary is absent"
                        : "array provides a dictionary, but schema.dictionary is absent");
    }

    int64_t total_slots = 0;
    const bool extents_ok =
        check_extents(array.length, array.offset, array.null_count, pf, loc, findings, total_slots);

    validate_buffer_bounds_common(pf,
                                  array.length,
                                  array.offset,
                                  array.null_count,
                                  total_slots,
                                  extents_ok,
                                  effective_n_buffers,
                                  array.buffers,
                                  options,
                                  loc,
                                  findings);

    std::vector<int64_t> child_lengths;
    child_lengths.reserve(array.children.size());
    for (std::size_t i = 0; i < array.children.size(); ++i) {
        child_lengths.push_back(array.children[i].length);
        SchemaDescriptor fallback;
        const SchemaDescriptor& child_schema =
            i < schema.children.size() ? schema.children[i] : fallback;
        if (i < schema.children.size()) {
            validate_array_desc_impl(child_schema,
                                     array.children[i],
                                     findings,
                                     options,
                                     loc + ".children[" + std::to_string(i) + "]",
                                     depth + 1);
        }
    }

    validate_child_lengths(
        pf, array.offset, array.length, total_slots, extents_ok, child_lengths, array.buffers, loc, findings);

    if (schema_has_dict && array_has_dict) {
        validate_array_desc_impl((*schema.dictionary)[0],
                                 (*array.dictionary)[0],
                                 findings,
                                 options,
                                 loc + ".dictionary",
                                 depth + 1);
    }
}

} // namespace

void validate_array(const ArrowSchema* schema,
                    const ArrowArray* array,
                    std::vector<Finding>& findings,
                    const ValidationOptions& options,
                    const ArrayBufferSizes* buffer_sizes,
                    std::string_view root_location) {
    std::vector<const ArrowArray*> active_stack;
    std::vector<const ArrowArray*> seen_nodes;
    validate_array_impl(schema,
                        array,
                        findings,
                        options,
                        buffer_sizes,
                        std::string(root_location),
                        active_stack,
                        seen_nodes,
                        0);
}

void validate_array_descriptor(const SchemaDescriptor& schema,
                               const ArrayDescriptor& array,
                               std::vector<Finding>& findings,
                               const ValidationOptions& options,
                               std::string_view root_location) {
    validate_array_desc_impl(
        schema, array, findings, options, std::string(root_location), 0);
}

} // namespace arrow_cdata_guard
