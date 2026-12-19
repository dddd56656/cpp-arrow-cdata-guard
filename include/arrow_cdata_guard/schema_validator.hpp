#ifndef ARROW_CDATA_GUARD_SCHEMA_VALIDATOR_HPP
#define ARROW_CDATA_GUARD_SCHEMA_VALIDATOR_HPP

#include "arrow_cdata_guard/abi.hpp"
#include "arrow_cdata_guard/diagnostics.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace arrow_cdata_guard {

enum class FormatKind {
    Null,
    Bool,
    Int8,
    UInt8,
    Int16,
    UInt16,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Float16,
    Float32,
    Float64,
    Binary,
    LargeBinary,
    BinaryView,
    Utf8,
    LargeUtf8,
    Utf8View,
    FixedSizeBinary,
    Decimal,
    Date32,
    Date64,
    Time32,
    Time64,
    Timestamp,
    Duration,
    IntervalMonth,
    IntervalDayTime,
    IntervalMonthDayNano,
    List,
    LargeList,
    FixedSizeList,
    Struct,
    Map,
    SparseUnion,
    DenseUnion,
};

struct ParsedFormat {
    bool valid = false;
    bool unsupported = false;
    FormatKind kind = FormatKind::Null;
    std::string raw;
    std::string error;

    int64_t expected_buffers = 0;
    bool variadic_buffers = false;
    int64_t expected_children = -1; // -1 means variable / >= 0
    std::size_t fixed_byte_width = 0; // value width in bytes for fixed-width primitive/binary/decimal
    int64_t fixed_list_size = 0;
    int decimal_precision = 0;
    int decimal_scale = 0;
    int decimal_bitwidth = 0;
    std::string timezone;
    std::vector<int> union_type_ids;
};

[[nodiscard]] ParsedFormat parse_format_string(std::string_view fmt);
[[nodiscard]] bool is_integer_format(FormatKind kind) noexcept;
[[nodiscard]] bool has_validity_bitmap(FormatKind kind) noexcept;
[[nodiscard]] bool is_offset32_var_binary(FormatKind kind) noexcept;
[[nodiscard]] bool is_offset64_var_binary(FormatKind kind) noexcept;
[[nodiscard]] bool is_binary_view(FormatKind kind) noexcept;

struct MetadataParseResult {
    bool ok = false;
    std::vector<std::pair<std::string, std::string>> entries;
    std::string error;
};

[[nodiscard]] MetadataParseResult parse_metadata_wire(BufferSpan metadata);
[[nodiscard]] std::optional<std::size_t> measure_metadata_wire_length(const char* metadata,
                                                                      std::size_t max_bytes = 1u << 20);

void validate_schema(const ArrowSchema* schema,
                     std::vector<Finding>& findings,
                     const ValidationOptions& options = {},
                     std::string_view root_location = "schema");

void validate_schema_descriptor(const SchemaDescriptor& schema,
                                std::vector<Finding>& findings,
                                const ValidationOptions& options = {},
                                std::string_view root_location = "schema");

void validate_schema_graph(const std::vector<SchemaDescriptor>& schemas,
                           std::vector<Finding>& findings,
                           const ValidationOptions& options = {});

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_SCHEMA_VALIDATOR_HPP
