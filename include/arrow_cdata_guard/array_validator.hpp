#ifndef ARROW_CDATA_GUARD_ARRAY_VALIDATOR_HPP
#define ARROW_CDATA_GUARD_ARRAY_VALIDATOR_HPP

#include "arrow_cdata_guard/abi.hpp"
#include "arrow_cdata_guard/diagnostics.hpp"

#include <cstddef>
#include <string_view>
#include <vector>

namespace arrow_cdata_guard {

struct ArrayBufferSizes {
    const std::size_t* sizes = nullptr;
    std::size_t count = 0;
    const ArrayBufferSizes* children = nullptr;
    std::size_t children_count = 0;
    const ArrayBufferSizes* dictionary = nullptr;
};

void validate_array(const ArrowSchema* schema,
                    const ArrowArray* array,
                    std::vector<Finding>& findings,
                    const ValidationOptions& options = {},
                    const ArrayBufferSizes* buffer_sizes = nullptr,
                    std::string_view root_location = "array");

void validate_array_descriptor(const SchemaDescriptor& schema,
                               const ArrayDescriptor& array,
                               std::vector<Finding>& findings,
                               const ValidationOptions& options = {},
                               std::string_view root_location = "array");

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_ARRAY_VALIDATOR_HPP
