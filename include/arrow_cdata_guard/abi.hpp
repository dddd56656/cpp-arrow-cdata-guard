#ifndef ARROW_CDATA_GUARD_ABI_HPP
#define ARROW_CDATA_GUARD_ABI_HPP

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

#ifndef ARROW_C_DATA_INTERFACE
#define ARROW_C_DATA_INTERFACE

#define ARROW_FLAG_DICTIONARY_ORDERED 1
#define ARROW_FLAG_NULLABLE 2
#define ARROW_FLAG_MAP_KEYS_SORTED 4

#ifdef __cplusplus
extern "C" {
#endif

struct ArrowSchema {
    const char* format;
    const char* name;
    const char* metadata;
    int64_t flags;
    int64_t n_children;
    struct ArrowSchema** children;
    struct ArrowSchema* dictionary;

    void (*release)(struct ArrowSchema*);
    void* private_data;
};

struct ArrowArray {
    int64_t length;
    int64_t null_count;
    int64_t offset;
    int64_t n_buffers;
    int64_t n_children;
    const void** buffers;
    struct ArrowArray** children;
    struct ArrowArray* dictionary;

    void (*release)(struct ArrowArray*);
    void* private_data;
};

#ifdef __cplusplus
}
#endif

#endif // ARROW_C_DATA_INTERFACE

#ifndef ARROW_C_STREAM_INTERFACE
#define ARROW_C_STREAM_INTERFACE

#ifdef __cplusplus
extern "C" {
#endif

struct ArrowArrayStream {
    int (*get_schema)(struct ArrowArrayStream*, struct ArrowSchema* out);
    int (*get_next)(struct ArrowArrayStream*, struct ArrowArray* out);
    const char* (*get_last_error)(struct ArrowArrayStream*);

    void (*release)(struct ArrowArrayStream*);
    void* private_data;
};

#ifdef __cplusplus
}
#endif

#endif // ARROW_C_STREAM_INTERFACE

static_assert(sizeof(int32_t) == 4, "int32_t must be 4 bytes");
static_assert(sizeof(int64_t) == 8, "int64_t must be 8 bytes");
static_assert(std::is_standard_layout_v<ArrowSchema>, "ArrowSchema must be standard layout");
static_assert(std::is_standard_layout_v<ArrowArray>, "ArrowArray must be standard layout");
static_assert(std::is_standard_layout_v<ArrowArrayStream>, "ArrowArrayStream must be standard layout");
static_assert(std::is_trivially_copyable_v<ArrowSchema>, "ArrowSchema must be trivially copyable");
static_assert(std::is_trivially_copyable_v<ArrowArray>, "ArrowArray must be trivially copyable");
static_assert(std::is_trivially_copyable_v<ArrowArrayStream>, "ArrowArrayStream must be trivially copyable");

#if INTPTR_MAX == INT64_MAX
static_assert(sizeof(void*) == 8, "expected 64-bit pointer");
static_assert(sizeof(ArrowSchema) == 72, "ArrowSchema size mismatch on 64-bit");
static_assert(offsetof(ArrowSchema, format) == 0);
static_assert(offsetof(ArrowSchema, name) == 8);
static_assert(offsetof(ArrowSchema, metadata) == 16);
static_assert(offsetof(ArrowSchema, flags) == 24);
static_assert(offsetof(ArrowSchema, n_children) == 32);
static_assert(offsetof(ArrowSchema, children) == 40);
static_assert(offsetof(ArrowSchema, dictionary) == 48);
static_assert(offsetof(ArrowSchema, release) == 56);
static_assert(offsetof(ArrowSchema, private_data) == 64);

static_assert(sizeof(ArrowArray) == 80, "ArrowArray size mismatch on 64-bit");
static_assert(offsetof(ArrowArray, length) == 0);
static_assert(offsetof(ArrowArray, null_count) == 8);
static_assert(offsetof(ArrowArray, offset) == 16);
static_assert(offsetof(ArrowArray, n_buffers) == 24);
static_assert(offsetof(ArrowArray, n_children) == 32);
static_assert(offsetof(ArrowArray, buffers) == 40);
static_assert(offsetof(ArrowArray, children) == 48);
static_assert(offsetof(ArrowArray, dictionary) == 56);
static_assert(offsetof(ArrowArray, release) == 64);
static_assert(offsetof(ArrowArray, private_data) == 72);

static_assert(sizeof(ArrowArrayStream) == 40, "ArrowArrayStream size mismatch on 64-bit");
static_assert(offsetof(ArrowArrayStream, get_schema) == 0);
static_assert(offsetof(ArrowArrayStream, get_next) == 8);
static_assert(offsetof(ArrowArrayStream, get_last_error) == 16);
static_assert(offsetof(ArrowArrayStream, release) == 24);
static_assert(offsetof(ArrowArrayStream, private_data) == 32);
#endif

namespace arrow_cdata_guard {

inline constexpr int64_t kArrowFlagAllKnown =
    ARROW_FLAG_DICTIONARY_ORDERED | ARROW_FLAG_NULLABLE | ARROW_FLAG_MAP_KEYS_SORTED;

inline constexpr std::size_t kDefaultMaxDepth = 64;
inline constexpr std::size_t kDefaultAlignment = 8;

struct BufferSpan {
    const std::uint8_t* data = nullptr;
    std::size_t size_bytes = 0;

    [[nodiscard]] bool empty() const noexcept { return data == nullptr || size_bytes == 0; }
};

struct BufferDescriptor {
    bool is_null = false;
    std::optional<std::uint64_t> address;
    std::optional<std::uint64_t> size_bytes;
    std::optional<std::vector<std::uint8_t>> bytes;
    std::optional<std::vector<std::int64_t>> offsets;
};

struct SchemaDescriptor {
    std::string id;
    std::string format;
    std::string name;
    bool released = false;
    int64_t flags = 0;
    std::optional<std::vector<std::uint8_t>> metadata_bytes;
    std::optional<int64_t> declared_n_children;
    bool children_is_null = false;
    std::vector<SchemaDescriptor> children;
    std::vector<std::string> child_refs;
    std::optional<std::vector<SchemaDescriptor>> dictionary;
};

struct ArrayDescriptor {
    std::string name;
    bool released = false;
    int64_t length = 0;
    int64_t null_count = 0;
    int64_t offset = 0;
    std::optional<int64_t> declared_n_buffers;
    std::optional<int64_t> declared_n_children;
    bool buffers_is_null = false;
    bool children_is_null = false;
    std::vector<BufferDescriptor> buffers;
    std::vector<ArrayDescriptor> children;
    std::optional<std::vector<ArrayDescriptor>> dictionary;
};

struct LifecycleEventDescriptor {
    std::string target;
    int release_calls = 1;
    bool released_before_exit = true;
    bool release_cleared_without_call = false;
    bool private_data_corrupted = false;
};

struct Manifest {
    std::string name;
    std::vector<SchemaDescriptor> schemas;
    struct BatchEntry {
        std::string name;
        SchemaDescriptor schema;
        ArrayDescriptor array;
    };
    std::vector<BatchEntry> batches;
    std::vector<LifecycleEventDescriptor> lifecycle_events;
};

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_ABI_HPP
