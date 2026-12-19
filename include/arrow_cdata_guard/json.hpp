#ifndef ARROW_CDATA_GUARD_JSON_HPP
#define ARROW_CDATA_GUARD_JSON_HPP

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace arrow_cdata_guard {

class JsonValue {
public:
    using Array = std::vector<JsonValue>;
    using Object = std::map<std::string, JsonValue, std::less<>>;
    using Storage = std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object>;

    JsonValue() : value_(nullptr) {}
    JsonValue(std::nullptr_t) : value_(nullptr) {}
    JsonValue(bool b) : value_(b) {}
    JsonValue(int64_t i) : value_(i) {}
    JsonValue(double d) : value_(d) {}
    JsonValue(std::string s) : value_(std::move(s)) {}
    JsonValue(Array a) : value_(std::move(a)) {}
    JsonValue(Object o) : value_(std::move(o)) {}

    [[nodiscard]] bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(value_); }
    [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(value_); }
    [[nodiscard]] bool is_int() const noexcept { return std::holds_alternative<int64_t>(value_); }
    [[nodiscard]] bool is_double() const noexcept { return std::holds_alternative<double>(value_); }
    [[nodiscard]] bool is_number() const noexcept { return is_int() || is_double(); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(value_); }
    [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(value_); }
    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(value_); }

    [[nodiscard]] bool as_bool() const { return std::get<bool>(value_); }
    [[nodiscard]] int64_t as_int() const { return std::get<int64_t>(value_); }
    [[nodiscard]] double as_double() const {
        return is_double() ? std::get<double>(value_) : static_cast<double>(std::get<int64_t>(value_));
    }
    [[nodiscard]] const std::string& as_string() const { return std::get<std::string>(value_); }
    [[nodiscard]] const Array& as_array() const { return std::get<Array>(value_); }
    [[nodiscard]] const Object& as_object() const { return std::get<Object>(value_); }

    [[nodiscard]] const JsonValue* find(std::string_view key) const noexcept {
        if (!is_object()) {
            return nullptr;
        }
        const auto& obj = std::get<Object>(value_);
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }

private:
    Storage value_;
};

struct JsonParseResult {
    bool ok = false;
    JsonValue value;
    std::string error;
    std::size_t error_pos = 0;
};

[[nodiscard]] JsonParseResult parse_json(std::string_view input, std::size_t max_depth = 64);
[[nodiscard]] std::string json_escape(std::string_view input);
[[nodiscard]] std::string json_quote(std::string_view input);

} // namespace arrow_cdata_guard

#endif // ARROW_CDATA_GUARD_JSON_HPP
