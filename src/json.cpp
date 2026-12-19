#include "arrow_cdata_guard/json.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <limits>

namespace arrow_cdata_guard {
namespace {

class JsonParser {
public:
    JsonParser(std::string_view input, std::size_t max_depth)
        : input_(input), max_depth_(max_depth) {}

    JsonParseResult parse() {
        skip_ws();
        if (pos_ >= input_.size()) {
            return fail("empty JSON input");
        }
        JsonValue val;
        if (!parse_value(val, 0)) {
            return fail(error_);
        }
        skip_ws();
        if (pos_ != input_.size()) {
            return fail("trailing characters after JSON value");
        }
        return JsonParseResult{true, std::move(val), {}, 0};
    }

private:
    JsonParseResult fail(std::string msg) {
        return JsonParseResult{false, nullptr, std::move(msg), pos_};
    }

    bool set_error(std::string msg) {
        if (error_.empty()) {
            error_ = std::move(msg);
        }
        return false;
    }

    void skip_ws() noexcept {
        while (pos_ < input_.size()) {
            const char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool parse_value(JsonValue& out, std::size_t depth) {
        if (depth > max_depth_) {
            return set_error("maximum JSON nesting depth exceeded");
        }
        skip_ws();
        if (pos_ >= input_.size()) {
            return set_error("unexpected end of JSON input");
        }
        const char c = input_[pos_];
        if (c == '{') {
            return parse_object(out, depth + 1);
        }
        if (c == '[') {
            return parse_array(out, depth + 1);
        }
        if (c == '"') {
            std::string s;
            if (!parse_string(s)) {
                return false;
            }
            out = std::move(s);
            return true;
        }
        if (c == 't') {
            return parse_literal("true", JsonValue(true), out);
        }
        if (c == 'f') {
            return parse_literal("false", JsonValue(false), out);
        }
        if (c == 'n') {
            return parse_literal("null", JsonValue(nullptr), out);
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return parse_number(out);
        }
        return set_error("unexpected token in JSON value");
    }

    bool parse_literal(std::string_view lit, JsonValue val, JsonValue& out) {
        if (input_.substr(pos_, lit.size()) != lit) {
            return set_error("invalid literal token");
        }
        pos_ += lit.size();
        out = std::move(val);
        return true;
    }

    static bool parse_hex4(std::string_view s, std::size_t& pos, std::uint32_t& code) {
        if (pos + 4 > s.size()) {
            return false;
        }
        std::uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s[pos + static_cast<std::size_t>(i)];
            val <<= 4;
            if (c >= '0' && c <= '9') {
                val |= static_cast<std::uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                val |= static_cast<std::uint32_t>(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                val |= static_cast<std::uint32_t>(c - 'A' + 10);
            } else {
                return false;
            }
        }
        pos += 4;
        code = val;
        return true;
    }

    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool parse_string(std::string& out) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            return set_error("expected '\"'");
        }
        ++pos_;
        out.clear();
        while (pos_ < input_.size()) {
            const unsigned char uc = static_cast<unsigned char>(input_[pos_]);
            if (uc == '"') {
                ++pos_;
                return true;
            }
            if (uc < 0x20u) {
                return set_error("unescaped control character in JSON string");
            }
            if (uc != '\\') {
                out.push_back(static_cast<char>(uc));
                ++pos_;
                continue;
            }
            ++pos_;
            if (pos_ >= input_.size()) {
                return set_error("unterminated escape sequence in JSON string");
            }
            const char esc = input_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    std::uint32_t cp = 0;
                    if (!parse_hex4(input_, pos_, cp)) {
                        return set_error("invalid \\uXXXX escape in JSON string");
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
                            return set_error("missing low surrogate in JSON string");
                        }
                        pos_ += 2;
                        std::uint32_t low = 0;
                        if (!parse_hex4(input_, pos_, low) || low < 0xDC00u || low > 0xDFFFu) {
                            return set_error("invalid low surrogate in JSON string");
                        }
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        return set_error("unexpected low surrogate in JSON string");
                    }
                    append_utf8(out, cp);
                    break;
                }
                default:
                    return set_error("invalid escape character in JSON string");
            }
        }
        return set_error("unterminated JSON string");
    }

    bool parse_number(JsonValue& out) {
        const std::size_t start = pos_;
        if (input_[pos_] == '-') {
            ++pos_;
            if (pos_ >= input_.size()) {
                return set_error("invalid number");
            }
        }
        if (input_[pos_] == '0') {
            ++pos_;
        } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return set_error("invalid number");
        }

        bool is_float = false;
        if (pos_ < input_.size() && input_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return set_error("invalid fractional part in number");
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
                return set_error("invalid exponent in number");
            }
            while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
                ++pos_;
            }
        }

        const std::string_view token = input_.substr(start, pos_ - start);
        if (!is_float) {
            int64_t ival = 0;
            auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), ival);
            if (ec == std::errc{} && ptr == token.data() + token.size()) {
                out = ival;
                return true;
            }
            return set_error("integer literal out of int64 range");
        }

        double dval = 0.0;
        std::string buf(token);
        char* end = nullptr;
        dval = std::strtod(buf.c_str(), &end);
        if (end != buf.c_str() + buf.size() || !std::isfinite(dval)) {
            return set_error("floating-point literal invalid or out of range");
        }
        out = dval;
        return true;
    }

    bool parse_array(JsonValue& out, std::size_t depth) {
        if (depth > max_depth_) {
            return set_error("maximum JSON nesting depth exceeded");
        }
        ++pos_; // '['
        JsonValue::Array arr;
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            out = std::move(arr);
            return true;
        }
        for (;;) {
            JsonValue elem;
            if (!parse_value(elem, depth)) {
                return false;
            }
            arr.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= input_.size()) {
                return set_error("unterminated JSON array");
            }
            if (input_[pos_] == ',') {
                ++pos_;
                skip_ws();
                if (pos_ < input_.size() && input_[pos_] == ']') {
                    return set_error("trailing comma in JSON array");
                }
                continue;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                out = std::move(arr);
                return true;
            }
            return set_error("expected ',' or ']' in JSON array");
        }
    }

    bool parse_object(JsonValue& out, std::size_t depth) {
        if (depth > max_depth_) {
            return set_error("maximum JSON nesting depth exceeded");
        }
        ++pos_; // '{'
        JsonValue::Object obj;
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            out = std::move(obj);
            return true;
        }
        for (;;) {
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != '"') {
                return set_error("expected object key string");
            }
            std::string key;
            if (!parse_string(key)) {
                return false;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                return set_error("expected ':' after object key");
            }
            ++pos_;
            JsonValue val;
            if (!parse_value(val, depth)) {
                return false;
            }
            auto [it, inserted] = obj.emplace(std::move(key), std::move(val));
            if (!inserted) {
                return set_error("duplicate key in JSON object");
            }
            skip_ws();
            if (pos_ >= input_.size()) {
                return set_error("unterminated JSON object");
            }
            if (input_[pos_] == ',') {
                ++pos_;
                skip_ws();
                if (pos_ < input_.size() && input_[pos_] == '}') {
                    return set_error("trailing comma in JSON object");
                }
                continue;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                out = std::move(obj);
                return true;
            }
            return set_error("expected ',' or '}' in JSON object");
        }
    }

    std::string_view input_;
    std::size_t max_depth_;
    std::size_t pos_ = 0;
    std::string error_;
};

} // namespace

JsonParseResult parse_json(std::string_view input, std::size_t max_depth) {
    JsonParser parser(input, max_depth);
    return parser.parse();
}

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string json_quote(std::string_view input) {
    return "\"" + json_escape(input) + "\"";
}

} // namespace arrow_cdata_guard
