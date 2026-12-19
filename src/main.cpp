#include "arrow_cdata_guard/analyzer.hpp"
#include "arrow_cdata_guard/json.hpp"
#include "arrow_cdata_guard/schema_validator.hpp"

#include <charconv>
#include <iostream>
#include <string>
#include <string_view>

namespace {

using namespace arrow_cdata_guard;

void print_usage() {
    std::cout
        << "arrow-cdata-guard " << kToolVersion << " - Apache Arrow C Data Interface ABI validator\n\n"
        << "Usage:\n"
        << "  arrow-cdata-guard verify <manifest.json> [--format text|json|sarif] [--align 8|64] [--strict]\n"
        << "  arrow-cdata-guard validate-format <format-string> [--format text|json]\n"
        << "  arrow-cdata-guard demo [--format text|json] [--align 8|64]\n"
        << "  arrow-cdata-guard rules [--format text|json]\n"
        << "  arrow-cdata-guard --help | --version\n\n"
        << "Exit codes:\n"
        << "  0  Pass (no blocking findings)\n"
        << "  1  Invalid arguments, missing file, or malformed JSON manifest\n"
        << "  2  Blocking ABI/lifecycle findings (errors, or any finding with --strict)\n";
}

bool parse_align(std::string_view val, std::size_t& out) {
    std::size_t n = 0;
    auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), n);
    if (ec != std::errc{} || ptr != val.data() + val.size()) {
        return false;
    }
    if (n != 8 && n != 64) {
        return false;
    }
    out = n;
    return true;
}

int cmd_verify(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "error: verify requires <manifest.json>\n";
        return 1;
    }
    const std::string path = argv[2];
    std::string fmt = "text";
    ValidationOptions options;

    for (int i = 3; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--format") {
            if (i + 1 >= argc) {
                std::cerr << "error: --format requires a value (text|json|sarif)\n";
                return 1;
            }
            fmt = argv[++i];
            if (fmt != "text" && fmt != "json" && fmt != "sarif") {
                std::cerr << "error: unsupported format '" << fmt << "' (expected text|json|sarif)\n";
                return 1;
            }
        } else if (arg == "--align") {
            if (i + 1 >= argc || !parse_align(argv[++i], options.alignment)) {
                std::cerr << "error: --align requires 8 or 64\n";
                return 1;
            }
        } else if (arg == "--strict") {
            options.strict = true;
        } else {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return 1;
        }
    }

    auto loaded = load_manifest_from_file(path, options.max_depth);
    if (!loaded.ok) {
        std::cerr << "error: " << loaded.error << "\n";
        return 1;
    }

    auto findings = verify_manifest(loaded.manifest, options);
    if (fmt == "text") {
        std::cout << format_findings_text(path, findings);
    } else if (fmt == "json") {
        std::cout << format_findings_json(path, findings, options);
    } else {
        std::cout << format_findings_sarif(path, findings);
    }

    const auto counts = count_findings(findings);
    const bool fail = options.strict ? (counts.total() > 0) : (counts.errors > 0);
    return fail ? 2 : 0;
}

int cmd_validate_format(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "error: validate-format requires <format-string>\n";
        return 1;
    }
    const std::string format_str = argv[2];
    std::string out_fmt = "text";
    for (int i = 3; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--format") {
            if (i + 1 >= argc) {
                std::cerr << "error: --format requires text|json\n";
                return 1;
            }
            out_fmt = argv[++i];
            if (out_fmt != "text" && out_fmt != "json") {
                std::cerr << "error: unsupported format '" << out_fmt << "' (expected text|json)\n";
                return 1;
            }
        } else {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return 1;
        }
    }

    const auto pf = parse_format_string(format_str);
    if (out_fmt == "json") {
        std::cout << "{"
                  << "\"format\": " << json_quote(format_str)
                  << ", \"valid\": " << (pf.valid ? "true" : "false")
                  << ", \"unsupported\": " << (pf.unsupported ? "true" : "false")
                  << ", \"expected_buffers\": " << pf.expected_buffers
                  << ", \"expected_children\": " << pf.expected_children
                  << ", \"error\": " << json_quote(pf.error)
                  << "}\n";
    } else if (pf.valid) {
        std::cout << "valid: '" << format_str << "' (expected_buffers=" << pf.expected_buffers
                  << ", expected_children=" << pf.expected_children << ")\n";
    } else {
        std::cout << "invalid: '" << format_str << "': " << pf.error << "\n";
    }
    return pf.valid ? 0 : 2;
}

int cmd_demo(int argc, char** argv) {
    std::string out_fmt = "text";
    ValidationOptions options;
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--format") {
            if (i + 1 >= argc) {
                std::cerr << "error: --format requires text|json\n";
                return 1;
            }
            out_fmt = argv[++i];
            if (out_fmt != "text" && out_fmt != "json") {
                std::cerr << "error: unsupported format '" << out_fmt << "' (expected text|json)\n";
                return 1;
            }
        } else if (arg == "--align") {
            if (i + 1 >= argc || !parse_align(argv[++i], options.alignment)) {
                std::cerr << "error: --align requires 8 or 64\n";
                return 1;
            }
        } else {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return 1;
        }
    }

    auto scenarios = run_demo_scenarios(options);
    if (out_fmt == "json") {
        std::cout << format_demo_json(scenarios);
    } else {
        std::cout << format_demo_text(scenarios);
    }
    return 0;
}

int cmd_rules(int argc, char** argv) {
    std::string out_fmt = "text";
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--format") {
            if (i + 1 >= argc) {
                std::cerr << "error: --format requires text|json\n";
                return 1;
            }
            out_fmt = argv[++i];
            if (out_fmt != "text" && out_fmt != "json") {
                std::cerr << "error: unsupported format '" << out_fmt << "' (expected text|json)\n";
                return 1;
            }
        } else {
            std::cerr << "error: unknown option '" << arg << "'\n";
            return 1;
        }
    }
    std::cout << (out_fmt == "json" ? format_rules_json() : format_rules_text());
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }
    const std::string_view cmd = argv[1];
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_usage();
        return 0;
    }
    if (cmd == "--version" || cmd == "-v" || cmd == "version") {
        std::cout << kToolName << " " << kToolVersion << "\n";
        return 0;
    }
    if (cmd == "verify") {
        return cmd_verify(argc, argv);
    }
    if (cmd == "validate-format") {
        return cmd_validate_format(argc, argv);
    }
    if (cmd == "demo") {
        return cmd_demo(argc, argv);
    }
    if (cmd == "rules") {
        return cmd_rules(argc, argv);
    }
    std::cerr << "error: unknown subcommand '" << cmd << "'\n";
    print_usage();
    return 1;
}
