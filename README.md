# arrow-cdata-guard

零依赖 C++20 **Apache Arrow C Data Interface** ABI 校验器、零拷贝生命周期（双释放 / 泄漏 / 契约违背）审计器与 **OASIS SARIF v2.1.0** CLI 工具。

- **语言与标准**：C++20（零 `libarrow` 依赖、零网络 `FetchContent` 依赖，离线确定性构建）
- **仓库可见性**：PUBLIC（MIT License）
- **选题灵感**：[Building Quixote: A C++20 Arrow Query Engine Written with Coding Agents](https://kenn.io/blog/building-quixote/)

## 复用的标准/规范 vs 本仓薄封装

| 层次 | 复用官方标准 / 规范 | 本仓自研薄封装 |
| --- | --- | --- |
| C ABI 结构体与常量 | [Apache Arrow C Data Interface](https://arrow.apache.org/docs/format/CDataInterface.html)（`ArrowSchema`、`ArrowArray`、`ARROW_FLAG_*`）与 [C Stream Interface](https://arrow.apache.org/docs/format/CStreamInterface.html)（`ArrowArrayStream`） | `include/arrow_cdata_guard/abi.hpp`：标准布局与 64 位字段偏移 `static_assert`、离线清单描述符 |
| 列式内存布局与格式语法 | [Apache Arrow Columnar Format](https://arrow.apache.org/docs/format/Columnar.html) 与 format 字符串规范 | `schema_validator.hpp/.cpp` 与 `array_validator.hpp/.cpp`：格式字符串解析、元数据线格式边界校验、缓冲区/偏移量/位图 popcount/对齐检查 |
| 静态分析报告格式 | [OASIS SARIF v2.1.0 规范](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) 与 [官方 JSON Schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)（另见 [SchemaStore](https://json.schemastore.org/sarif-2.1.0.json)） | `json.hpp/.cpp` 与 `analyzer.hpp/.cpp`：有界严格 JSON 解析器、转义输出器、`ACG001`..`ACG010` 报告渲染 |
| 所有权与 `release` 协议 | Arrow C Data Interface 生产者-消费者释放回调语义 | `lifecycle_guard.hpp/.cpp`：无 UB `release` 跳板与线程安全注册表，拦截双释放、泄漏、跳板绕过与 `private_data` 篡改 |
| 构建与测试框架 | [C++20 标准参考](https://en.cppreference.com/w/cpp/20.html) 与 [CMake 文档](https://cmake.org/cmake/help/latest/index.html) | `CMakeLists.txt`、CTest 单元测试与 GitHub Actions Windows/Linux 矩阵 CI |

## 规则目录（`ACG001`..`ACG010`）

| 规则 ID | 默认级别 | 名称 | 说明 |
| --- | --- | --- | --- |
| `ACG001` | `error` | `released-or-null-release` | `ArrowSchema` 或 `ArrowArray` 的 `release == nullptr`（已释放或未初始化，存在 UAF 风险） |
| `ACG002` | `error` | `invalid-or-unsupported-format` | 格式字符串非法，或为本构建暂不支持的 Arrow 扩展格式（如 `+vl`、`+vL`、`+r`） |
| `ACG003` | `error` | `child-buffer-count-mismatch` | 非法 `flags`、字典配对/索引类型错误、`n_children`/`n_buffers` 不匹配、空指针或重复子节点指针别名 |
| `ACG004` | `error` | `negative-or-overflow-extent` | `length`/`offset` 为负、`offset + length` 溢出、定长字节乘法溢出或嵌套子数组长度不足 |
| `ACG005` | `error` | `buffer-truncation-or-oob-offsets` | 缓冲区截断、必要缓冲区为空，或变长偏移量存在负值、非单调递减或越界 |
| `ACG006` | `warning` | `misaligned-buffer-address` | 非空缓冲区指针/地址未按 `--align`（8 或 64 字节）对齐 |
| `ACG007` | `error` | `validity-bitmap-null-count-mismatch` | `null_count` 越界、缺失必要有效性位图，或位图 popcount 与声明 `null_count` 不一致 |
| `ACG008` | `error` | `malformed-metadata-wire-format` | `ArrowSchema.metadata` 二进制 `int32` 长度前缀线格式截断、负长度或存在尾随字节 |
| `ACG009` | `error` | `schema-cycle-or-depth-limit` | 指针图存在环，或递归深度超过限制（默认 `64`） |
| `ACG010` | `error` | `lifecycle-contract-violation` | 双释放、未释放泄漏、父释放漏释子节点、未调用跳板直接清零 `release` 或篡改 `private_data` |

## 支持的 Arrow Format 字符串

- 空与基础类型：`n`、`b`、`c/C/s/S/i/I/l/L`、`e/f/g`
- 变长与视图：`z/Z/vz/u/U/vu`
- 定长二进制与小数：`w:N`（`N >= 1`）、`d:P,S[,B]`（`B ∈ {32, 64, 128, 256}`，默认 `128`）
- 时间与间隔：`tdD/tdm`、`tts/ttm/ttu/ttn`、`ts[s|m|u|n]:tz`、`tD[s|m|u|n]`、`tiM/tiD/tin`
- 嵌套类型：`+l`、`+L`、`+s`、`+w:N`、`+m`、`+us:i,j,...`、`+ud:i,j,...`（`0..127` 且无重复）
- **明确拒收为暂不支持（`ACG002`，`unsupported=true`）**：`+vl`、`+vL`、`+r`

## 构建与测试

### Windows（MSVC + Ninja + CTest）

先初始化 `vcvars64.bat` 以确保 MSVC `link.exe` 优先：

```bat
call "<VS2022>\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure -V
```

### Linux / macOS（GCC 或 Clang + Ninja + CTest）

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure -V
```

## CLI 用法与退出码

- `arrow-cdata-guard verify <manifest.json> [--format text|json|sarif] [--align 8|64] [--strict]`
- `arrow-cdata-guard validate-format <format-string> [--format text|json]`
- `arrow-cdata-guard demo [--format text|json] [--align 8|64]`
- `arrow-cdata-guard rules [--format text|json]`
- `arrow-cdata-guard --help | --version`

退出码：`0` 通过；`1` 参数错误、文件缺失或 JSON 格式非法；`2` 存在阻断性问题（默认 `error` 级，`--strict` 下任意 finding）。

## 实测结果摘录

- **构建环境**：MSVC `19.44.35230.0`（`/W4 /permissive- /utf-8 /EHsc`）、CMake `4.4.4`、Ninja `1.13.2`、CTest `4.4.4`
- **编译告警**：`0` 警告、`0` 错误（静态库 + CLI + 单测共 11 个 Ninja 构建步骤）
- **CTest 结果**：`100% tests passed out of 1`（`test suites passed: 10, failed assertions: 0`，总耗时 `0.10 sec`）
- **CLI 烟雾测试**：
  - `arrow-cdata-guard --version` → `arrow-cdata-guard 0.1.0`（退出码 `0`）
  - `arrow-cdata-guard rules` → 输出 `ACG001`..`ACG010`（退出码 `0`）
  - `arrow-cdata-guard demo` → 8 个内存零拷贝场景全部完成（正常批 `tracked=2 released=2 live=0`；非单调/越界偏移 `ACG005`；`null_count` 失配 `ACG007`；元数据截断 `ACG008`；循环 Schema `ACG009`；未对齐缓冲区 `ACG006`；双释放拦截 `ACG010` `double_release=1`；泄漏子节点 `ACG010` `live=1`；退出码 `0`）
  - `arrow-cdata-guard verify examples/clean_manifest.json --align 64 --strict` → `findings: 0 (error=0, warning=0, note=0)`（退出码 `0`）
  - `arrow-cdata-guard verify examples/vulnerable_manifest.json --format sarif` → 有效 SARIF `2.1.0` JSON，`rules=10`、`results=14`，覆盖 `ACG001`..`ACG010` 全部 10 条规则（退出码 `2`）
  - `arrow-cdata-guard validate-format "d:18,4"` → `valid`（退出码 `0`）；`arrow-cdata-guard validate-format "bad:fmt"` → `invalid`（退出码 `2`）
  - `arrow-cdata-guard verify examples/missing.json` → 退出码 `1`

## 已核验参考资料

以下 9 条外部链接均已实测返回 HTTP `200`：

1. https://arrow.apache.org/docs/format/CDataInterface.html
2. https://arrow.apache.org/docs/format/CStreamInterface.html
3. https://arrow.apache.org/docs/format/Columnar.html
4. https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json
5. https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
6. https://json.schemastore.org/sarif-2.1.0.json
7. https://kenn.io/blog/building-quixote/
8. https://en.cppreference.com/w/cpp/20.html
9. https://cmake.org/cmake/help/latest/index.html

## 局限性说明

- 本工具定位为**离线 JSON 描述清单检查**与**受控内存 ABI 契约校验**，不链接 `libarrow`，也不替代真实 Arrow 运行时或完整的查询引擎类型检查。
- 本工具不是 AddressSanitizer（ASan）、UBSan 或动态内存越界解引用检测器；对于未提供字节长度描述符的裸指针，仅能校验对齐性与结构体不变量，无法凭空推导底层分配长度。
- 不支持加载或执行任意外部 `.dll`/`.so` 插件，也不对外部二进制的 ABI 兼容性提供担保。
- `ArrowArrayStream` 在 `abi.hpp` 中提供标准布局定义与 `static_assert` 核验，暂未实现跨线程流式消费者状态机审计。
- Arrow 扩展布局 `+vl`（ListView）、`+vL`（LargeListView）、`+r`（Run-End Encoded）当前仅明确识别并拒绝为 `unsupported`，不会伪装支持。
- `ArrowSchema.metadata` 解析假设当前主机端序（x86/x64/ARM64 LE 下为小端 `int32`），并施加安全上限（`1 MiB`）避免无界扫描。
