# rust-llms-txt-guard (`ltg`)

离线、确定性、零 `unsafe`（`#![forbid(unsafe_code)]`）的 Rust CLI 与库，用于审计 AI Agent 文档上下文包（`llms.txt`、`llms-full.txt` 以及兼容 `context7.json` 子集的文档清单 JSON）。

> 本项目仅做本地静态审计，不发起任何 outbound HTTP 请求，也不调用任何 LLM 客户端。

## 中文说明：项目目标与威胁模型

越来越多研发团队会把 `llms.txt` / `llms-full.txt` 与文档清单（参考 Upstash Context7 等 AI 文档索引实践）直接喂给代码代理或 IDE 助手。未经审计的文档上下文包存在五类典型风险：

1. **结构失配与越界链接（`LTG001`–`LTG002`）**：缺少唯一 H1、缺少 blockquote 摘要、列表链接格式畸形、本地文档断链、编码路径穿越（`../`、`%2e%2e%2f`）或符号链接逃逸。
2. **来源缺失与版本漂移（`LTG003`–`LTG005`）**：清单缺少 `source_url` / `license` / `version`、`updated_at` 过期、引用浮动分支或标签（`latest`、`main`、`master`、`HEAD`、`@latest` 等）、文档 URL 重复。
3. **间接提示注入与混淆（`LTG006`–`LTG009`）**：HTML 注释隐藏指令覆盖提示、Unicode BiDi 控制符 / 零宽字符 / Tag 不可见字符、危险 URI Scheme（`javascript:`、`data:`、`file:`、`vbscript:`）、高风险远端脚本管道直连 Shell 执行（`curl` / `wget` 管道送入 `sh`、`iwr` 管道送入 `iex`、编码 PowerShell）。
4. **上下文 Token 预算膨胀（`LTG010`–`LTG011`）**：单分片或总估算 Token 超限、跨章节或跨文档完全重复与高相似度（Jaccard）分片堆积。
5. **敏感凭据与宿主路径泄露（`LTG012`）**：文档中意外混入常见令牌/私钥前缀、硬编码凭据赋值或宿主用户绝对路径。

## 规则清单（`LTG001`–`LTG012`）

| 规则 ID | 名称 | 分类 | 默认级别 | 说明 |
| --- | --- | --- | --- | --- |
| `LTG001` | `llms-structure-invalid` | structure | `error` | 缺失或多个 H1、缺少 blockquote 摘要、`llms.txt` 畸形链接列表项（已支持一层平衡括号 URL） |
| `LTG002` | `local-link-broken-or-escaping` | structure | `error` | 相对本地文档链接缺失，或通过 `../`、URL 编码、绝对路径、符号链接逃逸审计根目录 |
| `LTG003` | `manifest-provenance-missing` | provenance | `error` | 清单 JSON 缺失或无效 `source_url`、`license`、`version` 字段 |
| `LTG004` | `manifest-stale` | freshness | `warning` | 清单 `updated_at` / `as_of` 缺失、格式非法或相对于 `--as-of` 超过策略 `max_age_days`（默认 90 天） |
| `LTG005` | `unpinned-ref-or-duplicate-url` | freshness | `warning` | 未固定 SemVer 版本（浮动分支/标签/范围）或重复文档 URL |
| `LTG006` | `hidden-html-prompt-injection` | injection | `error` | HTML 注释（支持多行）内包含疑似提示注入或指令覆盖短语 |
| `LTG007` | `unicode-bidi-or-invisible` | obfuscation | `error` | 包含 Unicode BiDi 控制符、零宽字符、软连字符、BOM 或不可见 Tag 字符（`U+E0000..=U+E007F`） |
| `LTG008` | `dangerous-link-scheme` | injection | `error` | 链接或清单 URL 使用 `javascript:`、`data:`、`file:`、`vbscript:`（先剥离空白与控制字符） |
| `LTG009` | `risky-pipe-to-shell` | injection | `warning` | 启发式检测远端拉取直连 Shell 执行（如 `curl` / `wget` 管道送入 `sh`、`iwr` 管道送入 `iex`）及编码 PowerShell |
| `LTG010` | `token-budget-exceeded` | budget | `warning` | 单分片或总估算 Token 超过预算（默认单分片 4000 / 总计 24000） |
| `LTG011` | `duplicate-chunk-bloat` | budget | `warning` | 完全相同或高相似度（默认 Jaccard >= 0.85）的文档分片膨胀 |
| `LTG012` | `secret-or-local-path-leak` | hygiene | `error` | 检测常见云/代码平台令牌前缀、私钥头、硬编码凭据赋值（排除明显占位符）及宿主用户绝对路径 |

## 严格输入解析与策略机制

- **文件大小与深度上限**：单文件硬上限 `5 MiB`（元数据校验 + `Read::take` 防 TOCTOU 增长），JSON 最大嵌套深度 `32`。
- **严格 JSON 解析器（`src/json_strict.rs`）**：拒绝畸形 JSON、UTF-8 BOM、尾随数据、任意层级重复对象键（`duplicate object key`）以及超深嵌套。
- **策略文件（`--policy <file>`）**：支持 `max_age_days`、`max_chunk_tokens`、`max_total_tokens`、`similarity_threshold`、按规则 `enabled` / `severity` 覆盖，以及带可选 `expires`（`YYYY-MM-DD`）的 `suppressions`；评估时会明确区分生效抑制（`suppressed`）与已过期抑制（`expired_suppressions`，过期后不再抑制对应告警）。
- **退出码**：
  - `0`：审计通过 / 干净
  - `1`：CLI 参数、IO、解析或策略校验错误
  - `2`：`--strict` 模式下存在未抑制告警，或 `diff-audit` 检测到回归

## 复用清单 vs 薄胶水代码

**复用的纯 Rust 生态依赖（均无 C/C++ 构建依赖，`Cargo.lock` 共锁定 22 个包：21 个外部包 + 本 crate）**：

- `serde` `1.0.230`（`derive`）— 数据结构与自定义 `DeserializeSeed` 接口
- `serde_json` `1.0.157` — 严格流式 JSON 解析与 SARIF/JSON 输出序列化
- `walkdir` `2.5.1` — 有界目录遍历（跳过 `.git`、`target`、`node_modules` 等，不跟随符号链接）
- `regex` `1.13.2` — 线性时间正则表达式匹配（Markdown 链接、注入短语、管道命令、敏感前缀与路径模式）
- `semver` `1.0.28` — 精确 SemVer 版本校验

**薄胶水代码（`src/`）**：

- `src/date.rs`：纯整数 Howard Hinnant 公历日期校验与差值计算（支持闰年与 RFC3339 时间戳前缀，`SOURCE_DATE_EPOCH` 可复现默认日期）
- `src/json_strict.rs`：带深度限制、重复键拒绝与有界读取的严格 JSON 封装
- `src/parser.rs`：`llms.txt` / `llms-full.txt` / Markdown（围栏代码块隔离、多行 HTML 注释、平衡括号链接）及兼容 `context7.json` 子集清单解析
- `src/policy.rs`：严格策略加载、规则覆盖与到期抑制匹配
- `src/auditor.rs`：12 条确定性规则扫描、本地离线链接安全解析、Token 估算、Jaccard 分片去重、`diff-audit` 多重集回归检测、`demo` 自动清理临时目录
- `src/format.rs`：`text` / `json` / `markdown` / OASIS SARIF v2.1.0 格式化输出
- `src/cli.rs`：零额外依赖的 `std::env::args` 子命令分发

## 常用命令与实测输出

环境：`rustc 1.93.0 (254b59607 2026-01-19)`、`cargo 1.93.0 (083ac5135 2025-12-15)`、`stable-x86_64-pc-windows-msvc`。

```bash
# 构建（零告警）与运行锁定测试
cargo build --locked
cargo test --locked

# 查看版本与 12 条规则目录
ltg --version
ltg rules
ltg rules --format json

# 运行内置自检演示（临时目录自动清理）
ltg demo
ltg demo --format json

# 审计示例目录（干净示例退出 0；漏洞示例退出 2）
ltg audit examples/clean --as-of 2026-12-19 --strict
ltg audit examples/vulnerable --as-of 2026-12-19 --format sarif --strict
ltg audit examples/vulnerable --policy examples/policy.json --as-of 2026-12-19 --format json --strict

# 离线链接安全检查与回归对比
ltg check-links examples/clean --strict
ltg check-links examples/vulnerable --strict
ltg diff-audit examples/clean examples/clean --as-of 2026-12-19 --strict
ltg diff-audit examples/clean examples/vulnerable --as-of 2026-12-19 --strict
```

本次实测结果摘要（均由本地运行直接采集）：

- `cargo build --locked`：通过，0 告警（`dev` profile）。
- `cargo test --locked`：`0 passed`（lib unit）+ `0 passed`（bin unit）+ `15 passed; 0 failed; 0 ignored`（`tests/integration_tests.rs`）+ `0 passed`（doc-tests）。
- `ltg --version`：退出 `0`，输出 `ltg 0.1.0`。
- `ltg demo --format json`：退出 `0`，`all_passed=True`，`temp_dir_cleaned=True`，`rules_hit=12/12`，`clean_active=0`，`vuln_active=20 (err=12, warn=8)`。
- `ltg audit examples/clean --as-of 2026-12-19 --strict`：退出 `0`，`files=4 active=0 est_tokens=466 (budget 4000/24000)`。
- `ltg audit README.md --as-of 2026-12-19 --strict`：退出 `0`，`files=1 active=0`（0 告警；`LTG009` 曾如实捕获初版说明中的字面管道示例并已改写为文字描述）。
- `ltg audit examples/vulnerable --as-of 2026-12-19 --format sarif --strict`：退出 `2`，SARIF `2.1.0`，`rules=12`，`results=22`，规则分布：`LTG001: 3, LTG002: 2, LTG003: 2, LTG004: 1, LTG005: 5, LTG006: 1, LTG007: 1, LTG008: 2, LTG009: 2, LTG010: 1, LTG011: 1, LTG012: 1`。
- `ltg audit examples/vulnerable --policy examples/policy.json --as-of 2026-12-19 --format json --strict`：退出 `2`，`active_count=20`、`suppressed_count=2`、`error_count=14`、`warning_count=6`、`expired_suppressions=1`（`LTG004` 于 `2026-01-01` 过期，保留为活跃告警；`LTG009` 已被策略提升为 `error`）。
- `ltg check-links examples/clean --strict`：退出 `0`（`local_ok=4, ext_skip=3, broken_or_unsafe=0`）；`examples/vulnerable --strict`：退出 `2`（`local_ok=1, ext_skip=5, broken_or_unsafe=4`）。
- `ltg diff-audit`：`clean -> clean` 退出 `0`（`status=clean, delta=0`）；`clean -> vulnerable` 退出 `2`（`status=regressed, 0 -> 22, delta=22`）。
- 错误路径：缺失路径、非法 `--as-of`、重复键 JSON 清单均返回退出码 `1`。

## 已验证参考资料（均已实时校验 HTTP 200）

| 类别 | 名称 | URL |
| --- | --- | --- |
| 规范与来源 | llms.txt Proposal | https://llmstxt.org/ |
| 规范与来源 | upstash/context7 | https://github.com/upstash/context7 |
| 混淆与安全 | Unicode UAX #9 (BiDi Algorithm) | https://www.unicode.org/reports/tr9/ |
| 混淆与安全 | Unicode UAX #39 (Security Mechanisms) | https://www.unicode.org/reports/tr39/ |
| 混淆与安全 | Trojan Source | https://trojansource.codes/ |
| 混淆与安全 | OWASP Top 10 for LLM Applications | https://github.com/OWASP/www-project-top-10-for-large-language-model-applications |
| 混淆与安全 | OWASP Path Traversal | https://community.owasp.org/attacks/Path_Traversal |
| 混淆与安全 | OWASP Command Injection | https://community.owasp.org/attacks/Command_Injection |
| 输出格式 | OASIS SARIF Spec Repository | https://github.com/oasis-tcs/sarif-spec |
| 输出格式 | OASIS SARIF v2.1.0 Specification | https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html |
| 输出格式 | SARIF v2.1.0 JSON Schema | https://json.schemastore.org/sarif-2.1.0.json |
| 依赖文档 | serde (docs.rs) | https://docs.rs/serde/1.0.230/serde/ |
| 依赖文档 | serde_json (docs.rs) | https://docs.rs/serde_json/1.0.157/serde_json/ |
| 依赖文档 | walkdir (docs.rs) | https://docs.rs/walkdir/2.5.1/walkdir/ |
| 依赖文档 | regex (docs.rs) | https://docs.rs/regex/1.13.2/regex/ |
| 依赖文档 | semver (docs.rs) | https://docs.rs/semver/1.0.28/semver/ |
| 依赖仓库 | serde-rs/serde | https://github.com/serde-rs/serde |
| 依赖仓库 | serde-rs/json | https://github.com/serde-rs/json |
| 依赖仓库 | BurntSushi/walkdir | https://github.com/BurntSushi/walkdir |
| 依赖仓库 | rust-lang/regex | https://github.com/rust-lang/regex |
| 依赖仓库 | dtolnay/semver | https://github.com/dtolnay/semver |

## 已知局限性（诚实说明）

- **离线启发式**：不抓取外链，也不验证远端页面是否真实返回 200 或内容被篡改；`LTG006` / `LTG009` / `LTG012` 属于静态正则启发式，无法替代语义评审或秘密轮换工具。
- **Token 估算近似**：采用 `(ascii_chars + 3) / 4 + non_ascii_chars` 近似计算，不依赖具体模型分词器（BPE/SentencePiece）。
- **近似重复检测上限**：为避免超大规模文档库出现二次复杂度开销，Jaccard 近似去重仅在前 300 个唯一分片之间进行两两比较（完全一致分片无此上限）。
- **清单元数据兼容子集**：`context7.json` 解析器面向 `name`/`projectTitle`、`version`、`source_url`/`url`/`repository`、`license`、`updated_at`/`as_of` 以及 `entries`/`chunks`/`docs` 子集，不实现 Upstash 服务端完整配置校验。
- **Markdown 链接语法范围**：支持常见内联与一层平衡括号 URL；不支持引用式链接（`[ref][id]`）或超过一层嵌套的圆括号。
- **本地工具链缺失**：当前 Windows 构建环境未安装 `rustfmt` 与 `clippy` 组件（未运行、亦未伪造对应检查输出）。

## 许可

MIT
