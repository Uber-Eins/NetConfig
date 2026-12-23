# 简要介绍

Seshat 是一个使用 Rust 编写的规则去重工具。

它的职责很单一：从多个 URL 拉取规则文件，或从 `geosite.dat` 提取指定条目，按分类合并，做基础去重与覆盖裁剪，然后输出整理后的结果文件。项目本身只关注规则处理，不承担其他额外职责。

# 目前支持

- 按分类组织规则源，每个分类可配置多个 `urls`
- 每个分类可从同一个 `geosite.dat` 提取一个或多个条目，转换成文本规则后合并去重
- 并发下载远程规则文件
- 合并同一分类下的多个来源并输出单个 `.list` 文件
- 对以下规则做去重和覆盖裁剪
  - `DOMAIN`
  - `DOMAIN-SUFFIX`
  - `DOMAIN-KEYWORD`
  - `IP-CIDR`
  - `IP-CIDR6`
- 忽略空行和以 `#` 开头的注释行
- 对无法识别的规则行在临时合并清单中保留，发布时按平台过滤
- 如果配置了 `output_dir`，按 `<平台>/<分类>/` 发布
- 分类可启用 `mem_optimise`，将域名规则与 IP-CIDR 规则分别拆分为 Mihomo MRS 规则集
- `geosite` 提取出的规则与 URL 规则使用相同的 Clash/Mihomo 输出流程

# 用法说明

## 1. 准备配置文件

可以直接参考仓库中的 [config.example.toml](config.example.toml)。

最小配置示例：

```toml
temp_dir = "/tmp/rules"
output_dir = "./Rules"
concurrent_downloads = 16

[categories.Block]
mem_optimise = true
geosite = ["category-ads-all", "category-telemetry"]
quantumult_policy = "REJECT"
geosite_db = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
urls = [
    "https://example.com/a.list",
    { url = "https://example.com/b.list", format = "quantumult-x" },
    { url = "https://example.com/domains.yaml", format = "clash-domain" },
]

[categories.CN]
geosite = "CN"
geosite_db = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat"
urls = [
    "https://example.com/cn.list",
]
```

配置说明：

- `temp_dir`：下载文件和处理中间结果的目录。必须使用绝对路径，每次运行前会清空
- `output_dir`：可选，最终输出目录
- `concurrent_downloads`：可选，并发下载数，默认 `10`，必须大于 `0`
- `categories.<name>.urls`：字符串按 RULE-SET 读取，其他格式用 `{ url = "...", format = "..." }` 指定，可混用。
- `categories.<name>.quantumult_policy`：Quantumult X 输出策略，默认使用分类名。
- `categories.<name>.geosite`：可选，接受单个字符串或非空字符串数组。每个条目都支持 `name@attr`；多个条目取并集，再与同分类的 URL 规则一起去重。
- `categories.<name>.geosite_db`：配置 `geosite` 时必须提供。该分类的所有条目共用这个数据库；多个分类引用同一 URL 时也只下载和解析一次。
- `categories.<name>.mem_optimise`：可选布尔值，默认 `false`。启用后分别生成 domain、ipcidr MRS，并将其余兼容规则写入 `Mihomo/<name>/<name>.yaml`

分类至少提供 `urls` 或 `geosite` 之一，不需要 `type` 字段。
任一 URL 或 geosite 来源处理失败时，本次运行会中止，不会发布不完整产物。

## 2. 运行程序

使用默认配置文件 `config.toml`：

```bash
cargo run --release
```

指定配置文件路径：

```bash
cargo run --release -- ./config.toml
```

## 3. 查看输出

程序会先在 `temp_dir` 下按分类下载源文件，并在去重后生成 `分类名.list`。

设置 `output_dir = "./Rules"` 后，以 `REJECT` 为例：

```text
Rules/
├── Mihomo/REJECT/
│   ├── REJECT-domain.mrs
│   ├── REJECT-ipcidr.mrs
│   └── REJECT.yaml
├── QuantumultX/REJECT/REJECT.list
├── Loon/REJECT/REJECT.list
├── Egern/REJECT/REJECT.yaml
└── Surge/REJECT/
    ├── REJECT_Domain.list
    └── REJECT.list
```

- **Mihomo**：YAML 使用 `behavior: classical`。启用 `mem_optimise` 时，域名和 IP 网段分别按需写入 `domain` 和 `ipcidr` 的 MRS，YAML 只保留其余兼容规则。两种模式都排除 `USER-AGENT`、`URL-REGEX` 等不支持的类型，含不兼容条件的逻辑规则整体跳过。
- **QuantumultX**：带策略的分流规则，IPv6 使用 `ip6-cidr`，不附加 `no-resolve`。
- **Loon**：不带策略的订阅规则，支持域名、关键词、通配符、IP、ASN、GEOIP、USER-AGENT 和 URL-REGEX。
- **Egern**：每个分类输出一份 [YAML 规则集合](https://egernapp.com/zh-CN/docs/configuration/rules/)，域名、IP 等条件按 `*_set` 分组，不受 `mem_optimise` 影响。仅当所有 IP 类规则都带 `no-resolve` 时启用 `no_resolve`。暂不转换 `AND`、`OR`、`NOT`。
- **Surge**：`<name>_Domain.list` 用作 DOMAIN-SET，`<name>.list` 用作 RULE-SET，两者互补。

完整合并清单只保留在 `temp_dir`。所有平台文件生成成功后才会统一发布。旧的根目录清单和 `Clash/` 文件不会自动删除或更新。

在 Egern 主配置中引用规则集合并指定策略：

```yaml
rules:
  - rule_set:
      match: https://raw.githubusercontent.com/Uber-Eins/NetConfig/main/Rules/Egern/REJECT/REJECT.yaml
      policy: REJECT
```

## 4. 输入格式要求

每个来源只应包含同一分类的匹配条件，不要导入带多种策略的完整配置。格式由 `format` 指定，不根据扩展名猜测：

| format | 输入 |
|---|---|
| `ruleset`（默认） | 每行一个规则，见下例 |
| `quantumult-x` | `host`、`host-suffix`、`host-keyword`、`host-wildcard`、`ip-cidr`、`ip6-cidr`、`ip-asn`、`geoip`、`user-agent`。移除原策略和接口选项，不支持的类型会中止导入 |
| `clash-classical` | YAML `payload` 中的 RULE-SET 字符串 |
| `clash-domain` | YAML `payload` 中的域名，`+.example.org` 包含根域；`.example.org` 和整段 `*` 转为 DOMAIN-REGEX，仅保留在支持的输出中 |
| `clash-ipcidr` | YAML `payload` 中的 IPv4 / IPv6 CIDR |
| `surge-domain-set` | `example.org` 精确匹配，`.example.org` 包含根域及子域 |
| `domain` / `domain-suffix` | 每行一个纯域名，分别按精确匹配 / 包含子域导入 |

RULE-SET 示例：

```text
DOMAIN,example.com
DOMAIN-SUFFIX,example.com
DOMAIN-KEYWORD,example
IP-CIDR,10.0.0.0/8
IP-CIDR6,2001:db8::/32
```

当分类配置了 `geosite` 时，程序会先把 geosite 条目转换成近似的 ruleset 文本：

- `RootDomain` -> `DOMAIN-SUFFIX`
- `Full` -> `DOMAIN`
- `Plain` -> `DOMAIN-KEYWORD`
- `Regex` -> `DOMAIN-REGEX`
