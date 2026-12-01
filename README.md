![SylenceRule](https://socialify.git.ci/SynlenceLab/SylenceRule/image?custom_description=SynlenceLab&description=1&font=Rokkitt&logo=https://raw.githubusercontent.com/SynlenceLab/SylenceRule/refs/heads/Build/Data/IMG/LOGO-Trans.png&name=1&pattern=Circuit+Board&theme=Dark)

# SynlenceRule

Automated, deduplicated proxy rulesets with clean &amp; stable links. 静默构建的纯净规则集

> SynlenceRule 是一套为 Shadowrocket、Surge、Loon、QuantumultX、Clash
> 构建的分流规则集：按服务（Service）分文件，按平台输出，经过合并去重，
> 每日自动从活跃上游重建一次，仅在内容发生变化时提交。

---

## 目录

- [规则集规模](#规则集规模)
- [目录结构](#目录结构)
- [使用方法](#使用方法)
- [数据来源与许可证](#数据来源与许可证)
- [构建方式](#构建方式)
- [手工清单 source/](#手工清单-source)
- [更新机制](#更新机制)
- [常见问题](#常见问题)
- [致谢](#致谢)

---

## 规则集规模

首次重建后的规则集（提交 `32662ccc`，2026-12-01，全量运行
`46546997737` 成功完成）规模如下：

| 平台 | 文件数 | 说明 |
| --- | --- | --- |
| Shadowrocket | 4,274 | 每个服务 `<Service>.list` 与 `<Service>_Resolve.list` |
| Surge | 4,274 | 与 Shadowrocket 相同，另附 ASN 行 |
| Loon | 4,274 | 与 Shadowrocket 相同 |
| QuantumultX | 2,137 | 每个服务一个 `<Service>.list` |
| Clash | 10,685 | 每个服务 `.list`、`.yaml`、`_No_Resolve.yaml`、`_Domain.yaml`、`_Domain.txt` |
| **合计** | **25,644** | **2,137 个服务** |

2,137 个服务由约 670 个按服务精修的规则与 v2fly
domain-list-community 的 1,558 个分类、geoip 的国家分类合并去重后组成。

本地 9 服务抽样测试结果（`TEST-REPORT.md`）：800,230 条规则经去重合并后
剩 485,292 条，减少 314,938 条；全量首次运行加载 2,140 个服务、
4,641,552 条规则，0 个加载错误。

---

## 目录结构

```text
SynlenceRule
├── README.md                    # 本文件
├── Rules/                       # 重建后的规则集（主分支，每天原地替换）
│   ├── Shadowrocket/            # <Service>.list + <Service>_Resolve.list
│   ├── Surge/                   # 同上，另附 ASN 行
│   ├── Loon/                    # 同 Shadowrocket
│   ├── QuantumultX/             # <Service>.list
│   └── Clash/                   # .list / .yaml / _No_Resolve.yaml /
│                                # _Domain.yaml / _Domain.txt
├── tools/
│   └── generator.py             # 生成器（Python 3，仅标准库，1,416 行）
├── source/                      # 手工清单（见下）
│   ├── Advertising.list
│   ├── BlackList.list
│   ├── China.list
│   ├── GFW.list
│   └── Proxy.list
└── .github/
    └── workflows/
        └── build-rules.yml      # 每天 04:00 UTC 定时 + 手动触发
```

规则集根目录下有 [`index.md`](Rules/index.md)（服务索引），列出全部 2,137
个服务，含图标、中文名与各平台规则文件链接。各平台目录在 GitHub 网页上只显示前 1,000
条，浏览全部服务请使用索引页：[服务索引](Rules/index.md)

`_Resolve` 变体说明：默认的 `.list` 中，IP 规则带有 `,no-resolve`
（直接按 IP 段匹配，不触发 DNS 解析）；`_Resolve` 变体移除
`,no-resolve`，由引擎解析后再匹配，适用于需要解析的场景。
Clash 与之相反：默认 `.yaml` 不含 `no-resolve`（解析），
`_No_Resolve.yaml` 附加 `,no-resolve`；`_Domain` 变体仅含域名规则。

---

## 使用方法

所有规则文件均可通过 GitHub Raw 直链引用，地址格式固定，
`main` 分支更新后链接不变：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/<平台>/<服务>/<服务>.<后缀>
```

### Shadowrocket

在 Shadowrocket 的配置中添加分流规则，引用需要的服务文件，例如：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/Telegram/Telegram.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/YouTube/YouTube.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/China/China.list
```

- 常用组合：`China.list`（直连国内）+ `Proxy.list`（代理其余）
  + `GFW.list`（代理被墙站点）+ `Advertising.list`（去广告）。
- 需要本地解析的场景改用同名的 `_Resolve.list`。

### Surge

Surge 的规则集（Rule Set）支持远程引用 `.list` 文件：

```text
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/Telegram/Telegram.list,Proxy
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/China/China.list,DIRECT
```

Surge 文件末尾附有一行 `OR(...)` 的 ASN 规则，用于匹配该服务所属的
自治域编号（ASN）IP 段。

### Loon

与 Shadowrocket 用法相同，引用 `Rules/Loon/` 下的同名文件：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Loon/Telegram/Telegram.list
```

### QuantumultX

引用 `Rules/QuantumultX/` 下的文件，规则类型为 `HOST-…`，策略为服务名：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/QuantumultX/Telegram/Telegram.list
```

### Clash

Clash 提供两种引用方式，任选其一：

- 经典规则集（`classical`）：引用 `Rules/Clash/<Service>/<Service>.yaml`；
- 域名规则集：引用 `Rules/Clash/<Service>/<Service>_Domain.yaml`（仅域名）或
  `Rules/Clash/<Service>/<Service>_Domain.txt`（纯域名文本）。

```yaml
rule-providers:
  Telegram:
    type: http
    behavior: classical
    url: "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Clash/Telegram/Telegram.yaml"
    path: ./Telegram.yaml
    interval: 86400
```

---

## 数据来源与许可证

本规则集不直接收录原始域名数据，而是将以下活跃来源
聚合、去重并按平台转换后输出。各来源的许可证不同，
生成文件的头部与本节列出数据来源；再次发布时请遵守各来源的许可证。

| 来源 | 用途 | 许可证 |
| --- | --- | --- |
| `SynlenceLab/ios_rule_script`（自有 fork，基地） | 规则集基地：约 670 个服务的完整结构与精修规则 | GPL-2.0 |
| `v2fly/domain-list-community`（经 ddranic `rulegen` 转 `.list`） | 规模骨架：1,558 个分类 | MIT |
| `v2fly/geoip`（经 ddranic `rulegen` 转 `.list`） | 国家 IP 段骨架（`CN` 等新服务） | CC-BY-SA-4.0 |
| `ACL4SSR/ACL4SSR` | 每服务精修叠加（159 个 `.list`） | CC-BY-SA-4.0 |
| `SukkaW/ruleset.skk.moe` | 域名集精修叠加 | AGPL-3.0 |
| `Loyalsoldier/surge-rules` | GFW / Proxy / Reject / Direct 精修叠加 | GPL-3.0 |
| `QuixoticHeart/rule-set` | Telegram、Apple 等服务精修叠加 | GPL-3.0 |
| `privacy-protection-tools/anti-AD` | 广告域名精修叠加 | MIT |
| `gfwlist/gfwlist` | GFW 服务精修叠加 | LGPL-2.1 |
| 本仓库 `source/` 手工清单 | 人工维护的补充条目 | 与本仓库相同 |

> 背景：本规则集的方法与基地源自 `blackmatrix7/ios_rule_script`。
> blackmatrix7 长期维护该仓库，建成按服务分文件、按平台输出的规则集体
> 系，确立 7 项去重与合并操作、文件头注释与 `_Resolve` 变体等格式约定，
> 最终规模为 8,844 个文件（提交 `0b6897dc`）。作者已于 2026-11-28 将其
> 归档为只读，不再更新。本仓库引用该仓库的方式为：以自有 fork
> （`SynlenceLab/ios_rule_script`，与上游最终提交完全一致）为基地，沿用
> 其方法，叠加多个活跃来源每日重建；数据来源与许可证见上表，生成文件的
> 文件头注明各服务的来源。

---

## 构建方式

### 生成器 `tools/generator.py`

- Python 3，仅标准库，无第三方依赖；1,416 行。
- 输入三层：基地（fork 的 `rule/`）、骨架（`rulegen` 输出的 DLC/geoip
  `.list`）、精修源（ACL4SSR、SukkaW、Loyalsoldier、QuixoticHeart、
  anti-AD、gfwlist）与手工 `source/` 清单。
- 执行 7 项去重/合并操作，包括：合并同类规则、删除被父规则
  覆盖的子规则、收纳地区子服务（如 `TelegramNL` 归入 `Telegram`）、
  拆分大小写敏感的域名、清洗 MITM 配置误解析、校验 URL 正则等。
- 输出 5 个平台的规则文件、文件头注释（含服务名、作者、仓库地址、
  更新日期、上游数据截止日期与各类规则计数）、`_Resolve` 变体与 Clash 的 classical /
  domain 拆分。文件头中 `UPDATED` 为本次生成日期，`UPSTREAM` 为该服务
  的上游数据截止日期：仅来自基地的服务取基地快照日期，其余服务取本
  次生成日期（上游数据为当日拉取）。索引页的中文名与图标取自
  MagicRule 公开索引（仅作展示元数据，规则本身不取自 MagicRule）。
- 本地测试命令（9 服务抽样，见 `TEST-REPORT.md`）：

```bash
python3 tools/generator.py \
  --base-dir <fork rule/> \
  --skeleton-dir <rulegen 输出> \
  --refine-dir <精修源> \
  --source-dir source \
  --out-dir /tmp/Rules-new
```

### 交叉验证 `tools/verify.py`

- 生成器产出后、替换 `Rules/` 之前，工作流运行验证脚本，把新
  生成的规则集与**活跃上游**逐项核对。验证不通过时，工作流即停
  止，不替换 `Rules/`、不提交，并以失败的运行作为警告。
- 验证的三层检查：
  1. **上游覆盖率**：对每个活跃上游（骨架 DLC/geoip、各精修源、
     手工清单）抽样核对，确认其规则已进入新输出（允许生成器合
     法的去重：域名被父后缀覆盖、IP 段合并为更大网段等）。任一
     上游覆盖率低于 90% 即不通过。
  2. **与上次构建对比**：服务消失，或某服务规则数较上次减少超过
     50%，或服务总数减少超过 5%，即不通过。
  3. **关键域名抽查**：固定清单（如 Telegram 须含 telegram.org、
     t.me；Google 须含 google.com），缺失即不通过。
- **基地 fork 不参与验证**：fork 是已归档的快照，仅作最基础的
  文件来源，不再更新，不能作为交叉验证的参考；验证只对照会
  继续更新的活跃上游。

### 工作流 `.github/workflows/build-rules.yml`

- 触发：每天 04:00 UTC 定时 + 手动触发（Actions 页 Run workflow）。
- 步骤：检出本仓库 `main` → 稀疏检出 fork 基地 → 安装 Go →
  下载 `dlc.dat` / `geoip.dat` → 构建 `rulegen` 生成骨架 →
  拉取全部精修源 → 运行生成器 → **交叉验证（不通过即停止，不提交）** →
  校验（服务数 ≥ 100 且文件数 ≥ 1,000，
  否则不予提交）→ `rsync` 替换 `Rules/` → 仅在有变化时提交并推送。
- 构建在 `/tmp/Rules-new` 暂存，构建成功后方替换 `Rules/`；
  构建失败时，不会将未完成的规则集写入 `Rules/`；无变化时不产生提交。
- 旧的同步工作流 `sync-upstream.yml` 已删除：它会覆盖重建后的规则集。

---

## 手工清单 source/

`source/` 下每个文件对应一个服务，一行一条规则，支持的写法与生成器
可解析的格式一致（域名、域名后缀、IP 段、关键词等）。新增服务时，仅需
添加一个同名文件，下次定时构建即会将其并入规则集。

| 文件 | 用途 |
| --- | --- |
| `China.list` | 国内直连补充 |
| `Advertising.list` | 广告域名补充 |
| `Proxy.list` | 代理补充 |
| `BlackList.list` | 黑名单补充 |
| `GFW.list` | 被墙站点补充 |

---

## 更新机制

- 每日 04:00 UTC 自动重建一次；上游无变化时不产生提交。
- `main/Rules` 是唯一输出位置，原地替换；如需旧版，请按提交历史
  回溯（首次重建提交为 `32662ccc`）。
- 生成器或工作流的改动亦提交至 `main` 分支，需单独确认后推送；
  改动生成器后建议先本地抽样测试，再手动触发一次全量运行核对。

---

## 常见问题

**规则文件每天都会变吗？**

并非每日都会变化。仅在上游来源或手工清单发生变化时，构建产生新提交；
无变化的日期不产生提交，Raw 链接内容保持不变。

**为什么服务数是 2,137 个？**

2,137 个服务由约 670 个按服务精修的规则与 DLC 的 1,558 个分类、
geoip 的国家分类合并去重后组成。DLC 分类为机器生成的分类骨架，
精修程度不及人工逐服务规则，两者合并去重后输出。

**`_Resolve` 与默认文件有什么区别？**

默认文件的 IP 规则带有 `,no-resolve`，直接按 IP 段匹配，不触发 DNS
解析；`_Resolve` 变体移除 `,no-resolve`，由引擎解析后再匹配。
Clash 与之相反：默认 `.yaml` 解析，`_No_Resolve.yaml` 不解析。

**某个服务缺失或规则有误怎么办？**

可在 `source/` 的对应手工清单中补充，或在 Issues 中注明服务名与
缺失/错误的域名；生成器层面的问题请附复现的最小输入。

---

## 致谢

- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) —— 本规则集的方法与基地来源。blackmatrix7 长期维护该仓库，建成按服务分文件、按平台输出的规则集体系，确立 7 项去重与合并操作及文件格式约定；本仓库以其 fork 为基地、沿用其方法重建，并在数据来源表与生成文件的文件头中注明引用。上游已于 2026-11-28 归档。
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 与 [v2fly/geoip](https://github.com/v2fly/geoip) —— 规模骨架。
- [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR)、[SukkaW/ruleset.skk.moe](https://github.com/SukkaLab/ruleset.skk.moe)、[Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)、[QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set)、[privacy-protection-tools/anti-AD](https://github.com/privacy-protection-tools/anti-AD)、[gfwlist/gfwlist](https://github.com/gfwlist/gfwlist) —— 精修数据源。
- [ddranic/ios-proxy-rules](https://github.com/ddranic/ios-proxy-rules) —— `rulegen` 骨架生成器。

---

*SynlenceLab · 规则每日静默重建，仅在有变化时提交。*
