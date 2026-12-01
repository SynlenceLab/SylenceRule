![SylenceRule](https://socialify.git.ci/SynlenceLab/SylenceRule/image?custom_description=SynlenceLab&description=1&font=Rokkitt&logo=https://raw.githubusercontent.com/SynlenceLab/SylenceRule/refs/heads/Build/Data/IMG/LOGO-Trans.png&name=1&pattern=Circuit+Board&theme=Dark)

# SynlenceRule

Automated, deduplicated proxy rulesets with clean &amp; stable links. 静默构建的纯净规则集

> SynlenceRule 是一套为 Shadowrocket、Surge、Loon、QuantumultX、Clash、
> Stash、Sing-box、Egern
> 构建的分流规则集：按服务分文件，按平台输出，经过合并去重，每日自动
> 从活跃上游重建一次，仅在内容发生变化时提交。

---

## 目录

- [服务索引](#服务索引)
- [使用方法](#使用方法)
- [规则集规模](#规则集规模)
- [数据来源与许可证](#数据来源与许可证)
- [构建与更新](#构建与更新)
- [常见问题](#常见问题)
- [致谢](#致谢)

---

## 服务索引

全部 2,133 个服务见 [服务索引](Rules/README.md)，含图标、中文名与各平台
规则文件链接。打开 Rules/ 目录时索引自动显示在下方；GitHub 网页单目录
只显示前 1,000 条，索引列出全部服务。

---

## 使用方法

所有规则文件均可通过 GitHub Raw 直链引用，地址格式固定，`main` 分支
更新后链接不变：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/<平台>/<服务>/<服务>.<后缀>
```

`_Resolve` 变体：默认 `.list` 的 IP 规则带 `,no-resolve`（按 IP 段直接匹配，
不触发 DNS 解析）；`_Resolve` 变体去掉 `,no-resolve`，由引擎解析后再匹配。
Clash 相反：默认 `.yaml` 解析，`_No_Resolve.yaml` 不解析。

### Shadowrocket / Loon

在配置中添加分流规则，引用需要的服务文件：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/Telegram/Telegram.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/YouTube/YouTube.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/China/China.list
```

常用组合：`China.list`（直连国内）+ `Proxy.list`（代理其余）+
`GFW.list`（代理被墙站点）+ `Advertising.list`（去广告）。需要本地解析
的场景改用同名 `_Resolve.list`。Loon 引用 `Rules/Loon/` 下的同名文件。

### Surge

Surge 的规则集（Rule Set）支持远程引用 `.list` 文件：

```text
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/Telegram/Telegram.list,Proxy
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/China/China.list,DIRECT
```

Surge 文件末尾附有一行 `OR(...)` 的 ASN 规则，用于匹配该服务所属的
自治域编号（ASN）IP 段。

### QuantumultX

引用 `Rules/QuantumultX/` 下的文件，规则类型为 `HOST-…`，策略为服务名：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/QuantumultX/Telegram/Telegram.list
```

### Clash

任选其一：经典规则集（`classical`）引用 `Rules/Clash/<Service>/<Service>.yaml`；
域名规则集引用 `Rules/Clash/<Service>/<Service>_Domain.yaml`（仅域名）或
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

## 规则集规模

| 平台 | 文件数 | 说明 |
| --- | --- | --- |
| Shadowrocket | 4,266 | 每个服务 `<Service>.list` 与 `<Service>_Resolve.list` |
| Surge | 4,266 | 与 Shadowrocket 相同，另附 ASN 行 |
| Loon | 4,266 | 与 Shadowrocket 相同 |
| QuantumultX | 2,133 | 每个服务一个 `<Service>.list` |
| Clash | 10,665 | 每个服务 `.list`、`.yaml`、`_No_Resolve.yaml`、`_Domain.yaml`、`_Domain.txt` |
| Stash | 2,133 | 每个服务一个 `<Service>.yaml`（与 Clash classical 相同，含 USER-AGENT） |
| Sing-box | 2,133 | 每个服务一个 `<Service>.json`（version 5） |
| Egern | 2,133 | 每个服务一个 `<Service>.yaml`（集合格式） |
| **合计** | **32,024** | **2,133 个服务，含服务索引 28 个与 `state.json` 1 个** |

2,133 个服务由约 670 个精修规则与 v2fly domain-list-community 的
1,558 个分类、geoip 的国家分类合并去重后组成。

---

## 数据来源与许可证

本规则集不直接收录原始域名数据，而是将以下活跃来源聚合、去重并按
平台转换后输出。各来源的许可证不同，生成文件的头部与本节列出数据来源；
再次发布时请遵守各来源的许可证。

| 来源 | 用途 | 许可证 |
| --- | --- | --- |
| `SynlenceLab/ios_rule_script`（自有 fork，基地） | 规则集基地：约 670 个服务的完整结构与精修规则 | GPL-2.0 |
| `v2fly/domain-list-community`（经 ddranic `rulegen` 转 `.list`） | 规模骨架：1,558 个分类 | MIT |
| `v2fly/geoip`（经 ddranic `rulegen` 转 `.list`） | 国家 IP 段骨架（`CN` 等新服务） | CC-BY-SA-4.0 |
| `ACL4SSR/ACL4SSR` | 每服务精修叠加（159 个 `.list`） | CC-BY-SA-4.0 |
| `SukkaW/ruleset.skk.moe` | 域名集精修叠加 | AGPL-3.0 |
| `Loyalsoldier/surge-rules` | GFW / Proxy / Reject / Direct 精修叠加 | GPL-3.0 |
| `QuixoticHeart/rule-set` | Telegram、Apple 等服务精修叠加 | GPL-3.0 |
| `LM-Firefly/Rules` | 320 个服务精修叠加（Domestic-Services、Global-Services 等） | 未声明 |
| `iab0x00/ProxyRules` | AI 服务精修叠加（`AI.txt`） | 未声明 |
| `ddgksf2013.top` | AI 服务精修叠加（`Ai.yaml`） | 未声明 |
| `fmz200/wool_scripts` | AI 服务精修叠加（Loon `AI.list`） | 未声明 |
| `gfwlist/gfwlist` | GFW 服务精修叠加 | LGPL-2.1 |
| 本仓库 `source/` 手工清单 | 人工维护的补充条目（China、Proxy、BlackList、GFW） | 与本仓库相同 |

> 背景：本规则集的方法与基地源自 `blackmatrix7/ios_rule_script`。
> blackmatrix7 长期维护该仓库，建成按服务分文件、按平台输出的规则集
> 体系，确立 7 项去重与合并操作及文件格式约定，最终规模 8,844 个文件
> （提交 `0b6897dc`），作者已于 2026-11-28 将其归档为只读。本仓库以自
> 有 fork（与上游最终提交完全一致）为基地、沿用其方法，叠加多个活跃
> 来源每日重建；数据来源与许可证见上表，生成文件的文件头注明各服务来源。

---

## 构建与更新

- 生成器 `tools/generator.py`：Python 3，仅标准库；输入三层（基地 fork、
  骨架 DLC/geoip、精修源与手工清单），执行 7 项去重/合并；输出 8 个平台
  的规则文件、文件头注释与服务索引。文件头 `UPDATED` 为本次生成日期，
  `UPSTREAM` 为该服务的上游数据截止日期（仅来自基地的服务取基地快照
  日期 2026-10-27，其余取本次生成日期）。索引的中文名与图标取自
  MagicRule 公开索引，仅作展示元数据，规则本身不取自 MagicRule。
- 交叉验证 `tools/verify.py`：生成后、替换前，把新规则集与活跃上游逐
  项核对（上游覆盖率、与上次构建对比、关键域名抽查）；不通过即停止，
  不替换、不提交。基地 fork 已归档，不参与验证。
- 工作流 `.github/workflows/build-rules.yml`：每天 04:00 UTC 定时 +
  手动触发；构建在 `/tmp/Rules-new` 暂存，成功后方替换 `Rules/`；仅在
  有变化时提交，无变化不产生提交。

---

## 常见问题

**规则文件每天都会变吗？**

并非每日都会变化。仅在上游来源或手工清单发生变化时，构建产生新提交；
无变化的日期不产生提交，Raw 链接内容保持不变。

**某个服务缺失或规则有误怎么办？**

可在 `source/` 的对应手工清单中补充，或在 Issues 中注明服务名与
缺失/错误的域名；生成器层面的问题请附复现的最小输入。

---

## 致谢

- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) —— 本规则集的方法与基地来源；上游已于 2026-11-28 归档。
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 与 [v2fly/geoip](https://github.com/v2fly/geoip) —— 规模骨架。
- [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR)、[SukkaW/ruleset.skk.moe](https://github.com/SukkaLab/ruleset.skk.moe)、[Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)、[QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set)、[LM-Firefly/Rules](https://github.com/LM-Firefly/Rules)、[gfwlist/gfwlist](https://github.com/gfwlist/gfwlist) —— 精修数据源。
- [ddranic/ios-proxy-rules](https://github.com/ddranic/ios-proxy-rules) —— `rulegen` 骨架生成器。

---

*SynlenceLab · 规则每日静默重建，仅在有变化时提交。*
