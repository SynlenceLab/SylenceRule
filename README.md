[<img src="https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/refs/heads/main/data/IMG/SynlenceRule.png" width="100%">](https://github.com/SynlenceLab/SynlenceRule)

# SynlenceRule

Automated, deduplicated proxy rulesets with clean &amp; stable links. 静默构建的纯净规则集

> SynlenceRule 是一套为 Shadowrocket、Surge、Loon、QuantumultX、Clash、
> Stash、Sing-box、Egern
> 构建的分流规则集：按服务分文件，按平台输出，经过合并去重，每日自动
> 从活跃上游重建一次，仅在规则内容实际发生变化时更新日期并提交。

---

## 目录

- [服务索引](#服务索引)
- [使用方法](#使用方法)
- [规则集规模](#规则集规模)
- [数据来源与许可证](#数据来源与许可证)
- [构建与更新](#构建与更新)
- [许可证](#许可证)
- [常见问题](#常见问题)
- [致谢](#致谢)

---

## 服务索引

全部服务见 [服务索引](Rules/README.md)，含图标、中文名与各平台规则文件
链接。打开 `Rules/` 目录时索引自动显示在下方；GitHub 网页单目录只显示
前 1,000 条，索引按首字母分表列出全部服务。

---

## 使用方法

所有规则文件均可通过 GitHub Raw 直链引用，地址格式固定，`main` 分支
更新后链接不变：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/<平台>/<服务>/<服务>.<后缀>
```

`_Resolve` 变体：默认 `.list` 的 IP/ASN 规则带 `,no-resolve`（按 IP 段
直接匹配，不触发 DNS 解析）；`_Resolve` 变体去掉 `,no-resolve`，由引擎
解析后再匹配。Clash 相反：默认 `.yaml` 解析，`_No_Resolve.yaml` 不解析。
QuantumultX 除外：其 IP 行不带 `,no-resolve`（fork 原格式，
`IP-CIDR,ip,策略` 三字段；QX 的 no-resolve 为可选字段，本仓不启用）。

### Shadowrocket / Loon

在配置中添加分流规则，引用需要的服务文件：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/Telegram/Telegram.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/YouTube/YouTube.list
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Shadowrocket/China/China.list
```

常用组合：`China.list`（直连国内）+ `Proxy.list`（代理其余）+
`GFW.list`（代理被墙站点）。需要本地解析的场景改用同名 `_Resolve.list`。
Loon 引用 `Rules/Loon/` 下的同名文件。

### Surge

Surge 的规则集（Rule Set）支持远程引用 `.list` 文件：

```text
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/Telegram/Telegram.list,Proxy
RULE-SET,https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/China/China.list,DIRECT
```

当某服务包含多条 `IP-ASN` 规则时，Surge 文件会将其合并为末尾的一条
`OR,((IP-ASN,...))` 规则，避免重复匹配。

### QuantumultX

引用 `Rules/QuantumultX/` 下的文件，规则类型为 `HOST-…`，策略为服务名：

```text
https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/QuantumultX/Telegram/Telegram.list
```

### Clash / Mihomo

任选其一：经典规则集（`classical`）引用 `Rules/Clash/<Service>/<Service>.yaml`；
域名规则集（`behavior: domain`）引用 `Rules/Clash/<Service>/<Service>_Domain.yaml`
（YAML 格式）或 `Rules/Clash/<Service>/<Service>_Domain.txt`（`format: text`，
后缀带 `+.` 前缀，精确域名为裸域名）。

```yaml
rule-providers:
  Telegram:
    type: http
    behavior: classical
    url: "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Clash/Telegram/Telegram.yaml"
    path: ./Telegram.yaml
    interval: 86400
```

### Stash

Stash 引用 `Rules/Stash/<Service>/<Service>.yaml`（与 Clash `classical`
相同，额外保留 `USER-AGENT` 规则）：

```yaml
rule-providers:
  Telegram:
    behavior: classical
    url: "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Stash/Telegram/Telegram.yaml"
    interval: 86400
```

### Sing-box

Sing-box 引用 `Rules/SingBox/<Service>/<Service>.json`（source 格式，
`version: 1`，兼容 sing-box 1.8+ 全版本）：

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "telegram",
        "type": "remote",
        "format": "source",
        "url": "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/SingBox/Telegram/Telegram.json"
      }
    ]
  }
}
```

### Egern

Egern 引用 `Rules/Egern/<Service>/<Service>.yaml`（集合格式 YAML，含
IP/ASN 规则时自动设置 `no_resolve: true`）：

```yaml
rules:
  - rule_set:
      match: "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Egern/Telegram/Telegram.yaml"
      policy: Proxy
```

---

## 规则集规模

各平台为全部活跃服务（约 1,829 个，具体见 [Rules/README.md](Rules/README.md)）
生成如下文件布局（仅输出包含至少 1 条该平台支持规则的文件，不生成空壳文件）：

| 平台 | 每服务文件数 | 说明 |
| --- | --- | --- |
| Shadowrocket | 0–2 | `<Service>.list`；含 IP 规则另有 `<Service>_Resolve.list` |
| Surge | 0–2 | 与 Shadowrocket 相同，多 ASN 合并为单条 `OR` 规则，含 `PROCESS-NAME` |
| Loon | 0–2 | 与 Shadowrocket 相同 |
| QuantumultX | 0–1 | `<Service>.list` |
| Clash | 0–5 | `.list`、`.yaml`；含域名规则另有 `_Domain.yaml`、`_Domain.txt`；含 IP 规则另有 `_No_Resolve.yaml` |
| Stash | 0–1 | `<Service>.yaml`（与 Clash classical 相同，含 `USER-AGENT`） |
| Sing-box | 0–1 | `<Service>.json`（source 格式，`version: 1`） |
| Egern | 0–1 | `<Service>.yaml`（集合格式 YAML） |
| **公共索引与清单** | **29** | **`Rules/README.md`、27 个 `index-*.md` 与 `state.json`** |

规则集由约 670 个精修服务与 `v2fly/domain-list-community` 分类、`v2fly/geoip`
国家 IP 段合并去重组成（已排除全部广告/追踪类规则集）。

---

## 数据来源与许可证

本规则集不直接收录原始域名数据，而是将以下活跃来源聚合、去重并按
平台转换后输出。各来源的许可证不同，生成文件的头部与本节列出数据来源；
再次发布时请遵守各来源的许可证。

| 来源 | 用途 | 许可证 |
| --- | --- | --- |
| `SynlenceLab/ios_rule_script`（自有 fork，基地） | 规则集基地：约 670 个服务的完整结构与精修规则 | GPL-2.0 |
| `v2fly/domain-list-community`（经 ddranic `rulegen` 转 `.list`） | 规模骨架分类 | MIT |
| `v2fly/geoip`（经 ddranic `rulegen` 转 `.list`） | 国家 IP 段骨架（`CN` 等服务） | CC-BY-SA-4.0 |
| `ACL4SSR/ACL4SSR` | 每服务精修叠加 | CC-BY-SA-4.0 |
| `Loyalsoldier/surge-rules` | GFW / Proxy / Direct 精修叠加 | GPL-3.0 |
| `QuixoticHeart/rule-set` | Telegram、Apple 等服务精修叠加 | GPL-3.0 |
| `LM-Firefly/Rules` | 服务精修叠加（Domestic-Services、Global-Services 等） | 未声明 |
| `fmz200/wool_scripts` | AI 服务精修叠加（Loon `AI.list`，受防污染护栏约束） | GPL-3.0 |
| `iab0x00/ProxyRules`、`ddgksf2013.top` | AI 外部哨兵交叉验证源（只做差集巡检提示新域名，不直接合并） | 未声明 |
| `gfwlist/gfwlist` | GFW 服务精修叠加 | LGPL-2.1 |
| 本仓库 `source/` 手工清单 | 人工维护的补充条目（AI、China、Proxy、BlackList、GFW） | GPL-3.0（与本仓库相同） |

> 注：`SukkaW/ruleset.skk.moe` 已于 2026-12-03 下线（先生决定接受损失 10,214 条规则），不再作为数据来源；CDN、Download、Speedtest、Gamedownload 四个服务规则大幅减少。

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
  的规则文件、文件头注释、按首字母分表的服务索引与 `state.json` 校验清单。
  构建时比对上一版产物（`--old-dir`）：内容未变化的服务保留原有
  `UPDATED` / `UPSTREAM` 日期，确保无实际规则变化时零 diff、不产生提交。
  两个日期以 `tools/service-dates.json` 为准绳：`UPDATED` 是该服务规则
  内容上次真正变化的日期（由重建历史逐条核对得出，不是文件生成日期），
  `UPSTREAM` 是其上游数据上次变化的日期（取自各上游仓库自身的提交历史，
  如 v2fly 分类文件、精修源文件；仅 fork 的服务取基地快照日期
  2026-10-27）。生成器按规则内容哈希判断服务是否变化，哈希不变则沿用
  旧日期，变化则以当日为新日期并刷新该文件。
  索引的中文名与图标取自仓库内 `tools/meta.json`（由 update-meta 工作流
  每月从 MagicRule 公开索引刷新一次），仅作展示元数据，规则本身不取自 MagicRule。
- 命名政策：同一内容只保留一份规则集，不同来源合并为一个文件；名称
  冲突时保留原始 fork 的服务名；服务名不带 `Category` 前缀与 `!` 符号
  （如 `CategoryGames!cn` → `Games`，与 `GamesCn` 区分）；每个服务的文件
  头带 `# DESC:` 说明内容（中文名、合并说明或自动生成的描述）。
- 交叉验证 `tools/verify.py`：生成后、替换前，执行 6 项阻断校验——活跃上游
  覆盖率与空源健康检查、与上次构建的回归对比、关键域名抽查（含主流 AI 厂商）、
  全 8 平台语法/头部/YAML/JSON/复合规则与 AI 防污染不变式校验、以及重复
  规则集检查（同一内容只保留一份）；任一项不通过即停止，不替换、不提交。
  另附第 5 项非阻断 AI 哨兵巡检，将 `AI`
  与 `iab0x00`/`ddgksf2013`/`fmz200` 做去噪差集比对并提示潜在新域名。
- 工作流 `.github/workflows/build-rules.yml`：每天 04:00 UTC 定时 +
  手动触发；锁定 `rulegen` 提交 SHA，构建在 `/tmp/Rules-new` 暂存，验证
  通过后方替换 `Rules/` 并仅暂存 `Rules/` 提交。

---

## 许可证

本仓库许可证为 **GPL-3.0**（见根目录 `LICENSE`），适用于本仓库新增的
代码、手工清单与重建输出的组织形式。各上游来源的许可证如下（亦见
[数据来源与许可证](#数据来源与许可证)一节的上表）：

| 上游 | 许可证 |
| --- | --- |
| `SynlenceLab/ios_rule_script`（自有 fork 基地）及 `blackmatrix7/ios_rule_script` | GPL-2.0 |
| `v2fly/domain-list-community` | MIT |
| `v2fly/geoip`、`ACL4SSR/ACL4SSR` | CC-BY-SA-4.0 |
| `Loyalsoldier/surge-rules`、`QuixoticHeart/rule-set`、`fmz200/wool_scripts` | GPL-3.0 |
| `gfwlist/gfwlist` | LGPL-2.1 |
| `LM-Firefly/Rules`、`iab0x00/ProxyRules`、`ddgksf2013.top` | 未声明 |

> 兼容性说明：基地 fork 为 GPL-2.0，本仓库新增内容采用 GPL-3.0；
> GPL-2.0（仅）与 GPL-3.0 之间存在许可兼容性问题，本仓库对此不做
> 法律判断，使用者应自行评估。基地内容可视为独立的 GPL-2.0 部分；
> 生成文件的文件头注明各服务来源，便于追溯。

---

## 常见问题

**规则文件每天都会变吗？**

并非每日都会变化。每个服务只有在自身规则内容实际发生变化时才会刷新
日期并更新文件；若当天所有上游来源与手工清单均无实质变化，则不产生
任何提交，Raw 链接内容保持不变。

**某个服务缺失或规则有误怎么办？**

可在 `source/` 的对应手工清单中补充，或在 Issues 中注明服务名与
缺失/错误的域名；生成器层面的问题请附复现的最小输入。

---

## 致谢

- [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) —— 本规则集的方法与基地来源；上游已于 2026-11-28 归档。
- [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 与 [v2fly/geoip](https://github.com/v2fly/geoip) —— 规模骨架。
- [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR)、[Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)、[QuixoticHeart/rule-set](https://github.com/QuixoticHeart/rule-set)、[LM-Firefly/Rules](https://github.com/LM-Firefly/Rules)、[gfwlist/gfwlist](https://github.com/gfwlist/gfwlist) —— 精修数据源。
- [ddranic/ios-proxy-rules](https://github.com/ddranic/ios-proxy-rules) —— `rulegen` 骨架生成器。

---

*SynlenceLab · 规则每日静默重建，仅在有变化时提交。*
