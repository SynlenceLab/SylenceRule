#!/usr/bin/env python3
"""SynlenceRule generator -- post-processing layer for rebuilding a
blackmatrix7-grade ruleset from live upstream sources.

Pipeline (follows blackmatrix7's method, with live inputs):

    base (user's fork SynlenceLab/ios_rule_script, rule/ dir)
      + skeleton (ddranic rulegen output: geosite/<platform>/*.list,
                  geoip/<platform>/*.list -- flat per-category lists)
      + refinement sources (ACL4SSR, Loyalsoldier, QuixoticHeart,
                  LM-Firefly, iab0x00, ddgksf2013, fmz200, gfwlist)
      + handmade source/ lists
        -> normalize into one rule model
        -> union per service
        -> blackmatrix7's 7 dedup/merge operations
        -> deterministic sort
        -> emit per-service files per platform

Rule model types: DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, URL-REGEX,
DOMAIN-WILDCARD, IP-CIDR, IP-CIDR6, IP-ASN, USER-AGENT, PROCESS-NAME.
URL-REGEX is kept verbatim (case-sensitive) for Shadowrocket/Surge/Loon
and QuantumultX; Clash has no equivalent, so it is dropped there. DOMAIN-REGEX, Surge AND()/OR() compound lines and gfwlist
`/regex/` lines are not expressible in the model and are skipped.

Output layout (per service, per platform):
    Rules/<Platform>/<Service>/<Service>.list      (Shadowrocket/Surge/Loon/QX)
    Rules/<Platform>/<Service>/<Service>_Resolve.list
        (only when the service has IP rules; see below)
    Rules/Clash/<Service>/<Service>.list
    Rules/Clash/<Service>/<Service>.yaml           (classical, resolve)
    Rules/Clash/<Service>/<Service>_No_Resolve.yaml
        (only when the service has IP rules; see below)
    Rules/Clash/<Service>/<Service>_Domain.yaml    (domain behaviour)
    Rules/Clash/<Service>/<Service>_Domain.txt     (domain-set text, +.suffix)
    Rules/Stash/<Service>/<Service>.yaml           (classical + USER-AGENT)
    Rules/SingBox/<Service>/<Service>.json         (sing-box rule-set v1)
    Rules/Egern/<Service>/<Service>.yaml           (egern rule-set YAML)
    Rules/state.json                               (integrity manifest)

Conventions verified against blackmatrix7's files (2026-12-01):
- Default .list files carry `,no-resolve` on IP-CIDR/IP-CIDR6/IP-ASN lines;
  the `_Resolve` variant omits it. Clash is the opposite: the default
  `.yaml` omits no-resolve and `_No_Resolve.yaml` adds it.
  QuantumultX is the exception: its IP lines carry no `,no-resolve`
  (the fork's own format, `IP-CIDR,ip,policy` with three fields; QX
  takes no-resolve only as an optional fourth field, which this repo
  does not emit).
  The `_Resolve` / `_No_Resolve` variants are only emitted for services
  that actually have IP rules (2026-12-02 decision: no indiscriminate
  generation); for a domain-only service the variant would be byte-identical
  to the default file.
- .list files write IPv6 CIDRs as `IP-CIDR` (no IP-CIDR6 type);
  Surge/Loon/Clash/QX split IP-CIDR and IP-CIDR6.
- Surge merges 2-15 IP-ASN into one trailing
  `OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve),...)` line (replacing
  the individual IP-ASN lines instead of duplicating them); a larger
  set stays as individual lines.
- PROCESS-NAME appears only in Surge, Clash, Stash and SingBox output.
- Header counts are alphabetical by type name; TOTAL counts the rule
  lines of the service (not the header).
- A service's `_Domain` files carry bare domains without type info;
  they are read as DOMAIN-SUFFIX, except domains that also appear as
  exact DOMAIN rules in the typed files for the same service.

Only the Python standard library is used. No network access: all inputs
are local directories prepared by the caller (see build-rules.yml).
"""

import argparse
import base64
import collections
import hashlib
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from urllib.parse import quote as _url_quote

AUTHOR = "SynlenceLab"
REPO = "https://github.com/SynlenceLab/SynlenceRule"
RAW_BASE = "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/"

PLATFORMS = ["Shadowrocket", "Surge", "Loon", "QuantumultX", "Clash",
             "Stash", "SingBox", "Egern"]

# Canonical sort order for the rule model (used for deterministic output).
TYPE_ORDER = {
    "DOMAIN": 0,
    "DOMAIN-SUFFIX": 1,
    "DOMAIN-KEYWORD": 2,
    "URL-REGEX": 3,
    "DOMAIN-WILDCARD": 4,
    "USER-AGENT": 5,
    "IP-CIDR": 6,
    "IP-CIDR6": 7,
    "IP-ASN": 8,
    "PROCESS-NAME": 9,
}

# Per-platform emission order, matching blackmatrix7's files.
PLATFORM_ORDER = {
    "Shadowrocket": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                     "URL-REGEX", "DOMAIN-WILDCARD", "USER-AGENT",
                     "IP-CIDR", "IP-ASN"],
    "Surge": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "URL-REGEX",
              "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "IP-ASN",
              "USER-AGENT", "PROCESS-NAME"],
    "Loon": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "URL-REGEX",
             "DOMAIN-WILDCARD", "IP-ASN", "IP-CIDR", "IP-CIDR6",
             "USER-AGENT"],
    "QuantumultX": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                    "URL-REGEX", "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6",
                    "IP-ASN", "USER-AGENT"],
    "Clash": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
              "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME",
              "IP-ASN"],
    # Stash is Clash classical plus USER-AGENT (MultiClientProxyCore
    # emits Clash without USER-AGENT, Stash with it).
    "Stash": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
              "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME",
              "IP-ASN", "USER-AGENT"],
    # Sing-box rule-set v1 JSON: only the fields below are emitted
    # (URL-REGEX and IP-ASN are dropped, matching
    # MultiClientProxyCore's emitter; DOMAIN-WILDCARD converts to
    # `domain_regex`, see wildcard_to_domain_regex).
    "SingBox": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"],
    # Egern rule-set YAML sets, in MultiClientProxyCore's order.
    "Egern": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
              "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "IP-ASN",
              "URL-REGEX", "USER-AGENT"],
}

# Types each platform supports. Anything outside the list is dropped for
# that platform (with a note in the build stats).
PLATFORM_TYPES = {
    "Shadowrocket": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                     "URL-REGEX", "DOMAIN-WILDCARD", "USER-AGENT",
                     "IP-CIDR", "IP-CIDR6", "IP-ASN"},
    "Surge": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "URL-REGEX",
              "DOMAIN-WILDCARD", "USER-AGENT", "IP-CIDR", "IP-CIDR6",
              "IP-ASN", "PROCESS-NAME"},
    "Loon": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "URL-REGEX",
             "DOMAIN-WILDCARD", "USER-AGENT", "IP-CIDR", "IP-CIDR6",
             "IP-ASN"},
    "QuantumultX": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                    "URL-REGEX", "DOMAIN-WILDCARD", "USER-AGENT",
                    "IP-CIDR", "IP-CIDR6", "IP-ASN"},
    "Clash": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
              "IP-CIDR", "IP-CIDR6", "IP-ASN", "PROCESS-NAME"},
    "Stash": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
              "IP-CIDR", "IP-CIDR6", "IP-ASN", "PROCESS-NAME", "USER-AGENT"},
    "SingBox": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"},
    "Egern": {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
              "IP-CIDR", "IP-CIDR6", "IP-ASN", "URL-REGEX", "USER-AGENT"},
}

# Lowercase category/file names that do not capitalise to blackmatrix7's
# service names.
# Services excluded from the build entirely (2026-12-01, user decision:
# remove all ad-blocking rules). Their fork snapshots and live sources
# are dropped; they are not emitted and not listed in the index.
EXCLUDED_SERVICES = frozenset({
    "AdGuardSDNSFilter",
    "Adguard",
    "Adblock",
    "Adblockplus",
    "Advertising",
    "AdvertisingLite",
    "AdvertisingMiTV",
    "AdvertisingTest",
    "BlockHttpDNS",
    "CategoryAds",
    "CategoryAdsAll",
    "CategoryAdsAndTelemetry",
    "CategoryAdsIr",
    "CategoryHttpdnsCn",
    "CategoryTelemetry",
    "EasyPrivacy",
    "Hijacking",
    "MIUIPrivacy",
    "Privacy",
    "RejectNeedToRemove",
    "ZhihuAds",
    # Fine-grained sub-services with no reliable dedicated source
    # (2026-12-01, user decision: drop them, keep the parent service
    # which already covers their domains): Siri -> Apple,
    # XiamiMusic -> Alibaba, Peacock -> Nbcuniversal, Weibo -> Sina,
    # WildRift -> Tencentlolm/Riot, Migu -> Chinamobile.
    "Siri",
    "XiamiMusic",
    "Peacock",
    "Weibo",
    "WildRift",
    "Migu",
    # ProxyLite (2026-12-01, user decision: no practical significance,
    # remove it). Its README recipe was "Proxy minus ads, Apple,
    # Microsoft, Google and unreachable domains"; users can subscribe
    # to Proxy instead.
    "ProxyLite",
    # DmcaSensitive, VideoCrack (2026-12-01, user decision: remove
    # both LM-Firefly services). DmcaSensitive is an LM-Firefly catch-all
    # bundle overlapping with Download/Xunlei/Direct (whose desktop
    # PROCESS-NAME rules are intentionally kept for P2P/BT direct routing
    # and omitted on mobile platforms); VideoCrack is video-parsing /
    # paywall-bypass site domains (72 lines). Neither fits the rule set;
    # the LM-Firefly source stays connected for its other services.
    "DmcaSensitive",
    "VideoCrack",
    # Internal / dummy / duplicate test lists (2026-12-02):
    # DirectNeedToRemove is QuixoticHeart's exclusion scratchpad, not a
    # user-facing service; Test is the v2fly unit-test fixture
    # (test.example.com + 127.0.0.0/8); ChinaTest was a full duplicate of
    # China (~41 MiB across platforms).
    "DirectNeedToRemove",
    "Test",
    "ChinaTest",
    # 0x0 (2026-12-03, user decision: remove the service; 0x0.st is
    # unreachable, HTTP 500, and the service has a single rule
    # DOMAIN-SUFFIX,0x0.st from DLC only).
    "0x0",
    # Dropped duplicate names (2026-12-03, user decision: one file per
    # rule set, keep the fork name). These fork names merge into their
    # kept service (BardAI -> Gemini, ChunYou -> 4399, Cryptocurrency
    # -> Crypto, HBOUSA -> HBO, HuluUSA -> Hulu, ParamountPlus -> CBS,
    # HKOpenTV -> CableTV); their fork snapshots were already dropped
    # by the old single-component composites, so excluding them loses
    # no rules. Their live stems still resolve via SERVICE_ALIASES so
    # the regression check recognises the merge.
    "BardAI",
    "ChunYou",
    "Cryptocurrency",
    "HBOUSA",
    "HuluUSA",
    "ParamountPlus",
    "HKOpenTV",
})
EXCLUDED_SERVICES_LOWER = frozenset(s.lower() for s in EXCLUDED_SERVICES)

# Composite services: genuine multi-service combinations whose rules
# are the union of the listed component services (each component is
# itself a live service built from the same inputs). Component names
# are the generator's normalized service names. "CN" is the geoip
# service (IP rules only) and supplies the IP part for ChinaMax /
# ChinaMaxNoMedia.
# Single-component composites were removed 2026-12-03 (user decision:
# one file per rule set, keep the fork name). Their job is now done by
# SERVICE_ALIASES (live stems route to the kept name) plus
# DROP_FORK_SNAPSHOT below (the kept name's own fork snapshot and any
# file named after it are skipped, so its rules come only from the
# designated live components, exactly as the old composite did).
SERVICE_COMPOSITES = {
    "CHT": ["Hinet", "Litv"],
    "ChinaMax": ["China", "CN"],
    # ChinaMaxNoIP: China without IP/ASN rules (the IP-strip variant,
    # not a duplicate: it differs from China by its 15 IP rules).
    "ChinaMaxNoIP": ["China"],
    "USMedia": ["Hulu", "Cbs", "Disney"],
}

# Services whose own fork snapshot (and any input file named after
# them) is skipped, so their rules come only from their designated
# live components via SERVICE_ALIASES. This preserves the old
# single-component composite behaviour exactly: the fork snapshot was
# already dropped for these targets (e.g. AppleFirmware's 174 fork
# rules and Game's 207 fork-only rules must not come back), and a
# refinement file named after the target (e.g. LM-Firefly's
# AppleFirmware.list with appleid.com) was dropped the same way.
# A file whose raw name is an ALIAS of the target (e.g. "apple-update"
# for AppleFirmware, "anthropic" for Claude, "ubisoft" for UBI) still
# flows in: only the target's own name is skipped.
DROP_FORK_SNAPSHOT = frozenset({
    "AppleFirmware",
    "BiliBiliIntl",
    "Bootcss",
    "CEB",
    "Claude",
    "DiLianWangLuo",
    "Game",
    "GaoDe",
    "Gemini",
    "HBOAsia",
    "JiGuangTuiSong",
    "JingDong",
    "Lan",
    "MOMOShop",
    "ShiJiChaoXing",
    "UBI",
    "VOA",
    "VipShop",
    "WenJuanXing",
    "XieCheng",
    "XingKongWuXian",
    "YiChe",
    "ZhongGuoShiHua",
})
DROP_FORK_SNAPSHOT_LOWER = frozenset(
    s.lower() for s in DROP_FORK_SNAPSHOT)

# Additive service augmentation: unlike SERVICE_COMPOSITES (which replaces
# a fork snapshot), SERVICE_AUGMENTS preserves the target service's own
# rules (e.g. fmz200 + source/AI.list for AI, LM-Firefly iQIYI-Intl + fork
# for iQIYIIntl) and unions the listed live component services into it.
SERVICE_AUGMENTS = {
    "AI": [
        # CategoryAi!cn / CategoryAiChat!cn no longer listed: their DLC
        # rules flow into AI directly via SERVICE_ALIASES (2026-12-03
        # dedup), so the augment would find a missing component.
        "OpenAI",
        "Anthropic",
        "Gemini",
        "Xai",
        "Perplexity",
        "Cursor",
        "GitHubCopilot",
        "Windsurf",
        "Huggingface",
        "Manus",
        "Poe",
        "Groq",
        "Civitai",
    ],
    "Copilot": ["GitHubCopilot"],
    "iQIYIIntl": ["Iqiyihmt"],
}

# Short "# DESC:" lines for services whose name changed in the
# 2026-12-03 deduplication / rename, so subscribers can see what was
# merged or renamed. Only merged and renamed services are listed;
# unchanged services carry no DESC line (adding one for all ~1,800
# services would produce a ~14k-file diff).
SERVICE_DESCRIPTIONS = {
    # Identical duplicates merged into the fork name.
    "Gemini": "合并自 GoogleGemini、GoogleDeepmind、BardAI（内容相同，仅保留 Gemini）",
    "Game": "合并自 CategoryGames（内容相同，仅保留 Game）",
    "JingDong": "合并自 Jd（内容相同，仅保留 JingDong）",
    "Mailru": "合并自 MailruGroup（内容相同，仅保留 Mailru）",
    "GovCN": "合并自 GovernmentCn（内容相同，仅保留 GovCN）",
    "Archive": "合并自 CategoryWebArchive（内容相同，仅保留 Archive）",
    "Lan": "合并自 Private（内容相同，仅保留 Lan）",
    "VOA": "合并自 Voanews（内容相同，仅保留 VOA）",
    "XieCheng": "合并自 Ctrip（内容相同，仅保留 XieCheng）",
    "ShiJiChaoXing": "合并自 Chaoxing（内容相同，仅保留 ShiJiChaoXing）",
    "UBI": "合并自 Ubisoft（内容相同，仅保留 UBI）",
    "Claude": "合并自 Anthropic、Claudeai（内容相同，仅保留 Claude）",
    "AppleFirmware": "合并自 AppleUpdate（内容相同，仅保留 AppleFirmware）",
    "BiliBiliIntl": "合并自 Bilibilihmt（内容相同，仅保留 BiliBiliIntl）",
    "HBOAsia": "合并自 HboGoHkg（内容相同，仅保留 HBOAsia）",
    "XingKongWuXian": "合并自 Xingkongwuxianmedia（内容相同，仅保留 XingKongWuXian）",
    "JiGuangTuiSong": "合并自 Jiguang（内容相同，仅保留 JiGuangTuiSong）",
    "CEB": "合并自 Everbright（内容相同，仅保留 CEB）",
    "DiLianWangLuo": "合并自 Dwion（内容相同，仅保留 DiLianWangLuo）",
    "GaoDe": "合并自 Amap（内容相同，仅保留 GaoDe）",
    "YiChe": "合并自 Bitauto（内容相同，仅保留 YiChe）",
    "ZhongGuoShiHua": "合并自 Sinopec（内容相同，仅保留 ZhongGuoShiHua）",
    "Bootcss": "合并自 Bootcdn（内容相同，仅保留 Bootcss）",
    "MOMOShop": "合并自 Momo（内容相同，仅保留 MOMOShop）",
    "VipShop": "合并自 Vip（内容相同，仅保留 VipShop）",
    "WenJuanXing": "合并自 Wjx（内容相同，仅保留 WenJuanXing）",
    "HBO": "合并自 HBOUSA（内容相同，仅保留 HBO）",
    "Hulu": "合并自 HuluUSA（内容相同，仅保留 Hulu）",
    "CBS": "合并自 ParamountPlus（内容相同，仅保留 CBS）",
    "CableTV": "合并自 HKOpenTV（内容相同，仅保留 CableTV）",
    "4399": "4399小游戏；合并自 ChunYou（内容相同，仅保留 4399）",
    "Voip": "合并自 CategoryVoip、Talkatone（内容相同，仅保留 Voip）",
    # Colliding Category pairs merged into one file (different content,
    # union of both sources).
    "AI": "合并自 CategoryAi!cn、CategoryAiChat!cn（DLC 的 AI 分类）",
    "CAS": "合并自 CategoryCas（证书服务）与 CAS（中国科学院域名）",
    "Crypto": "合并自 Cryptocurrency 与 CategoryCryptocurrency（加密货币分类）",
    "Emby": "合并自 CategoryEmby（公开 Emby 服务器）与 Emby（个人 Emby 实例）",
    "Porn": "合并自 CategoryPorn（完整域名清单）与 Porn（关键词规则）",
    "Speedtest": "合并自 CategorySpeedtest（各地测速节点）与 Speedtest（主流测速）",
    "STUN": "合并自 CategoryStun 与 STUN（两份 STUN 服务器清单）",
    "Cdn": "合并自 CategoryCdn!cn（CDN 厂商域名）与 CDN（代理镜像域名）",
    "Scholar": "合并自 CategoryScholar!cn（学术域名全集）与 Scholar（精修学术清单）",
    # Renamed "!cn" services (old name kept here for reference).
    "Games": "原 CategoryGames!cn（DLC @cn 属性分类：游戏）",
    "BytedanceAi": "原 BytedanceAi!cn（DLC @cn 属性分类）",
    "Browser": "原 CategoryBrowser!cn（DLC @cn 属性分类）",
    "Netdisk": "原 CategoryNetdisk!cn（DLC @cn 属性分类）",
    "SocialMedia": "原 CategorySocialMedia!cn（DLC @cn 属性分类）",
    "Geolocation": "原 Geolocation!cn（DLC @cn 属性分类）",
    "Tld": "原 Tld!cn（DLC @cn 属性分类）",
    # Flagship services without a Chinese name in meta.json (their
    # content is not self-evident from the name alone).
    "Proxy": "全部需代理的域名与 IP 规则",
    "GFW": "GFW 封锁的域名",
    "ChinaMax": "中国直连域名与 IP 规则全集（含 GeoIP）",
    "ChinaMaxNoIP": "中国直连域名（不含 IP 规则）",
    "ChinaNoMedia": "中国直连域名（不含流媒体）",
    "ChinaMaxNoMedia": "中国直连域名与 IP 规则（不含流媒体）",
    "CHT": "中华电信 HiNet 与 Litv 合集",
    "USMedia": "美国流媒体合集（Hulu、CBS、Disney）",
}

# Words for auto-generated "# DESC:" lines (2026-12-03, full-DESC
# rollout). Region words map a name suffix to a region; topic words
# map a CamelCase name part to its Chinese meaning. Both maps are
# keyed by lowercase word. Only words listed here are translated; any
# other word falls back to the brand form, so a new upstream name
# never produces a wrong translation.
REGION_WORDS = {
    "cn": "中国", "ru": "俄罗斯", "ir": "伊朗", "jp": "日本",
    "hk": "香港", "uk": "英国", "mm": "缅甸", "tm": "土库曼斯坦",
    "sg": "新加坡", "kr": "韩国", "tw": "台湾", "us": "美国",
    "nl": "荷兰",
    "china": "中国", "russia": "俄罗斯", "iran": "伊朗",
    "japan": "日本", "korea": "韩国", "taiwan": "台湾",
    "hongkong": "香港", "singapore": "新加坡",
    "turkmenistan": "土库曼斯坦",
}
TOPIC_WORDS = {
    "media": "媒体", "bank": "银行", "scholar": "学术",
    "education": "教育", "ai": "AI", "entertainment": "娱乐",
    "forums": "论坛", "gov": "政府", "ntp": "时间同步",
    "social": "社交", "tech": "科技", "tld": "顶级域名",
    "travel": "旅行", "automobile": "汽车", "betting": "博彩",
    "blog": "博客", "bourse": "证券交易所", "cdn": "CDN",
    "collaborate": "协作", "dev": "开发", "documents": "文档",
    "ecommerce": "电商", "electronic": "电子", "enterprise": "企业",
    "query": "查询", "platform": "平台", "food": "美食",
    "game": "游戏", "games": "游戏", "accelerator": "加速器",
    "geolocation": "地理位置", "hospital": "医院",
    "insurance": "保险", "logistics": "物流", "medicine": "医药",
    "mooc": "慕课", "netdisk": "网盘", "network": "网络",
    "security": "安全", "news": "新闻", "number": "号码",
    "verification": "验证", "outsource": "外包",
    "payment": "支付", "retail": "零售", "securities": "证券",
    "shopping": "购物",
}
COUNTRY_NAMES = {  # GEOIP_ALLOWED_CODES -> Chinese name
    "CN": "中国", "HK": "香港", "TW": "台湾", "JP": "日本",
    "SG": "新加坡", "KR": "韩国", "US": "美国",
}
_DOMAIN_RULE_TYPES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX",
    "DOMAIN-WILDCARD",
})
_IP_RULE_TYPES = frozenset({"IP-CIDR", "IP-CIDR6", "IP-ASN"})


def _split_service_words(name):
    """Split a CamelCase service name into words (acronyms kept whole)."""
    return re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+|[0-9]+",
                      name)


def service_desc(name, meta, rules):
    """One-line "# DESC:" for a service, from stable sources only.
    Priority: manual SERVICE_DESCRIPTIONS (merged/renamed/flagship),
    then the Chinese name in meta.json, then a name-derived fallback
    (region + topic words, or "{name} 相关…规则"). Rule CONTENT is
    never used for the wording (it would churn the header on every
    rebuild); only the rule TYPE mix decides whether the fallback says
    域名 / IP / 规则, so an IP-only service is never called a domain
    list. A Chinese name identical to the service name is skipped: it
    adds nothing, and the fallback ("{name} 相关域名规则") says more.
    """
    if name in SERVICE_DESCRIPTIONS:
        return SERVICE_DESCRIPTIONS[name]
    cn = (meta or {}).get(name.lower(), {}).get("chinese_name")
    if cn and cn.lower() != name.lower():
        return cn
    upper = name.upper()
    if upper in GEOIP_ALLOWED_CODES:
        return f"{COUNTRY_NAMES.get(upper, upper)} IP 地址段"
    has_domain = any(r.rtype in _DOMAIN_RULE_TYPES for r in rules)
    has_ip = any(r.rtype in _IP_RULE_TYPES for r in rules)
    if has_domain and not has_ip:
        kind = "域名"
    elif has_ip and not has_domain:
        kind = "IP"
    elif has_domain and has_ip:
        kind = "域名与 IP"
    else:
        kind = ""  # No domain/IP rules: "{name} 相关规则".
    words = _split_service_words(name)
    lower = [w.lower() for w in words]
    # Region-suffixed topic name, domain-only: BankCn -> 中国银行类域名.
    if (len(lower) > 1 and lower[-1] in REGION_WORDS
            and all(w in TOPIC_WORDS for w in lower[:-1]) and not has_ip):
        topic = "".join(TOPIC_WORDS[w] for w in lower[:-1])
        tail = "" if topic.endswith("域名") else "类域名"
        return f"{REGION_WORDS[lower[-1]]}{topic}{tail}"
    # All-topic name, domain-only: Games -> 游戏类域名.
    if (lower and all(w in TOPIC_WORDS for w in lower) and not has_ip):
        topic = "".join(TOPIC_WORDS[w] for w in lower)
        tail = "" if topic.endswith("域名") else "类域名"
        return f"{topic}{tail}"
    # Single region word: Russia -> 俄罗斯相关域名.
    if len(lower) == 1 and lower[0] in REGION_WORDS:
        return f"{REGION_WORDS[lower[0]]}相关{kind}规则"
    return f"{name} 相关{kind}规则"

# Anti-pollution guard for the AI service: blocks shared internet
# infrastructure root suffixes, non-AI general endpoints, Apple system
# wildcards (use AppleIntelligence separately), and overly broad/redundant
# keywords from leaking into AI from any upstream. Exact AI subdomains
# (e.g. antigravity-pa.googleapis.com, sydney.bing.com, imagine.meta.com,
# ppl-ai-file-upload.s3.amazonaws.com) are unaffected and preserved.
AI_DENY_SUFFIXES = frozenset({
    "algolia.net",
    "amazonaws.com",
    "api.microsoftapp.net",
    "apis.google.com",
    "apple.com",
    "arkoselabs.com",
    "atmeta.com",
    "auth0.com",
    "azureedge.net",
    "bing-shopping.microsoft-falcon.io",
    "bing.com",
    "clients4.google.com",
    "clients6.google.com",
    "cloudflare.com",
    "developerprofiles.google.com",
    "edgeservices.bing.com",
    "facebook.com",
    "fbcdn.net",
    "featuregates.org",
    "github.com",
    "githubusercontent.com",
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "icloud.com",
    "identrust.com",
    "imgix.net",
    "intercom.io",
    "intercomcdn.com",
    "launchdarkly.com",
    "livekit.cloud",
    "meta.com",
    "microsoft.com",
    "segment.io",
    "sentry.io",
    "smoot.apple.com",
    "statsigapi.net",
    "stripe.com",
    "wp.com",
})

AI_DENY_DOMAINS = frozenset({
    "api.msn.com",
    "api.statsig.com",
    "apple-relay.apple.com",
    "apple-relay.cloudflare.com",
    "apple-relay.fastly-edge.com",
    "assets.msn.com",
    "cdn.usefathom.com",
    "connect.facebook.net",
    "cp4.cloudflare.com",
    "gateway.bingviz.microsoft.net",
    "gateway.bingviz.microsoftapp.net",
    "graph.facebook.com",
    "gspe1-ssl.ls.apple.com",
    "guzzoni.apple.com",
    "in.appcenter.ms",
    "location.microsoft.com",
    "odc.officeapps.live.com",
    "r.bing.com",
    "self.events.data.microsoft.com",
    "services.bingapis.com",
    "static.cloudflareinsights.com",
    "www.bing.com",
})

AI_DENY_KEYWORDS = frozenset({
    "anthropic",
    "claude",
    "museai",
    "openaiapi",
    "openaicom",
})

AI_DENY_WILDCARDS = frozenset({
    "*mask*.apple-dns.net",
    "*mask*.icloud.com",
    "*siri*.apple.com",
})

# Rule types stripped from specific services after composite/difference
# expansion (e.g. ChinaMaxNoIP must carry zero IP/ASN rules even when
# China itself includes a handful of IP-CIDR entries).
SERVICE_STRIP_TYPES = {
    "ChinaMaxNoIP": frozenset({"IP-CIDR", "IP-CIDR6", "IP-ASN"}),
}


def apply_composites(services, stats):
    """Replace each composite target's rules with the union of its
    component services' rules (the target's own fork snapshot is
    dropped), and set its sources to the union of the components'
    sources. Component names are resolved case-insensitively: the
    services dict keys carry the fork's original spelling (HBO, CBS,
    iQIYI), while SERVICE_COMPOSITES uses the generator's normalized
    names (Hbo, Cbs, Iqiyi). A missing component is skipped with a
    warning; if every component is missing, the target keeps its
    fork snapshot instead of silently becoming an empty service."""
    # Lowercase service name -> actual dict key (first spelling wins,
    # matching _add_rules' case-insensitive merge).
    lower_map = {}
    for key in services:
        lower_map.setdefault(key.lower(), key)
    applied = []
    for target, components in sorted(SERVICE_COMPOSITES.items()):
        if target not in services:
            continue
        rules = set()
        sources = set()
        missing = []
        for comp in components:
            actual = lower_map.get(comp.lower())
            if actual is not None and actual in services:
                rules |= services[actual]["rules"]
                sources |= services[actual]["sources"]
            else:
                missing.append(comp)
        if missing:
            print(f"warning: composite {target}: missing components "
                  f"{missing}, using the rest")
        if not rules and not sources:
            print(f"warning: composite {target}: all components "
                  f"missing, keeping its fork snapshot")
            continue
        services[target]["rules"] = rules
        services[target]["sources"] = sources
        applied.append(target)
    stats["composite_services"] = applied
    return applied


# Difference services (2026-12-01, user decision: rebuild from the
# fork README's inclusion recipe using our own live sources). A
# difference target's fork snapshot is skipped; its rules are the
# parent service's rules minus the union of the listed exclusion
# services' rules. The parent and the exclusion services are
# resolved case-insensitively, like composites. The SOURCES header
# carries the parent's sources plus a "minus <Exclusion>" marker
# for each exclusion, so the recipe stays visible in the output.
SERVICE_DIFFERENCES = {
    # ChinaNoMedia: "从 China 中排除 ChinaMedia 规则" (fork README).
    # ChinaMedia itself stays fork-only (440 rules); its existing
    # rule list is used as the exclusion set.
    "ChinaNoMedia": ("China", ["ChinaMedia"]),
    # ChinaMaxNoMedia: ChinaMax (China + CN) minus ChinaMedia.
    # Runs after apply_composites so ChinaMax already has China + CN.
    "ChinaMaxNoMedia": ("ChinaMax", ["ChinaMedia"]),
}


def _rules_covered_by_suffixes(rules, suffixes):
    """Return the subset of `rules` whose domain is covered by any
    DOMAIN-SUFFIX in `suffixes` (the domain equals the suffix or is
    a subdomain of it). Only DOMAIN, DOMAIN-SUFFIX and
    DOMAIN-WILDCARD rules have a domain to check; other types are
    never covered."""
    covered = set()
    for rule in rules:
        if rule.rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
            domain = rule.value
        elif rule.rtype == "DOMAIN-WILDCARD":
            domain = rule.value[2:] if rule.value.startswith("*.") \
                else rule.value
        else:
            continue
        parts = domain.split(".")
        for i in range(len(parts)):
            if ".".join(parts[i:]) in suffixes:
                covered.add(rule)
                break
    return covered


def _rules_covered_by_cidrs(rules, exclusion_rules):
    """Return the subset of IP-CIDR / IP-CIDR6 rules in `rules` that are
    equal to or subnets of any CIDR in `exclusion_rules`."""
    exc_nets = {4: [], 6: []}
    for r in exclusion_rules:
        if r.rtype in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(r.value, strict=False)
                exc_nets[net.version].append(net)
            except ValueError:
                continue
    if not exc_nets[4] and not exc_nets[6]:
        return set()
    covered = set()
    for rule in rules:
        if rule.rtype not in ("IP-CIDR", "IP-CIDR6"):
            continue
        try:
            net = ipaddress.ip_network(rule.value, strict=False)
        except ValueError:
            continue
        if any(net.subnet_of(en) for en in exc_nets[net.version]):
            covered.add(rule)
    return covered


def apply_differences(services, stats):
    """Replace each difference target's rules with its parent
    service's rules minus its exclusion services' rules (the
    target's own fork snapshot is dropped). A missing parent keeps
    the target's fork snapshot; a missing exclusion service is
    skipped with a warning. The subtraction is suffix-aware and
    CIDR-subnet-aware: a DOMAIN-SUFFIX exclusion also removes any
    parent rule whose domain falls under that suffix, and an IP-CIDR
    exclusion removes any parent CIDR contained within it."""
    lower_map = {}
    for key in services:
        lower_map.setdefault(key.lower(), key)
    applied = []
    for target, (parent, exclusions) in sorted(SERVICE_DIFFERENCES.items()):
        if target not in services:
            continue
        actual_parent = lower_map.get(parent.lower())
        if actual_parent is None or actual_parent not in services:
            print(f"warning: difference {target}: parent {parent} "
                  f"missing, keeping its fork snapshot")
            continue
        rules = set(services[actual_parent]["rules"])
        sources = set(services[actual_parent]["sources"])
        missing = []
        exclusion_rules = set()
        for exc in exclusions:
            actual = lower_map.get(exc.lower())
            if actual is not None and actual in services:
                exclusion_rules |= services[actual]["rules"]
                sources.add(f"minus {actual}")
            else:
                missing.append(exc)
        if missing:
            print(f"warning: difference {target}: missing exclusions "
                  f"{missing}, using the rest")
        # Exact set subtraction, then suffix-aware and CIDR-aware subtraction.
        rules -= exclusion_rules
        suffixes = {r.value for r in exclusion_rules
                    if r.rtype == "DOMAIN-SUFFIX"}
        if suffixes:
            rules -= _rules_covered_by_suffixes(rules, suffixes)
        rules -= _rules_covered_by_cidrs(rules, exclusion_rules)
        services[target]["rules"] = rules
        services[target]["sources"] = sources
        applied.append(target)
    stats["difference_services"] = applied
    return applied


def apply_augments(services, stats):
    """Union component services' rules into each augment target while
    preserving the target's own rules (e.g. AI keeps fmz200 + source/AI.list
    and gains CategoryAi!cn + per-vendor overseas AI services)."""
    lower_map = {}
    for key in services:
        lower_map.setdefault(key.lower(), key)
    applied = []
    for target, components in sorted(SERVICE_AUGMENTS.items()):
        actual_target = lower_map.get(target.lower(), target)
        rules = set()
        sources = set()
        missing = []
        for comp in components:
            actual = lower_map.get(comp.lower())
            if actual is not None and actual in services:
                rules |= services[actual]["rules"]
                sources |= services[actual]["sources"]
            else:
                missing.append(comp)
        if missing:
            print(f"warning: augment {target}: missing components "
                  f"{missing}, using the rest")
        if not rules and actual_target not in services:
            continue
        if actual_target not in services:
            services[actual_target] = {"rules": set(), "sources": set()}
            lower_map[actual_target.lower()] = actual_target
        services[actual_target]["rules"] |= rules
        services[actual_target]["sources"] |= sources
        applied.append(actual_target)
    stats["augmented_services"] = applied
    return applied


# Anti-pollution guard for China and its composite/difference family:
# strips Montserrat's `.ms` TLD (prevents hijacking nyti.ms / google.ms),
# legacy gambling keywords (`beplay`), and overseas-only `!cn` AI suffixes
# (`kimi.ai`, `moonshot.ai`, `minimax.io`, `qoder.com`) while preserving
# domestic editions (`kimi.com`, `moonshot.cn`, `minimaxi.com`) and
# intentional Microsoft direct rules (`microsoft.com`, `windows.net`, etc.).
CHINA_FAMILY_LOWER = frozenset({
    "china",
    "chinamax",
    "chinamaxnoip",
    "chinanomedia",
    "chinamaxnomedia",
})

CHINA_DENY_SUFFIXES = frozenset({
    "ms",
    "kimi.ai",
    "moonshot.ai",
    "minimax.io",
    "qoder.com",
    # Preventive: currently 0 hits, but the leak check in verify.py
    # turns them into reverse canaries if an upstream ever re-adds them.
    "google.com",
    "github.com",
    "openai.com",
    "anthropic.com",
    "youtube.com",
    "googlevideo.com",
})

CHINA_DENY_KEYWORDS = frozenset({
    "beplay",
})


def is_service_rule_denied(service, rule):
    """Return True if `rule` violates a service's anti-pollution guard
    (enforced on AI and on the China family)."""
    if not service:
        return False
    svc_lower = service.lower()
    if svc_lower == "ai":
        if rule.rtype == "DOMAIN-SUFFIX" and rule.value in AI_DENY_SUFFIXES:
            return True
        if rule.rtype == "DOMAIN" and rule.value in AI_DENY_DOMAINS:
            return True
        if rule.rtype == "DOMAIN-KEYWORD" and rule.value in AI_DENY_KEYWORDS:
            return True
        if rule.rtype == "DOMAIN-WILDCARD" and rule.value in AI_DENY_WILDCARDS:
            return True
        return False
    if svc_lower in CHINA_FAMILY_LOWER:
        if rule.rtype == "DOMAIN-SUFFIX" and rule.value in CHINA_DENY_SUFFIXES:
            return True
        if rule.rtype == "DOMAIN-KEYWORD" and rule.value in CHINA_DENY_KEYWORDS:
            return True
        return False
    return False


def apply_service_denylists(services, stats):
    """Strip rules matching `is_service_rule_denied` from protected
    services (e.g. AI, China family)."""
    stripped = stats.get("denied_service_rules")
    if not isinstance(stripped, dict):
        stripped = {}
    for name, svc in sorted(services.items()):
        before = len(svc["rules"])
        svc["rules"] = {
            r for r in svc["rules"]
            if not is_service_rule_denied(name, r)
        }
        removed = before - len(svc["rules"])
        if removed:
            stripped[name] = stripped.get(name, 0) + removed
    stats["denied_service_rules"] = stripped
    return stripped


def apply_strip_types(services, stats):
    """Strip configured rule types from specific services (e.g. remove
    all IP/ASN rules from ChinaMaxNoIP)."""
    lower_map = {}
    for key in services:
        lower_map.setdefault(key.lower(), key)
    stripped = {}
    for target, bad_types in sorted(SERVICE_STRIP_TYPES.items()):
        actual = lower_map.get(target.lower())
        if actual is None or actual not in services:
            continue
        before = len(services[actual]["rules"])
        services[actual]["rules"] = {
            r for r in services[actual]["rules"]
            if r.rtype not in bad_types
        }
        removed = before - len(services[actual]["rules"])
        if removed:
            stripped[actual] = removed
    stats["stripped_type_rules"] = stripped
    return stripped

SERVICE_ALIASES = {
    "cn": "China",
    "gfw": "GFW",
    "proxy": "Proxy",
    "private": "Lan",
    "advertising": "Advertising",
    "ai": "AI",
    "ios": "iOS",
    "usa": "USA",
    "uk": "UK",
    "jp": "Japan",
    "kr": "Korea",
    "tw": "Taiwan",
    "hk": "HongKong",
    "sg": "Singapore",
    "nl": "Netherlands",
    "de": "Germany",
    "fr": "France",
    "ru": "Russia",
    "ir": "Iran",
    "tm": "Turkmenistan",
    "in": "India",
    "br": "Brazil",
    "au": "Australia",
    "ca": "Canada",
    # Canonical renames for merged services (keys are lowercased names).
    "youku&tudou": "Youku",
    "youkutudou": "Youku",
    "appletvplus": "AppleTV",
    "disneyplus": "Disney",
    "x": "Twitter",
    "proxygfwlist": "ProxyGFWlist",
    # Deduplication aliases (2026-12-03, user decision: one file per
    # rule set, keep the fork name on conflict; colliding Category pairs
    # merge into a single file). Keys are lowercased names; both the
    # hyphenated DLC stem and the joined service spelling are listed
    # where they differ, so the alias holds no matter which form the
    # input arrives in. Consulted by normalize_service (DLC/refine
    # stems and service names) and by load_base (fork directory names).
    # Excluded names (BardAI, ChunYou, Cryptocurrency, HBOUSA, HuluUSA,
    # ParamountPlus, HKOpenTV) are listed here too so the regression
    # check recognises them as merged, not lost; load_base still skips
    # their fork snapshots via the EXCLUDED check first.
    "google-gemini": "Gemini",
    "googlegemini": "Gemini",
    "google-deepmind": "Gemini",
    "googledeepmind": "Gemini",
    "mailru-group": "Mailru",
    "mailrugroup": "Mailru",
    "category-games": "Game",
    "categorygames": "Game",
    "category-ai-chat-!cn": "AI",
    "categoryaichat!cn": "AI",
    "category-web-archive": "Archive",
    "categorywebarchive": "Archive",
    "talkatone": "Voip",
    "governmentcn": "GovCN",
    "government-cn": "GovCN",
    "apple-update": "AppleFirmware",
    "appleupdate": "AppleFirmware",
    "bilibilihmt": "BiliBiliIntl",
    "bilibili-hmt": "BiliBiliIntl",
    "hbogohkg": "HBOAsia",
    "hbo-go-hkg": "HBOAsia",
    "xingkongwuxianmedia": "XingKongWuXian",
    "jiguang": "JiGuangTuiSong",
    "everbright": "CEB",
    "dwion": "DiLianWangLuo",
    "amap": "GaoDe",
    "bitauto": "YiChe",
    "sinopec": "ZhongGuoShiHua",
    "bootcdn": "Bootcss",
    "momo": "MOMOShop",
    "vip": "VipShop",
    "wjx": "WenJuanXing",
    "voanews": "VOA",
    "ctrip": "XieCheng",
    "chaoxing": "ShiJiChaoXing",
    "claudeai": "Claude",
    "claude-ai": "Claude",
    "anthropic": "Claude",
    "ubisoft": "UBI",
    "jd": "JingDong",
    "cryptocurrency": "Crypto",
    "hbousa": "HBO",
    "huluusa": "Hulu",
    "hkopentv": "CableTV",
    "paramountplus": "CBS",
    "chunyou": "4399",
}

# Two-letter country suffixes used to detect sub-services
# (e.g. TelegramNL is a sub-service of Telegram).
COUNTRY_SUFFIXES = {
    "NL", "SG", "US", "JP", "KR", "TW", "HK", "UK", "DE", "FR", "RU", "IN",
    "BR", "AU", "CA", "CN", "MY", "TH", "VN", "ID", "PH", "TR", "AE", "SA",
}

# Refinement-source filenames that map to a service by role rather than
# by name. Anything not listed falls back to normalising the filename.
REFINE_FILENAME_MAP = {
    "gfw": "GFW",
    "proxy": "Proxy",
    "reject": "Advertising",
    "reject_extra": "Advertising",
    "reject_phishing": "Advertising",
    "reject_sukka": "Advertising",
    "direct": "China",
    "anti-ad-surge": "Advertising",
    "anti-ad": "Advertising",
    "gfwlist": "GFW",
    "apple_cdn": "Apple",
    "applecdn": "Apple",
    "cdn": "CDN",
    "download": "Download",
    "speedtest": "Speedtest",
    "proxygfwlist": "ProxyGFWlist",
}

# GeoIP country-code files become their own services (uppercase code),
# separate from the domain-based service of the same country
# (e.g. "CN" is the IP list; "China" is the domain list).
GEOIP_SERVICE_PREFIX = ""

# Whitelist of GeoIP country/region codes emitted as standalone IP rule
# sets (2026-12-02 decision: keep CN plus the 6 high-frequency proxy node
# regions HK/TW/JP/SG/KR/US; drop the remaining ~240 cold GeoIP text
# lists to save ~382 MiB and avoid colliding codes like AI/HM/SB/ST).
GEOIP_ALLOWED_CODES = frozenset({"CN", "HK", "TW", "JP", "SG", "KR", "US"})
GEOIP_EXCLUDE_CODES = frozenset({"AI", "HM", "SB", "ST"})


@dataclass(frozen=True)
class Rule:
    """One normalised rule. Frozen so rules can live in sets."""

    rtype: str
    value: str


def _norm_domain(value):
    value = value.strip().lower().rstrip(".")
    if value.startswith("."):
        value = value[1:]
    return value


def _norm_cidr(value):
    """Normalise a CIDR; returns (type, normalised) or (None, None)."""
    value = value.strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None, None
    rtype = "IP-CIDR6" if isinstance(net, ipaddress.IPv6Network) else "IP-CIDR"
    return rtype, str(net)


# Reject characters illegal in domain / suffix rules (preserving `_` and
# non-ASCII / punycode IDN labels, while blocking `+`, `~`, `<`, `>`, etc.
# so Clash `+.example.com` prefixes can never leak into DOMAIN values).
_ILLEGAL_DOMAIN_CHARS = frozenset(",/:*?@[]\\|^=!;\"'()+~<>`${}%&#")

def _strip_inline_comment(value):
    """Remove a trailing inline comment (` #...` or `\t#...`) from
    non-regex / non-UA rule values."""
    return re.sub(r"\s+#.*$", "", value).strip()


def make_rule(rtype, value):
    """Build a Rule, normalising the value. Returns None if invalid."""
    if value is None:
        return None
    value = str(value).strip()
    if not value:
        return None
    if rtype not in ("URL-REGEX", "USER-AGENT"):
        value = _strip_inline_comment(value)
        if not value:
            return None
    if rtype in ("DOMAIN", "DOMAIN-SUFFIX"):
        value = _norm_domain(value)
        if (not value
                or any(c.isspace() or c in _ILLEGAL_DOMAIN_CHARS
                       for c in value)
                or value.startswith("-") or value.endswith("-")
                or ".." in value):
            return None
        return Rule(rtype, value)
    if rtype == "DOMAIN-KEYWORD":
        value = value.strip().lower()
        if not value or any(c.isspace() for c in value) or "," in value:
            return None
        return Rule(rtype, value)
    if rtype == "DOMAIN-WILDCARD":
        value = _norm_domain(value)
        if not value or any(c.isspace() for c in value) or "," in value:
            return None
        # Only prepend "*." when the value carries no wildcard character
        # at all; preserve patterns like `*mask*.apple-dns.net` or
        # `amazon.*` verbatim instead of mangling them into `*.*mask*...`.
        if "*" not in value and "?" not in value:
            value = "*." + value
        return Rule(rtype, value)
    if rtype in ("IP-CIDR", "IP-CIDR6"):
        # The caller may pass a bare IP; treat it as a /32 or /128.
        if "/" not in value:
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                return None
            value = str(ip) + ("/128" if isinstance(
                ip, ipaddress.IPv6Address) else "/32")
        rtype2, norm = _norm_cidr(value)
        if norm is None:
            return None
        return Rule(rtype2, norm)
    if rtype == "IP-ASN":
        m = re.match(r"^(?:AS)?(\d+)$", value.strip(), re.I)
        if not m:
            return None
        return Rule("IP-ASN", m.group(1))
    if rtype in ("USER-AGENT", "PROCESS-NAME"):
        return Rule(rtype, value)
    if rtype == "URL-REGEX":
        # Regex patterns are case-sensitive; keep them verbatim.
        return Rule("URL-REGEX", value)
    return None


# Words that do not capitalise to blackmatrix7's service names when a
# lowercase category is title-cased (e.g. "youtube" -> "YouTube").
WORD_FIXES = {
    "youtube": "YouTube",
    "openai": "OpenAI",
    "github": "GitHub",
    "gitlab": "GitLab",
    "blacklist": "BlackList",
    "macos": "macOS",
}


def normalize_service(name):
    """Map a lowercase category/file name to a canonical service name."""
    if not name:
        return None
    key = name.strip().lower()
    if key in SERVICE_ALIASES:
        return SERVICE_ALIASES[key]
    # Strip a leading dot (DOMAIN-SET style) and any extension.
    key = key.lstrip(".")
    parts = re.split(r"[-_\s&]+", key)
    out = "".join(
        WORD_FIXES.get(p, p[:1].upper() + p[1:]) for p in parts if p)
    # Second alias pass: a separator-spelled name (apple-tvplus) joins
    # to the same form as the plain spelling (appletvplus) and must
    # merge the same way; without this the DLC stem "apple-tvplus"
    # survives as a separate AppleTvplus service.
    if out and out.lower() in SERVICE_ALIASES:
        return SERVICE_ALIASES[out.lower()]
    # Short names (2026-12-03, user decision): drop the DLC "Category"
    # prefix (CategoryGames -> Games) and the "!cn" attribute suffix
    # (CategoryGames!cn -> Games, Tld!cn -> Tld). Colliding pairs merge
    # into one file instead of keeping the prefix (CategoryCas merges
    # into CAS, CategoryStun into STUN, CategoryAi!cn into AI, ...).
    # Excluded names keep their full form so the exclusion still
    # applies: without this guard "category-ads" would strip to "Ads"
    # and the ad rules (removed 2026-12-01) would come back.
    if out and out.lower() not in EXCLUDED_SERVICES_LOWER:
        if out.startswith("Category") and len(out) > len("Category"):
            # The remainder starts a new service name, so capitalise
            # its first letter: a joined input "CategoryAcg" joins to
            # "Categoryacg", and stripping must yield "Acg", not "acg".
            out = out[len("Category"):]
            out = out[:1].upper() + out[1:]
        if out.endswith("!cn"):
            out = out[: -len("!cn")]
        # Re-check aliases after stripping: e.g. CategoryCryptocurrency
        # strips to Cryptocurrency, which aliases to Crypto.
        if out and out.lower() in SERVICE_ALIASES:
            return SERVICE_ALIASES[out.lower()]
    return out or None


def service_from_filename(filename):
    """Map a refinement-source filename to a service name."""
    stem = os.path.splitext(os.path.basename(filename))[0].strip().lower()
    if stem in REFINE_FILENAME_MAP:
        return REFINE_FILENAME_MAP[stem]
    return normalize_service(stem)


def is_sub_service(name, service_names):
    """Return the parent service if `name` looks like a regional
    sub-service of another existing service, else None."""
    for suffix in COUNTRY_SUFFIXES:
        if name.endswith(suffix) and len(name) > len(suffix):
            parent = name[: -len(suffix)]
            if parent in service_names and parent != name:
                return parent
    return None


# ---------------------------------------------------------------------------
# Parsers. Each returns a set of Rule. All parsers are tolerant: unknown
# lines are counted and skipped, never fatal.
# ---------------------------------------------------------------------------

KNOWN_LIST_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "URL-REGEX", "IP-CIDR", "IP-CIDR6", "IP-ASN", "USER-AGENT",
    "PROCESS-NAME",
}

QX_TYPE_MAP = {
    "HOST": "DOMAIN",
    "HOST-SUFFIX": "DOMAIN-SUFFIX",
    "HOST-KEYWORD": "DOMAIN-KEYWORD",
    "HOST-WILDCARD": "DOMAIN-WILDCARD",
    "URL-REGEX": "URL-REGEX",
    "IP-CIDR": "IP-CIDR",
    "IP6-CIDR": "IP-CIDR6",
    "IP-ASN": "IP-ASN",
    "USER-AGENT": "USER-AGENT",
}

# Rule types whose value can never legitimately contain a comma.
# Taking the token before the second comma automatically strips both
# `,no-resolve` and any trailing `,PolicyName` (or `,Policy,no-resolve`).
_SINGLE_FIELD_TYPES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "PROCESS-NAME",
})

# A QuantumultX trailing policy name (for URL-REGEX / USER-AGENT lines
# whose pattern itself may contain commas). Allows leading digits
# (115, 12306, 360, ...), CJK characters, and safe punctuation used in
# service names (e.g. Tld!cn, Kugou&kuwo).
_POLICY_RE = re.compile(
    r"^[A-Za-z0-9\u4e00-\u9fff][A-Za-z0-9\u4e00-\u9fff _\-&!.]*$")


def _split_list_line(line):
    """Split a `TYPE,value[,...]` line. Returns (type, value).
    For single-field types (domains, CIDRs, ASN, PROCESS-NAME), takes
    only the field between the first and second comma so `,no-resolve`
    and any trailing policy name are stripped cleanly. For URL-REGEX /
    USER-AGENT, preserves everything after the first comma."""
    if "," not in line:
        return None, None
    rtype, value = line.split(",", 1)
    rtype = rtype.strip().upper()
    value = value.strip()
    if rtype in _SINGLE_FIELD_TYPES:
        value = value.split(",", 1)[0].strip()
    return rtype, value


def parse_list_text(text, source, stats):
    """Parse a Shadowrocket/Surge/Loon/Clash .list file (and ACL4SSR,
    ddranic skeleton and QuixoticHeart .list files, which share the
    format). Handles the Surge `OR,((IP-ASN,...))` merged line."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if line.startswith("["):
            # Section header (e.g. [MITM]) -- not a rule.
            stats["skipped"] += 1
            continue
        upper = line.upper()
        if upper.startswith("OR,("):
            # Surge merged ASN line: OR,((IP-ASN,1,...),(IP-ASN,2,...))
            for asn in re.findall(r"IP-ASN,(\d+)", line, re.I):
                rule = make_rule("IP-ASN", asn)
                if rule:
                    rules.add(rule)
            continue
        if (upper.startswith(("OR(", "AND(", "AND,(", "NOT(", "NOT,(",
                              "FINAL,", "MATCH,"))
                or upper in ("FINAL", "MATCH")):
            stats["skipped"] += 1
            continue
        rtype, value = _split_list_line(line)
        if rtype is None:
            # A bare domain line (DOMAIN-SET style) is a suffix, but
            # only if it looks like a domain (contains a dot); a bare
            # word without a dot is a stray label, not a rule.
            if "." not in line:
                stats["skipped"] += 1
                continue
            rule = make_rule("DOMAIN-SUFFIX", line)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
            continue
        if rtype in ("IP-CIDR", "IP-CIDR6"):
            # .list files write IPv6 CIDRs as IP-CIDR; re-split by version.
            rule = make_rule(rtype, value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
            continue
        if rtype in KNOWN_LIST_TYPES:
            rule = make_rule(rtype, value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
            continue
        # DOMAIN-REGEX and anything else is not expressible in the
        # canonical model; skip it rather than mistranslating it.
        stats["skipped"] += 1
    return rules


def parse_qx_text(text, source, stats):
    """Parse a QuantumultX .list file: HOST/HOST-SUFFIX/... lines with a
    trailing policy name (e.g. `HOST-SUFFIX,example.com,Telegram` or
    `IP-CIDR,1.2.3.0/24,Telegram,no-resolve`). Single-field types always
    take parts[1]; URL-REGEX / USER-AGENT strip a trailing policy token."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        # Strip a trailing inline comment (" # ..."). A bare "#" inside
        # a URL-REGEX pattern is preserved (only " #" starts a comment).
        if " #" in line:
            line = line.split(" #", 1)[0].rstrip()
            if not line:
                stats["skipped"] += 1
                continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            stats["skipped"] += 1
            continue
        qtype = parts[0].upper()
        if qtype not in QX_TYPE_MAP:
            stats["skipped"] += 1
            continue
        rtype = QX_TYPE_MAP[qtype]
        if rtype in _SINGLE_FIELD_TYPES:
            value = parts[1]
        elif len(parts) >= 3 and _POLICY_RE.match(parts[-1]):
            value = ",".join(parts[1:-1])
        else:
            value = ",".join(parts[1:])
        if rtype == "URL-REGEX":
            # Pre-validate the pattern: an invalid regex is dropped
            # instead of being emitted verbatim into every platform.
            try:
                re.compile(value)
            except re.error:
                stats["skipped"] += 1
                stats["skipped_regex"] += 1
                continue
        rule = make_rule(rtype, value)
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def _unquote_yaml_item(raw_item):
    """Strip outer YAML quotes (and any unquoted trailing `# comment`)
    from a `- ...` list item value."""
    s = raw_item.strip()
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return _strip_inline_comment(s).strip("'\"")


def parse_clash_yaml_text(text, source, stats):
    """Parse a Clash yaml payload. Two behaviours:
    - classical: `  - DOMAIN,example.com` rule lines;
    - domain: `  - 'example.com'` / `  - '+.example.com'` bare domains.
    Behaviour is detected per file: if any payload line contains a comma
    and a known type, it is classical; otherwise it is domain."""
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line == "payload:" \
                or line == "payload: []":
            continue
        if line.startswith("- "):
            lines.append(_unquote_yaml_item(line[2:]))
    if not lines:
        return set()
    classical = any(
        "," in ln and ln.split(",", 1)[0].strip().upper() in KNOWN_LIST_TYPES
        for ln in lines
    )
    rules = set()
    for ln in lines:
        if classical:
            rtype, value = _split_list_line(ln)
            if rtype is None or rtype not in KNOWN_LIST_TYPES:
                stats["skipped"] += 1
                continue
            rule = make_rule(rtype, value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
        else:
            # Domain behaviour: 'example.com' -> DOMAIN,
            # '+.example.com' / '.example.com' -> DOMAIN-SUFFIX,
            # wildcard patterns -> DOMAIN-WILDCARD.
            value = ln.strip().strip("'\"")
            if value.startswith("+."):
                rule = make_rule("DOMAIN-SUFFIX", value[2:])
            elif value.startswith("."):
                rule = make_rule("DOMAIN-SUFFIX", value[1:])
            elif "*" in value or "?" in value:
                rule = make_rule("DOMAIN-WILDCARD", value)
            else:
                rule = make_rule("DOMAIN", value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
    return rules


def parse_filter_list_text(text, source, stats):
    """Parse a filter list: `||example.com^` (suffix),
    `|http://example.com` (exact), `@@` exceptions are skipped."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("!") or line.startswith("#"):
            continue
        if line.startswith("@@"):
            stats["skipped"] += 1
            continue
        if line.startswith("||"):
            value = line[2:].split("^")[0].split("/")[0]
            rule = make_rule("DOMAIN-SUFFIX", value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
            continue
        if line.startswith("|"):
            value = line[1:].split("^")[0].split("/")[0]
            value = re.sub(r"^https?://", "", value)
            rule = make_rule("DOMAIN", value)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
            continue
        stats["skipped"] += 1
    return rules


def parse_dlc_text(text, source, stats):
    """Parse a v2fly domain-list-community data file:
    `full:example.com`, `domain:example.com`, `keyword:example`,
    `regexp:...`, `include:category`, or a bare domain (exact)."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            kind, value = line.split(":", 1)
            kind = kind.strip().lower()
            value = value.strip()
            if kind == "full":
                rule = make_rule("DOMAIN", value)
            elif kind == "domain":
                rule = make_rule("DOMAIN-SUFFIX", value)
            elif kind == "keyword":
                rule = make_rule("DOMAIN-KEYWORD", value)
            elif kind == "regexp":
                stats["skipped_regex"] += 1
                continue
            elif kind == "include":
                # Raw DLC include directives are skipped here; the build
                # pipeline reads rulegen's already-expanded .list output.
                stats["skipped_include"] += 1
                continue
            else:
                stats["skipped"] += 1
                continue
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
        else:
            rule = make_rule("DOMAIN", line)
            if rule:
                rules.add(rule)
            else:
                stats["skipped"] += 1
    return rules


def parse_gfwlist_text(text, source, stats):
    """Parse a GFWList file (base64-encoded, AutoProxy format).
    `||domain` -> suffix, `|http://domain` -> suffix, `.domain` / plain
    domain -> suffix, `@@` exceptions and `/regex/` lines are skipped."""
    try:
        decoded = base64.b64decode(text).decode("utf-8", "replace")
    except Exception:
        decoded = text
    rules = set()
    for raw in decoded.splitlines():
        line = raw.strip()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        if line.startswith("@@"):
            stats["skipped"] += 1
            continue
        if line.startswith("/") and line.endswith("/"):
            stats["skipped_regex"] += 1
            continue
        if line.startswith("||"):
            value = line[2:].split("/")[0].split("^")[0].split(":")[0]
            rule = make_rule("DOMAIN-SUFFIX", value)
        elif line.startswith("|"):
            value = re.sub(r"^https?://", "", line[1:]).split("/")[0]
            value = value.split("^")[0].split(":")[0]
            rule = make_rule("DOMAIN-SUFFIX", value)
        elif re.match(r"^\.?[A-Za-z0-9][A-Za-z0-9.\-]*$", line):
            rule = make_rule("DOMAIN-SUFFIX", line.lstrip("."))
        else:
            stats["skipped"] += 1
            continue
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def parse_domainset_text(text, source, stats):
    """Parse a Surge DOMAIN-SET / RULE-SET text file (Loyalsoldier .txt,
    Surge .conf). Per Surge DOMAIN-SET semantics, `.example.com` matches
    the domain and its subdomains (DOMAIN-SUFFIX), while bare `example.com`
    matches the exact domain (DOMAIN). Typed `TYPE,value` lines are also
    accepted; unknown typed lines are skipped instead of falling through."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if line.startswith("["):
            # Section header -- not a rule.
            stats["skipped"] += 1
            continue
        if "," in line:
            rtype, value = _split_list_line(line)
            if rtype in KNOWN_LIST_TYPES:
                rule = make_rule(rtype, value)
                if rule:
                    rules.add(rule)
                else:
                    stats["skipped"] += 1
            elif rtype in ("URL-REGEX", "DOMAIN-REGEX"):
                stats["skipped_regex"] += 1
            else:
                stats["skipped"] += 1
            continue
        if line.startswith("+."):
            rule = make_rule("DOMAIN-SUFFIX", line[2:])
        elif line.startswith("."):
            rule = make_rule("DOMAIN-SUFFIX", line.lstrip("."))
        else:
            rule = make_rule("DOMAIN", line)
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def parse_bare_domain_text(text, source, stats):
    """Parse a plain domain list (one bare domain per line). Used for
    `_Domain` files, which carry no type information: bare domains are
    read as DOMAIN-SUFFIX (see the module docstring)."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip().strip("'\"")
        if not line or line.startswith("#") or line.startswith("payload:"):
            continue
        if line.startswith("["):
            # Section header -- not a rule.
            stats["skipped"] += 1
            continue
        if line.startswith("- "):
            line = line[2:].strip().strip("'\"")
        if "," in line:
            # Unexpected typed line; fall back to the list parser.
            rules |= parse_list_text(line, source, stats)
            continue
        value = line.lstrip("+").lstrip(".")
        rule = make_rule("DOMAIN-SUFFIX", value)
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def parse_ip_text(text, source, stats):
    """Parse an IP-only file (blackmatrix7's `<Service>_IP.txt` /
    `<Service>_IP.yaml`): bare CIDR lines, optionally as a Clash yaml
    payload (`  - '1.2.3.0/24'`). Each bare value becomes an IP-CIDR or
    IP-CIDR6 rule; typed `IP-CIDR,...` lines are also accepted. Bare
    values that are not IPs are skipped, never read as domains."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("payload:"):
            continue
        if line.startswith("- "):
            line = line[2:].strip().strip("'\"")
        if "," in line:
            # Typed line; reuse the list parser for this one line.
            rules |= parse_list_text(line, source, stats)
            continue
        rule = make_rule("IP-CIDR", line)
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def sniff_format(path, text):
    """Decide which parser to use for a file, from its name and a
    content sample of the first 20 non-empty, non-comment lines."""
    name = os.path.basename(path).lower()
    sample_lines = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        sample_lines.append(s)
        if len(sample_lines) >= 20:
            break
    head = "\n".join(sample_lines)
    if name.startswith("gfwlist") or "[autoproxy" in text[:200].lower():
        return "gfwlist"
    if "_ip" in name:
        # blackmatrix7's <Service>_IP.txt / <Service>_IP.yaml: bare CIDRs.
        return "ip"
    if name.endswith((".yaml", ".yml")):
        return "clash_yaml"
    if "||" in head and "^" in head:
        return "filter_list"
    if re.search(r"^(HOST(-SUFFIX|-KEYWORD|-WILDCARD)?|IP6-CIDR),",
                 head, re.M):
        return "qx"
    if re.search(r"^(full|domain|keyword|regexp|include):", head, re.M):
        return "dlc"
    if "_domain" in name and not re.search(
            r"^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR)", head, re.M) and not re.search(
            r"^\+\.", head, re.M):
        # Pure bare-domain _Domain file (fork style): suffix semantics.
        # Files containing Clash `+.` prefixes stay domainset (the `+.`
        # lines are suffixes, bare lines are exact domains).
        return "bare_domain"
    if name.endswith((".txt", ".conf")) and re.search(
            r"^(\+\.|\.|[A-Za-z0-9_])", head, re.M):
        # Loyalsoldier / Clash text domain-set files.
        if "," in head and re.search(
                r"^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR)", head, re.M):
            return "list"
        return "domainset"
    return "list"


_PARSERS = {
    "list": parse_list_text,
    "qx": parse_qx_text,
    "clash_yaml": parse_clash_yaml_text,
    "filter_list": parse_filter_list_text,
    "dlc": parse_dlc_text,
    "gfwlist": parse_gfwlist_text,
    "domainset": parse_domainset_text,
    "bare_domain": parse_bare_domain_text,
    "ip": parse_ip_text,
}


def parse_file(path, source, stats, fmt_hint=None):
    """Parse one file, auto-detecting its format unless fmt_hint is given."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    fmt = fmt_hint if fmt_hint in _PARSERS else sniff_format(path, text)
    return _PARSERS[fmt](text, source, stats), fmt


# ---------------------------------------------------------------------------
# blackmatrix7's 7 dedup/merge operations.
# Op 1 (remove duplicates) is inherent: rules live in sets.
# Op 6 (merge IP-ASN into one Surge OR line) happens at emit time.
# Op 7 (fold sub-rules) runs over the whole service map after Ops 1-5.
# ---------------------------------------------------------------------------


def _parent_suffixes(domain):
    """All parent suffixes of a domain: 'a.b.c' -> ['b.c', 'c']."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels))]


def op_drop_domain_covered_by_suffix(rules):
    """Op 2: drop a DOMAIN (or pure `*.domain` DOMAIN-WILDCARD) if a
    DOMAIN-SUFFIX covers it."""
    suffixes = {r.value for r in rules if r.rtype == "DOMAIN-SUFFIX"}
    if not suffixes:
        return rules, 0
    removed = 0
    kept = set()
    for rule in rules:
        if rule.rtype == "DOMAIN":
            if rule.value in suffixes or any(
                    p in suffixes for p in _parent_suffixes(rule.value)):
                removed += 1
                continue
        elif (rule.rtype == "DOMAIN-WILDCARD"
              and rule.value.startswith("*.")
              and "*" not in rule.value[2:]
              and "?" not in rule.value[2:]):
            dom = rule.value[2:]
            if dom in suffixes or any(
                    p in suffixes for p in _parent_suffixes(dom)):
                removed += 1
                continue
        kept.add(rule)
    return kept, removed


def op_merge_child_suffix(rules):
    """Op 3: drop a DOMAIN-SUFFIX covered by a shorter (parent) suffix."""
    suffixes = sorted(
        (r.value for r in rules if r.rtype == "DOMAIN-SUFFIX"),
        key=lambda s: (len(s), s))
    kept_values = set()
    for value in suffixes:
        if any(p in kept_values for p in _parent_suffixes(value)):
            continue
        kept_values.add(value)
    removed = len(suffixes) - len(kept_values)
    kept = {r for r in rules
            if r.rtype != "DOMAIN-SUFFIX" or r.value in kept_values}
    return kept, removed


def op_merge_suffix_keyword(rules):
    """Op 4: drop a DOMAIN-KEYWORD whose value equals a DOMAIN-SUFFIX
    value. Narrow interpretation: a keyword that only restates a suffix
    adds nothing; a keyword that is broader than every suffix is kept
    (dropping it would lose coverage)."""
    suffixes = {r.value for r in rules if r.rtype == "DOMAIN-SUFFIX"}
    if not suffixes:
        return rules, 0
    removed = 0
    kept = set()
    for rule in rules:
        if rule.rtype == "DOMAIN-KEYWORD" and rule.value in suffixes:
            removed += 1
            continue
        kept.add(rule)
    return kept, removed


def op_merge_ip_cidr(rules):
    """Op 5: merge overlapping and adjacent IP-CIDR / IP-CIDR6 networks."""
    removed = 0
    kept = {r for r in rules if r.rtype not in ("IP-CIDR", "IP-CIDR6")}
    for rtype in ("IP-CIDR", "IP-CIDR6"):
        nets = []
        for rule in rules:
            if rule.rtype == rtype:
                try:
                    nets.append(ipaddress.ip_network(rule.value))
                except ValueError:
                    kept.add(rule)
        if not nets:
            continue
        merged = list(ipaddress.collapse_addresses(nets))
        removed += len(nets) - len(merged)
        for net in merged:
            kept.add(Rule(rtype, str(net)))
    return kept, removed


def dedup_service(rules):
    """Apply ops 1-5 to one service's rule set. Returns
    (cleaned_rules, {op_name: removed_count}, before_count)."""
    before = len(rules)
    counts = {}
    rules, counts["op2_domain_covered_by_suffix"] = \
        op_drop_domain_covered_by_suffix(rules)
    rules, counts["op3_child_suffix_merged"] = op_merge_child_suffix(rules)
    rules, counts["op4_keyword_merged_into_suffix"] = \
        op_merge_suffix_keyword(rules)
    rules, counts["op5_ip_cidr_merged"] = op_merge_ip_cidr(rules)
    return rules, counts, before


def op_fold_sub_rules(services):
    """Op 7: if a regional sub-service (e.g. TelegramNL) is fully
    contained in its parent service (Telegram), drop the sub-service
    (its rules already ship in the parent). Returns (folded_names)."""
    folded = []
    names = set(services)
    for name in sorted(names):
        parent = is_sub_service(name, names)
        if parent and services[name]["rules"] <= services[parent]["rules"]:
            folded.append(name)
    for name in folded:
        del services[name]
    return folded


def sort_rules(rules, order):
    """Deterministic sort: by platform type order, then by value.
    IP networks sort by address; ASNs sort numerically."""
    def key(rule):
        idx = order.index(rule.rtype) if rule.rtype in order else 99
        value = rule.value
        if rule.rtype in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(value)
                return (idx, int(net.network_address), net.prefixlen)
            except ValueError:
                return (idx, value)
        if rule.rtype == "IP-ASN":
            try:
                return (idx, int(value))
            except ValueError:
                return (idx, value)
        return (idx, value)
    return sorted(rules, key=key)


# ---------------------------------------------------------------------------
# Emitters
# ---------------------------------------------------------------------------

QX_TYPE_NAMES = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "URL-REGEX": "URL-REGEX",
    "IP-CIDR": "IP-CIDR",
    "IP-CIDR6": "IP6-CIDR",
    "IP-ASN": "IP-ASN",
    "USER-AGENT": "USER-AGENT",
}


_YAML_KEYWORDS = frozenset({
    "true", "false", "yes", "no", "on", "off", "null", "~", "y", "n",
})
_YAML_LEADING_HAZARDS = frozenset("%-*?&![{'\"@`|>=")


def _needs_yaml_quote(value):
    """Return True if a plain YAML scalar could be rejected or mistyped
    by strict YAML 1.1/1.2 parsers."""
    if not value:
        return True
    if value.lower() in _YAML_KEYWORDS:
        return True
    if value[0] in _YAML_LEADING_HAZARDS:
        return True
    if (": " in value or value.endswith(":") or " #" in value
            or any(c in value for c in ("*", "?", "\\", '"', "'",
                                        "[", "]", "{", "}"))):
        return True
    return False


def _yaml_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _normalize_clash_rules(rules, supported):
    """Filter rules for Clash/Stash. DOMAIN-WILDCARD entries (including
    pure `*.domain`) are kept as-is: Mihomo and Stash both support
    DOMAIN-WILDCARD, and converting `*.domain` to DOMAIN-SUFFIX would
    widen the match to the bare domain as well."""
    return {r for r in rules if r.rtype in supported}


def _header_counts(rules, platform):
    """Per-type counts for a file header, alphabetical by the platform's
    type names. Shadowrocket merges IP-CIDR6 into IP-CIDR; Surge merges
    multiple IP-ASN into one OR rule (replacing individual IP-ASN lines)."""
    counts = collections.Counter()
    # Surge merges 2-15 IP-ASN into one OR rule; a larger set (e.g.
    # ChinaASN's 1,009) stays as individual lines so the file remains
    # readable and the OR line does not grow unbounded.
    surge_merge_asn = (
        platform == "Surge"
        and 1 < sum(1 for r in rules if r.rtype == "IP-ASN") <= 15
    )
    for rule in rules:
        if surge_merge_asn and rule.rtype == "IP-ASN":
            continue
        if platform == "Shadowrocket" and rule.rtype == "IP-CIDR6":
            counts["IP-CIDR"] += 1
        elif platform == "QuantumultX":
            counts[QX_TYPE_NAMES[rule.rtype]] += 1
        else:
            counts[rule.rtype] += 1
    if surge_merge_asn:
        counts["OR"] += 1
    return counts


def _header(service, rules, sources, date, platform, upstream_date=None,
            icon_url=None, desc=None):
    """blackmatrix7-style header comment block.
    UPDATED is the date the service's rules last changed (kept across
    header-only rebuilds, so it is not the file generation date);
    UPSTREAM is the date the upstream data for this service is current
    as of (the frozen fork snapshot date for base-only services, the
    generation date when a live source contributed). ICON is the service
    icon URL (from MagicRule metadata) when one is known, so a proxy
    client can display the service icon for the rule file. DESC is a
    short note for merged or renamed services (see
    SERVICE_DESCRIPTIONS)."""
    counts = _header_counts(rules, platform)
    lines = [
        f"# NAME: {service}",
        f"# AUTHOR: {AUTHOR}",
        f"# REPO: {REPO}",
    ]
    if desc:
        lines.append(f"# DESC: {desc}")
    if icon_url:
        lines.append(f"# ICON: {icon_url}")
    lines.append(f"# UPDATED: {date}")
    if upstream_date:
        lines.append(f"# UPSTREAM: {upstream_date}")
    for name in sorted(counts):
        lines.append(f"# {name}: {counts[name]}")
    lines.append(f"# TOTAL: {sum(counts.values())}")
    if sources:
        lines.append(f"# SOURCES: {', '.join(sorted(sources))}")
    # One blank line separates the header (the rule set's description)
    # from the rule content below. All six emitters share _header, so
    # the blank line lands in every header-bearing file.
    lines.append("")
    return lines


def _ip_suffix(resolve):
    return "" if resolve else ",no-resolve"


def _list_line(rule, platform, resolve):
    """One .list rule line for Shadowrocket/Surge/Loon/Clash."""
    rtype = rule.rtype
    value = rule.value
    if platform == "Shadowrocket" and rtype == "IP-CIDR6":
        rtype = "IP-CIDR"
    if rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
        return f"{rtype},{value}{_ip_suffix(resolve)}"
    return f"{rtype},{value}"


def emit_list(rules, service, platform, resolve, date, sources,
              upstream_date=None, icon_url=None, desc=None):
    """Emit a .list file for Shadowrocket, Surge, Loon or Clash.
    `resolve=False` is the default (IP lines carry ,no-resolve)."""
    supported = PLATFORM_TYPES[platform]
    if platform == "Clash":
        usable = _normalize_clash_rules(rules, supported)
    else:
        usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER[platform]
    lines = _header(service, usable, sources, date, platform, upstream_date,
                    icon_url, desc)
    asns = sorted(
        (r for r in usable if r.rtype == "IP-ASN"),
        key=lambda r: int(r.value))
    surge_merge_asn = platform == "Surge" and 1 < len(asns) <= 15
    for rule in sort_rules(usable, order):
        if surge_merge_asn and rule.rtype == "IP-ASN":
            continue
        lines.append(_list_line(rule, platform, resolve))
    if surge_merge_asn:
        inner = ",".join(
            f"(IP-ASN,{a.value}{_ip_suffix(resolve)})" for a in asns)
        lines.append(f"OR,({inner})")
    return lines


def emit_qx(rules, service, date, sources, upstream_date=None,
            icon_url=None, desc=None):
    """Emit a QuantumultX .list file: HOST/HOST-SUFFIX/... lines with the
    service name appended as the policy. No no-resolve, no PROCESS-NAME."""
    supported = PLATFORM_TYPES["QuantumultX"]
    usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER["QuantumultX"]
    lines = _header(service, usable, sources, date, "QuantumultX",
                    upstream_date, icon_url, desc)
    for rule in sort_rules(usable, order):
        qtype = QX_TYPE_NAMES[rule.rtype]
        lines.append(f"{qtype},{rule.value},{service}")
    return lines


def _format_yaml_payload_line(text):
    """Format one Clash/Stash classical payload line, quoting only when
    needed to remain valid YAML."""
    if (": " in text or text.endswith(":") or " #" in text
            or text[0] in _YAML_LEADING_HAZARDS):
        return f"  - {_yaml_quote(text)}"
    return f"  - {text}"


def emit_clash_yaml(rules, service, resolve, date, sources, behaviour,
                    upstream_date=None, icon_url=None, desc=None):
    """Emit a Clash yaml payload.
    behaviour 'classical': all rules as `  - TYPE,value` lines.
    behaviour 'domain': only DOMAIN / DOMAIN-SUFFIX as domain-set items."""
    if behaviour == "domain":
        usable = {r for r in rules
                  if r.rtype in ("DOMAIN", "DOMAIN-SUFFIX")}
        lines = _header(service, usable, sources, date, "Clash",
                        upstream_date, icon_url, desc)
        if not usable:
            lines.append("payload: []")
            return lines
        lines.append("payload:")
        for rule in sort_rules(usable, PLATFORM_ORDER["Clash"]):
            if rule.rtype == "DOMAIN":
                lines.append(f"  - '{rule.value}'")
            else:
                lines.append(f"  - '+.{rule.value}'")
        return lines
    usable = _normalize_clash_rules(rules, PLATFORM_TYPES["Clash"])
    order = PLATFORM_ORDER["Clash"]
    lines = _header(service, usable, sources, date, "Clash", upstream_date,
                    icon_url, desc)
    if not usable:
        lines.append("payload: []")
        return lines
    lines.append("payload:")
    for rule in sort_rules(usable, order):
        if rule.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            item = f"{rule.rtype},{rule.value}{_ip_suffix(resolve)}"
        else:
            item = f"{rule.rtype},{rule.value}"
        lines.append(_format_yaml_payload_line(item))
    return lines


def emit_clash_domain_txt(rules, service):
    """Text-format domain rule-set for Clash/Mihomo (`behavior: domain`,
    `format: text`): `+.domain` for DOMAIN-SUFFIX, bare `domain` for
    exact DOMAIN."""
    items = (
        {f"+.{r.value}" for r in rules if r.rtype == "DOMAIN-SUFFIX"}
        | {r.value for r in rules if r.rtype == "DOMAIN"}
    )
    return sorted(items)


def emit_stash(rules, service, resolve, date, sources,
               upstream_date=None, icon_url=None, desc=None):
    """Emit a Stash yaml payload. Identical to Clash classical, except
    USER-AGENT rules are kept (MultiClientProxyCore emits Clash without
    USER-AGENT and Stash with it)."""
    usable = _normalize_clash_rules(rules, PLATFORM_TYPES["Stash"])
    order = PLATFORM_ORDER["Stash"]
    lines = _header(service, usable, sources, date, "Stash", upstream_date,
                    icon_url, desc)
    if not usable:
        lines.append("payload: []")
        return lines
    lines.append("payload:")
    for rule in sort_rules(usable, order):
        if rule.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            item = f"{rule.rtype},{rule.value}{_ip_suffix(resolve)}"
        else:
            item = f"{rule.rtype},{rule.value}"
        lines.append(_format_yaml_payload_line(item))
    return lines


def wildcard_to_domain_regex(pattern):
    """Convert a DOMAIN-WILDCARD glob to an anchored sing-box
    `domain_regex` (B3-02). Generic glob -> regex: `*` matches any
    character sequence (`.*`), `?` matches exactly one character (`.`),
    every other character is regex-escaped; the result is anchored
    `^...$` because sing-box matches domain_regex unanchored.
    Covers all forms present in the current build, not just the three
    originally listed: TLD wildcards (`apple.*`), infix wildcards
    (`*-content.icloud.com.cn`), single-character wildcards
    (`dc?livedazn.akamaized.net`), prefix wildcards (`init*.push.apple.com`,
    `aboutamazon*`, `netflixdnstest*.com`), mid-label wildcards
    (`appleworldwidedeveloper.*.net`, `apple.com.*`) and multi-wildcard
    patterns (`youtube.*.*`)."""
    out = []
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "^" + "".join(out) + "$"


def emit_singbox_json(rules, service):
    """Emit a sing-box rule-set JSON (version 1, source format, compatible
    with all sing-box >= 1.8.0 cores since only v1 fields are used).
    DOMAIN-WILDCARD converts to `domain_regex` (see
    wildcard_to_domain_regex); URL-REGEX and IP-ASN are dropped (not
    expressible in a sing-box rule set); IP-CIDR and IP-CIDR6 merge into
    one sorted `ip_cidr` array. When no supported rules exist, emit
    `rules: []`."""
    supported = PLATFORM_TYPES["SingBox"]
    usable = {r for r in rules if r.rtype in supported}
    rule = {}
    for rtype, key in (("DOMAIN", "domain"),
                       ("DOMAIN-SUFFIX", "domain_suffix"),
                       ("DOMAIN-KEYWORD", "domain_keyword")):
        vals = sorted({r.value for r in usable if r.rtype == rtype})
        if vals:
            rule[key] = vals
    wildcards = sorted({r.value for r in usable
                        if r.rtype == "DOMAIN-WILDCARD"})
    if wildcards:
        rule["domain_regex"] = [wildcard_to_domain_regex(w)
                                for w in wildcards]
    ips = sorted({r.value for r in usable
                  if r.rtype in ("IP-CIDR", "IP-CIDR6")})
    if ips:
        rule["ip_cidr"] = ips
    procs = sorted({r.value for r in usable if r.rtype == "PROCESS-NAME"})
    if procs:
        rule["process_name"] = procs
    payload = {"version": 1, "rules": [rule] if rule else []}
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    # Return lines (not a single string): _write joins the list with
    # newlines, so a bare string would be split character by character.
    return text.split("\n")


# Egern rule-set YAML sets, in MultiClientProxyCore's order.
EGERN_SETS = (("DOMAIN", "domain_set"),
              ("DOMAIN-SUFFIX", "domain_suffix_set"),
              ("DOMAIN-KEYWORD", "domain_keyword_set"),
              ("DOMAIN-WILDCARD", "domain_wildcard_set"),
              ("IP-CIDR", "ip_cidr_set"),
              ("IP-CIDR6", "ip_cidr6_set"),
              ("IP-ASN", "asn_set"),
              ("URL-REGEX", "url_regex_set"),
              ("USER-AGENT", "user_agent_set"))


def _egern_quote(value, set_name):
    """YAML-quote a value when the set or the value needs it (IPv6
    colons, regexes, wildcards, UAs, YAML keywords, or leading hazards
    like `%` and `-`). ASNs stay plain integers."""
    if set_name == "asn_set":
        return value
    if (set_name in ("ip_cidr6_set", "url_regex_set",
                     "user_agent_set", "domain_wildcard_set")
            or _needs_yaml_quote(value)):
        return _yaml_quote(value)
    return value


def emit_egern(rules, service, date, sources,
               upstream_date=None, icon_url=None, desc=None):
    """Emit an Egern rule-set YAML. Mirrors MultiClientProxyCore's
    emitter; PROCESS-NAME is dropped (not supported by Egern rule
    sets). `no_resolve: true` is written when the service has IP or
    ASN rules."""
    supported = PLATFORM_TYPES["Egern"]
    usable = {r for r in rules if r.rtype in supported}
    lines = _header(service, usable, sources, date, "Egern", upstream_date,
                    icon_url, desc)
    if any(r.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN") for r in usable):
        lines.append("no_resolve: true")
    for rtype, set_name in EGERN_SETS:
        vals = sorted({r.value for r in usable if r.rtype == rtype})
        if not vals:
            continue
        lines.append(f"{set_name}:")
        for value in vals:
            lines.append(f"  - {_egern_quote(value, set_name)}")
    return lines


# ---------------------------------------------------------------------------
# Loading. Each loader returns nothing; it merges into `services`
# (name -> {"rules": set, "sources": set}) and records per-source counts
# in `stats` so the merge effect can be reported.
# ---------------------------------------------------------------------------

SKIP_NAME_PARTS = ("_Resolve", "_No_Resolve", "_Classical", "README")


def _new_service(services, name):
    if name not in services:
        services[name] = {"rules": set(), "sources": set()}
    return services[name]


def _add_rules(services, name, rules, source, stats):
    if not name or not rules:
        return
    # Case-insensitive merge: if a service with the same name in a
    # different case already exists (e.g. the base has "YouTube" and an
    # update source gives "Youtube"), merge into the existing name so
    # the service is not split in two. The base loads first, so its
    # canonical spelling wins.
    if name not in services:
        for existing in services:
            if existing.lower() == name.lower():
                name = existing
                break
    svc = _new_service(services, name)
    before = len(svc["rules"])
    svc["rules"] |= rules
    svc["sources"].add(source)
    stats.setdefault("per_source", collections.Counter())
    stats["per_source"][(name, source)] += len(rules)
    stats.setdefault("merged_added", collections.Counter())
    stats["merged_added"][name] += len(svc["rules"]) - before


def load_base(services, base_dir, stats):
    """Load the fork's rule/ directory as the base. Parses every platform
    directory; per service, typed files first (exact DOMAINs are kept),
    then _Domain files (bare domains, read as suffixes unless the domain
    also appears as an exact DOMAIN in the typed files). Variant files
    (_Resolve, _No_Resolve, _Classical) and READMEs are skipped: they
    duplicate the default files."""
    if not base_dir or not os.path.isdir(base_dir):
        return
    for platform in sorted(os.listdir(base_dir)):
        pdir = os.path.join(base_dir, platform)
        if not os.path.isdir(pdir):
            continue
        for service in sorted(os.listdir(pdir)):
            sdir = os.path.join(pdir, service)
            if not os.path.isdir(sdir):
                continue
            # Deduplication (2026-12-03): excluded names are dropped
            # entirely; a drop-target's own fork snapshot is skipped
            # (its rules come only from its designated live components);
            # any other name resolves through SERVICE_ALIASES so a
            # dropped name's fork snapshot merges into its kept service
            # (Ubisoft -> UBI, Anthropic -> Claude, ChunYou is excluded
            # first so it never merges). The DROP check reads the raw
            # directory name, not the aliased one, so "Ubisoft" still
            # flows into UBI while "UBI" itself is skipped.
            if service.lower() in EXCLUDED_SERVICES_LOWER:
                continue
            if service.lower() in DROP_FORK_SNAPSHOT_LOWER:
                continue
            service = SERVICE_ALIASES.get(service.lower(), service)
            typed = []
            domain_files = []
            for fname in sorted(os.listdir(sdir)):
                if fname == "README.md":
                    continue
                if any(part in fname for part in SKIP_NAME_PARTS):
                    continue
                # Only rule files: .list / .yaml / .txt. MITM configs
                # (.conf, .sgmodule, .plugin) live in the same directory
                # and must not be parsed as rules.
                if not fname.endswith((".list", ".yaml", ".txt")):
                    continue
                fpath = os.path.join(sdir, fname)
                if not os.path.isfile(fpath):
                    continue
                if "_Domain" in fname:
                    domain_files.append(fpath)
                else:
                    typed.append(fpath)
            # Pass 1: typed files.
            exact_domains = set()
            collected = set()
            is_qx_dir = platform.lower() == "quantumultx"
            for fpath in typed:
                fname_base = os.path.basename(fpath)
                fmt_hint = (
                    "qx" if (is_qx_dir and fname_base.endswith(".list")
                             and "_IP" not in fname_base)
                    else None
                )
                try:
                    rules, _fmt = parse_file(fpath, "fork", stats,
                                             fmt_hint=fmt_hint)
                except Exception as exc:  # noqa: BLE001 - keep going
                    stats["load_errors"] += 1
                    print(f"warning: cannot parse {fpath}: {exc}",
                          file=sys.stderr)
                    continue
                for rule in rules:
                    if rule.rtype == "DOMAIN":
                        exact_domains.add(rule.value)
                collected |= rules
            # Pass 2: _Domain files (bare domains).
            for fpath in domain_files:
                try:
                    rules, _fmt = parse_file(fpath, "fork", stats)
                except Exception as exc:  # noqa: BLE001
                    stats["load_errors"] += 1
                    print(f"warning: cannot parse {fpath}: {exc}",
                          file=sys.stderr)
                    continue
                # parse_file reads bare domains as suffixes; restore exact
                # DOMAINs for names that are exact domains in typed files.
                fixed = set()
                for rule in rules:
                    if (rule.rtype == "DOMAIN-SUFFIX"
                            and rule.value in exact_domains):
                        fixed.add(Rule("DOMAIN", rule.value))
                    else:
                        fixed.add(rule)
                collected |= fixed
            # Filter-list (.txt) files are already in filter-list format;
            # the generic parser handles them via sniffing.
            _add_rules(services, service, collected, "fork", stats)
    return


def load_skeleton(services, skeleton_dir, stats):
    """Load rulegen's flat output. Only the shadowrocket geosite/geoip
    directories are read (the .list content is identical across the
    .list platforms). Geosite categories map to services by name;
    geoip country codes become their own uppercase-code services."""
    if not skeleton_dir or not os.path.isdir(skeleton_dir):
        return
    for sub in ("shadowrocket", "surge", "loon"):
        gdir = os.path.join(skeleton_dir, "geosite", sub)
        if os.path.isdir(gdir):
            break
    else:
        gdir = None
    if gdir:
        for fname in sorted(os.listdir(gdir)):
            if not fname.endswith(".list"):
                continue
            stem = fname[:-len(".list")]
            # Deduplication (2026-12-03): a stem named after a
            # drop-target service is skipped (its rules come only
            # from its designated live components); a stem that is an
            # ALIAS of the target (e.g. "apple-update" for
            # AppleFirmware) still flows in via normalize_service.
            if stem.strip().lower() in DROP_FORK_SNAPSHOT_LOWER:
                continue
            service = normalize_service(stem)
            fpath = os.path.join(gdir, fname)
            try:
                rules, _fmt = parse_file(fpath, "dlc", stats)
            except Exception as exc:  # noqa: BLE001
                stats["load_errors"] += 1
                print(f"warning: cannot parse {fpath}: {exc}",
                      file=sys.stderr)
                continue
            _add_rules(services, service, rules, "dlc", stats)
    for sub in ("shadowrocket", "surge", "loon"):
        idir = os.path.join(skeleton_dir, "geoip", sub)
        if os.path.isdir(idir):
            break
    else:
        idir = None
    if idir:
        for fname in sorted(os.listdir(idir)):
            if not fname.endswith(".list"):
                continue
            stem = fname[:-len(".list")]
            # GeoIP country codes become their own services (e.g. "CN").
            service = stem.strip().upper()
            if (service not in GEOIP_ALLOWED_CODES
                    or service in GEOIP_EXCLUDE_CODES):
                continue
            fpath = os.path.join(idir, fname)
            try:
                rules, _fmt = parse_file(fpath, "geoip", stats)
            except Exception as exc:  # noqa: BLE001
                stats["load_errors"] += 1
                print(f"warning: cannot parse {fpath}: {exc}",
                      file=sys.stderr)
                continue
            _add_rules(services, service, rules, "geoip", stats)
    return


def load_refine(services, refine_dir, stats):
    """Load refinement sources. Each file's service comes from its
    filename (via REFINE_FILENAME_MAP or normalisation); the source
    label is the top-level subdirectory directly under refine_dir (so
    nested source layouts like refine/lmfirefly/<category>/*.list keep
    source='lmfirefly' without filename collisions)."""
    if not refine_dir or not os.path.isdir(refine_dir):
        return
    for root, dirs, files in os.walk(refine_dir):
        dirs.sort()
        rel = os.path.relpath(root, refine_dir)
        source = (rel.split(os.sep)[0] if rel != "."
                  else os.path.basename(refine_dir.rstrip(os.sep)))
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            # Deduplication (2026-12-03): a file named after a
            # drop-target service is skipped (e.g. LM-Firefly's
            # AppleFirmware.list must not bring appleid.com back into
            # the pure-OTA AppleFirmware); a file named after an alias
            # of the target still flows in via service_from_filename.
            stem = os.path.splitext(fname)[0].strip().lower()
            if stem in DROP_FORK_SNAPSHOT_LOWER:
                continue
            service = service_from_filename(fname)
            if not service or service.lower() in EXCLUDED_SERVICES_LOWER:
                continue
            try:
                rules, _fmt = parse_file(fpath, source, stats)
            except Exception as exc:  # noqa: BLE001
                stats["load_errors"] += 1
                print(f"warning: cannot parse {fpath}: {exc}",
                      file=sys.stderr)
                continue
            _add_rules(services, service, rules, source, stats)
    return


def load_source(services, source_dir, stats):
    """Load handmade lists from source/ (one file per service)."""
    if not source_dir or not os.path.isdir(source_dir):
        return
    for fname in sorted(os.listdir(source_dir)):
        fpath = os.path.join(source_dir, fname)
        if not os.path.isfile(fpath):
            continue
        stem = os.path.splitext(fname)[0]
        # Deduplication (2026-12-03): same drop-target rule as the
        # other loaders (a file named after a drop target is skipped).
        if stem.strip().lower() in DROP_FORK_SNAPSHOT_LOWER:
            continue
        service = normalize_service(stem)
        if not service:
            continue
        try:
            rules, _fmt = parse_file(fpath, "handmade", stats)
        except Exception as exc:  # noqa: BLE001
            stats["load_errors"] += 1
            print(f"warning: cannot parse {fpath}: {exc}",
                  file=sys.stderr)
            continue
        _add_rules(services, service, rules, "handmade", stats)
    return


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def _write(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))
        fh.write("\n")


def _emit_state_json(out_dir, date, old_dir=None):
    """Write state.json: an integrity manifest of every file this build
    wrote (path, size, SHA-256), deterministically sorted by path.
    If old_dir/state.json exists and has the exact same file manifest,
    reuse its generated_at date so an unchanged build produces zero diff.
    Returns the number of files written (1)."""
    entries = []
    for root, dirs, files in os.walk(out_dir):
        dirs.sort()
        for fname in sorted(files):
            if fname == "state.json":
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, out_dir)
            digest = hashlib.sha256()
            with open(fpath, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
            entries.append({
                "path": rel.replace(os.sep, "/"),
                "size": os.path.getsize(fpath),
                "sha256": digest.hexdigest(),
            })
    entries.sort(key=lambda e: e["path"])
    state_date = date
    if old_dir:
        old_state_path = os.path.join(old_dir, "state.json")
        if os.path.isfile(old_state_path):
            try:
                with open(old_state_path, encoding="utf-8") as fh:
                    old_state = json.load(fh)
                if (old_state.get("version") == 1
                        and old_state.get("files") == entries
                        and old_state.get("generated_at")):
                    state_date = old_state["generated_at"]
            except Exception:  # noqa: BLE001
                pass
    state = {
        "version": 1,
        "generated_at": state_date,
        "files": entries,
    }
    with open(os.path.join(out_dir, "state.json"), "w",
              encoding="utf-8", newline="\n") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return 1


def _strip_index_date(text):
    """Mask the `更新于 YYYY-MM-DD` date stamp in index markdown files."""
    return re.sub(r"更新于 \d{4}-\d{2}-\d{2}", "更新于 <DATE>", text)


def _read_old_index_date(old_dir):
    if not old_dir:
        return None
    readme = os.path.join(old_dir, "README.md")
    if not os.path.isfile(readme):
        return None
    try:
        text = open(readme, encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    m = re.search(r"更新于 (\d{4}-\d{2}-\d{2})", text)
    return m.group(1) if m else None


def _emit_rules_index(out_dir, platforms, entries, date, meta=None,
                      old_dir=None, preserve_date=False,
                      service_platforms=None):
    """Write the service index (Rules/README.md + Rules/index-<letter>.md).
    Service names in Raw URLs are percent-encoded so names containing `!`
    or `&` (e.g. `Tld!cn`, `Kugou&kuwo`) remain valid links. Only platforms
    for which a service actually emitted a non-empty file are linked.
    Returns the actual number of index files written."""
    def _enc(n):
        return _url_quote(n, safe="")

    primary = {
        "Shadowrocket": ("Shadowrocket",
                         lambda n: f"Shadowrocket/{_enc(n)}/{_enc(n)}.list"),
        "Surge": ("Surge",
                  lambda n: f"Surge/{_enc(n)}/{_enc(n)}.list"),
        "Loon": ("Loon",
                 lambda n: f"Loon/{_enc(n)}/{_enc(n)}.list"),
        "QuantumultX": ("QX",
                        lambda n: f"QuantumultX/{_enc(n)}/{_enc(n)}.list"),
        "Clash": ("Clash",
                  lambda n: f"Clash/{_enc(n)}/{_enc(n)}.yaml"),
        "Stash": ("Stash",
                  lambda n: f"Stash/{_enc(n)}/{_enc(n)}.yaml"),
        "SingBox": ("SingBox",
                    lambda n: f"SingBox/{_enc(n)}/{_enc(n)}.json"),
        "Egern": ("Egern",
                  lambda n: f"Egern/{_enc(n)}/{_enc(n)}.yaml"),
    }
    meta = meta or {}

    def letter_of(name):
        first = name[0].upper() if name else "#"
        return first if first.isalpha() else "0"

    def table_rows(names):
        rows = []
        for name in names:
            m = meta.get(name.lower(), {})
            icon = m.get("icon_url", "")
            icon_cell = (f'<img src="{icon}" width="20" height="20" alt="">'
                         if icon else "")
            cn = m.get("chinese_name", "")
            allowed = (service_platforms.get(name, set(platforms))
                       if service_platforms is not None else set(platforms))
            links = []
            for platform in platforms:
                if platform not in allowed:
                    continue
                label, path_fn = primary[platform]
                links.append(f"[{label}]({RAW_BASE}{path_fn(name)})")
            rows.append("| " + " | ".join([icon_cell, name, cn,
                                           " ".join(links)]) + " |")
        return rows

    grouped = {}
    for name in entries:
        grouped.setdefault(letter_of(name), []).append(name)
    letters = sorted(grouped)

    def _render_index_files(use_date):
        files_map = {}
        hub = [
            "# 规则集索引",
            "",
            f"共 {len(entries)} 个服务，更新于 {use_date}。各平台目录在 GitHub 网页上"
            "只显示前 1,000 条，索引按首字母分表，链接为 Raw 地址，复制后可直接"
            "粘贴到代理软件中订阅对应平台的规则文件。",
            "",
        ]
        for letter in letters:
            count = len(grouped[letter])
            label = "0-9" if letter == "0" else letter
            hub.append(f"- [{label}](index-{letter}.md)（{count} 个服务）")
        hub.append("")
        files_map["README.md"] = hub
        for idx, letter in enumerate(letters):
            names = grouped[letter]
            label = "0-9" if letter == "0" else letter
            lines = [
                f"# 规则集索引 · {label}",
                "",
                f"共 {len(names)} 个服务，更新于 {use_date}。链接为 Raw 地址，复制后"
                "可直接粘贴到代理软件中订阅对应平台的规则文件。",
                "",
                "| 图标 | 服务 | 中文名 | 规则文件 |",
                "| :---: | --- | --- | --- |",
            ]
            lines.extend(table_rows(names))
            lines.append("")
            if idx + 1 < len(letters):
                next_letter = letters[idx + 1]
                next_label = "0-9" if next_letter == "0" else next_letter
                lines.append(f"下一页：[{next_label}](index-{next_letter}.md)")
            else:
                lines.append("下一页：[总索引](README.md)")
            lines.append("")
            files_map[f"index-{letter}.md"] = lines
        return files_map

    index_date = date
    files_map = _render_index_files(index_date)
    if preserve_date and old_dir:
        old_idx_date = _read_old_index_date(old_dir)
        if old_idx_date and old_idx_date != index_date:
            all_match = True
            for rel, lines in files_map.items():
                old_p = os.path.join(old_dir, rel)
                if not os.path.isfile(old_p):
                    all_match = False
                    break
                old_txt = open(old_p, encoding="utf-8", errors="replace").read()
                new_txt = "\n".join(lines) + "\n"
                if _strip_index_date(old_txt) != _strip_index_date(new_txt):
                    all_match = False
                    break
            if all_match:
                index_date = old_idx_date
                files_map = _render_index_files(index_date)

    for rel, lines in files_map.items():
        _write(os.path.join(out_dir, rel), lines)
    return len(files_map)


def load_meta(path):
    """Load service metadata (Chinese name + icon URL) from a JSON file
    mapping lowercase service name -> {"chinese_name", "icon_url"}.
    Returns {} on any error so a missing/unreachable metadata source
    never breaks the build."""
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        meta = {}
        for key, val in data.items():
            if isinstance(val, dict):
                meta[str(key).lower()] = {
                    "chinese_name": val.get("chinese_name", "") or "",
                    "icon_url": val.get("icon_url", "") or "",
                }
        print(f"metadata loaded: {len(meta)} services from {path}")
        return meta
    except Exception as exc:  # noqa: BLE001 - metadata is best-effort
        print(f"warning: metadata not loaded ({path}): {exc}",
              file=sys.stderr)
        return {}


def _strip_header(text):
    """Drop the leading header block (``# ...`` comment lines and blank
    lines) and return the rule content below it. Two renders of the
    same service are compared on this content alone, so a header-only
    change (a new DESC, a new icon, the blank line) never resets the
    service's UPDATED/UPSTREAM dates. Files without a header (Sing-box
    JSON, Clash _Domain.txt) pass through unchanged."""
    lines = text.splitlines()
    i = 0
    while i < len(lines) and (not lines[i].strip()
                              or lines[i].lstrip().startswith("#")):
        i += 1
    return "\n".join(lines[i:])


def _read_old_service_dates(old_dir, name, platforms):
    """Read (UPDATED, UPSTREAM) from an existing service file in old_dir."""
    if not old_dir:
        return None, None
    candidates = []
    for plat in platforms:
        if plat in ("Shadowrocket", "Surge", "Loon", "QuantumultX"):
            candidates.append(os.path.join(old_dir, plat, name, f"{name}.list"))
        elif plat in ("Clash", "Stash", "Egern"):
            candidates.append(os.path.join(old_dir, plat, name, f"{name}.yaml"))
    for path in candidates:
        if not os.path.isfile(path):
            continue
        upd = ups = None
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line.startswith("#"):
                        break
                    if line.startswith("# UPDATED:"):
                        upd = line.split(":", 1)[1].strip()
                    elif line.startswith("# UPSTREAM:"):
                        ups = line.split(":", 1)[1].strip()
        except OSError:
            continue
        if upd:
            return upd, ups
    return None, None


def _render_service_files(name, rules, platforms, date, sources,
                          upstream_date, icon_url, desc=None):
    """Render non-empty platform files for one service into {rel_path: lines}.
    A platform or sub-variant (`_Resolve`, `_No_Resolve`, `_Domain`) whose
    usable rule subset is empty is omitted so zero-rule shell files are
    never written."""
    rendered = {}
    for platform in platforms:
        pdir = os.path.join(platform, name)
        supported = PLATFORM_TYPES[platform]
        if platform in ("Shadowrocket", "Surge", "Loon"):
            usable = {r for r in rules if r.rtype in supported}
            if not usable:
                continue
            rendered[os.path.join(pdir, f"{name}.list")] = emit_list(
                rules, name, platform, False, date, sources,
                upstream_date, icon_url, desc)
            if any(r.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN")
                   for r in usable):
                rendered[os.path.join(pdir, f"{name}_Resolve.list")] = emit_list(
                    rules, name, platform, True, date, sources,
                    upstream_date, icon_url, desc)
        elif platform == "QuantumultX":
            usable = {r for r in rules if r.rtype in supported}
            if not usable:
                continue
            rendered[os.path.join(pdir, f"{name}.list")] = emit_qx(
                rules, name, date, sources, upstream_date, icon_url, desc)
        elif platform == "Clash":
            usable_classical = _normalize_clash_rules(rules, supported)
            usable_domain = {r for r in rules
                             if r.rtype in ("DOMAIN", "DOMAIN-SUFFIX")}
            if usable_classical:
                rendered[os.path.join(pdir, f"{name}.list")] = emit_list(
                    rules, name, "Clash", False, date, sources,
                    upstream_date, icon_url, desc)
                rendered[os.path.join(pdir, f"{name}.yaml")] = emit_clash_yaml(
                    rules, name, True, date, sources, "classical",
                    upstream_date, icon_url, desc)
                if any(r.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN")
                       for r in usable_classical):
                    rendered[os.path.join(pdir, f"{name}_No_Resolve.yaml")] = (
                        emit_clash_yaml(rules, name, False, date, sources,
                                        "classical", upstream_date, icon_url, desc))
            if usable_domain:
                rendered[os.path.join(pdir, f"{name}_Domain.yaml")] = (
                    emit_clash_yaml(rules, name, True, date, sources,
                                    "domain", upstream_date, icon_url, desc))
                rendered[os.path.join(pdir, f"{name}_Domain.txt")] = (
                    emit_clash_domain_txt(rules, name))
        elif platform == "Stash":
            usable = _normalize_clash_rules(rules, supported)
            if not usable:
                continue
            rendered[os.path.join(pdir, f"{name}.yaml")] = emit_stash(
                rules, name, True, date, sources, upstream_date, icon_url, desc)
        elif platform == "SingBox":
            usable = {r for r in rules if r.rtype in supported}
            if not usable:
                continue
            rendered[os.path.join(pdir, f"{name}.json")] = emit_singbox_json(
                rules, name)
        elif platform == "Egern":
            usable = {r for r in rules if r.rtype in supported}
            if not usable:
                continue
            rendered[os.path.join(pdir, f"{name}.yaml")] = emit_egern(
                rules, name, date, sources, upstream_date, icon_url, desc)
    return rendered


def _rules_match_dir(dir_path, rendered):
    """Return True if every rendered file exists in dir_path and its
    rule content (header stripped) matches. Header-only differences
    are ignored, so UPDATED/UPSTREAM dates follow rule changes, not
    file generation."""
    if not dir_path:
        return False
    for rel, lines in rendered.items():
        old_path = os.path.join(dir_path, rel)
        if not os.path.isfile(old_path):
            return False
        try:
            old_text = open(old_path, encoding="utf-8", errors="replace").read()
        except OSError:
            return False
        new_text = "\n".join(lines) + "\n"
        if _strip_header(old_text) != _strip_header(new_text):
            return False
    return True


def _rules_hash(rules):
    """Content hash of a service's canonical rule set (first 16 hex of
    SHA-256 over the sorted (rtype, value) pairs, IP-CIDR6 folded to
    IP-CIDR so the two renderings of one v6 rule hash the same). The
    hash is what decides whether a service's rules changed: a
    header-only change (DESC, icon, blank line) leaves it untouched,
    so it never resets the service's dates."""
    items = sorted({("IP-CIDR" if r.rtype == "IP-CIDR6" else r.rtype,
                     r.value) for r in rules})
    blob = "\n".join(f"{t},{v}" for t, v in items)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _load_service_dates(path):
    """Load tools/service-dates.json ({service: {updated, upstream,
    rules_hash}}); missing or broken file means 'no stored dates'."""
    if not path or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception as exc:  # noqa: BLE001 - dates are best-effort
        print(f"warning: service dates not loaded ({path}): {exc}",
              file=sys.stderr)
        return {}


def _save_service_dates(path, dates):
    if not path:
        return
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(dates, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")


def build(services, out_dir, platforms, date, stats, only=None,
          base_date=None, meta=None, old_dir=None, date_dir=None,
          dates_file=None, dates_out=None):
    """Dedup, fold sub-rules and emit every service for every platform.
    Returns (services_built, files_written, per_service_report).
    `base_date` is the frozen fork snapshot date; a service whose rules
    come only from the fork gets UPSTREAM=base_date, otherwise
    UPSTREAM=date (a live source contributed). When `old_dir` is given,
    services whose RULES are unchanged (ignoring the header) keep their
    previous UPDATED/UPSTREAM dates, so a header-only change (a new
    DESC, an icon, the blank line) never resets a date and no-op runs
    produce zero git diff. `date_dir`, when given, is a build known to
    carry accurate dates (one-time recovery after the 2026-12-03 DESC
    rollout reset every date): a service whose rules still match it
    takes its dates from there instead of from old_dir.
    `dates_file` (tools/service-dates.json) is the durable source of
    truth for both dates: a service whose content hash matches its
    stored hash keeps its stored UPDATED/UPSTREAM, whatever the header
    or the build date; a changed service gets UPDATED=date and
    UPSTREAM=date (the date the change was observed -- the rebuild runs
    daily, so this is within a day of the true upstream change) and the
    stored entry is refreshed. The refreshed map is written to
    `dates_out` when given, so the workflow can commit it."""
    # Drop excluded services (case-insensitive) before anything else, so
    # they are neither emitted nor listed in the index, and do not take
    # part in composite/difference or sub-service folding.
    for name in list(services):
        if name.lower() in EXCLUDED_SERVICES_LOWER:
            del services[name]
    stats["excluded_services"] = sorted(EXCLUDED_SERVICES)
    # Strip denied rules on base services (e.g. China) BEFORE composites
    # and differences copy from them, then again after augments/differences.
    apply_service_denylists(services, stats)
    # Composite services: replace each target's fork snapshot with
    # the union of its live component services' rules.
    apply_composites(services, stats)
    # Augmented services: union live components into target while
    # preserving target's own rules (e.g. AI, Copilot, iQIYIIntl).
    apply_augments(services, stats)
    # Difference services: replace each target's fork snapshot with
    # its parent service's rules minus its exclusion services' rules.
    apply_differences(services, stats)
    # Strip disallowed rule types from services such as ChinaMaxNoIP.
    apply_strip_types(services, stats)
    # Apply anti-pollution denylists again after augments/differences.
    apply_service_denylists(services, stats)
    # Run Ops 1-5 dedup BEFORE Op 7 sub-service folding so subset checks
    # compare cleaned, canonical rule sets.
    report = {}
    for name in sorted(services):
        svc = services[name]
        rules, op_counts, before = dedup_service(svc["rules"])
        svc["rules"] = rules
        report[name] = {
            "before_dedup": before,
            "after_dedup": len(rules),
            "ops": op_counts,
            "sources": sorted(svc["sources"]),
        }
    # Op 7: fold sub-services fully contained in their parent.
    folded = op_fold_sub_rules(services)
    for name in folded:
        report.pop(name, None)
    stats["folded_sub_services"] = folded

    files_written = 0
    built = 0
    built_services = []
    service_platforms = {}
    unchanged_services = 0
    any_service_changed = False
    stored_dates = (_load_service_dates(dates_file)
                    if dates_file else None)
    for name in sorted(services):
        if only and name not in only:
            continue
        svc = services[name]
        rules = svc["rules"]
        if not rules:
            continue
        upstream_date = (base_date if svc["sources"] == {"fork"}
                         else date)
        icon_url = (meta or {}).get(name.lower(), {}).get("icon_url")
        desc = service_desc(name, meta, rules)
        rendered = _render_service_files(
            name, rules, platforms, date, svc["sources"],
            upstream_date, icon_url, desc)
        if not rendered:
            continue
        built += 1
        built_services.append(name)
        service_platforms[name] = {
            rel.split(os.sep)[0] for rel in rendered
        }
        # Dates: the stored service-dates.json entry wins when the
        # content hash matches (the durable, history-accurate dates);
        # otherwise fall back to old_dir/date_dir comparison, and
        # finally to the build date for a genuinely changed service.
        svc_hash = _rules_hash(rules)
        stored = stored_dates.get(name) if stored_dates else None
        svc_upd, svc_ups = date, upstream_date
        if stored and stored.get("rules_hash") == svc_hash:
            svc_upd = stored.get("updated") or date
            svc_ups = stored.get("upstream") or upstream_date
            unchanged_services += 1
        elif date_dir and _rules_match_dir(date_dir, rendered):
            kept = _read_old_service_dates(date_dir, name, platforms)
            if kept and kept[0]:
                svc_upd, svc_ups = kept[0], kept[1] or upstream_date
            unchanged_services += 1
        elif old_dir and _rules_match_dir(old_dir, rendered):
            kept = _read_old_service_dates(old_dir, name, platforms)
            if kept and kept[0]:
                svc_upd, svc_ups = kept[0], kept[1] or upstream_date
            unchanged_services += 1
        else:
            any_service_changed = True
        if (svc_upd, svc_ups) != (date, upstream_date):
            rendered = _render_service_files(
                name, rules, platforms, svc_upd, svc["sources"],
                svc_ups, icon_url, desc)
        if stored_dates is not None:
            stored_dates[name] = {
                "updated": svc_upd,
                "upstream": svc_ups,
                "rules_hash": svc_hash,
            }
        for rel, lines in rendered.items():
            _write(os.path.join(out_dir, rel), lines)
            files_written += 1

    stats["unchanged_services"] = unchanged_services
    if stored_dates is not None:
        # Prune entries for services no longer built (a full build
        # only; a filtered --services run must not drop the rest).
        if only is None:
            for stale in set(stored_dates) - set(built_services):
                del stored_dates[stale]
        if dates_out:
            _save_service_dates(dates_out, stored_dates)
            print(f"service dates written: {dates_out} "
                  f"({len(stored_dates)} services)")
    files_written += _emit_rules_index(
        out_dir, platforms, built_services, date, meta,
        old_dir=old_dir, preserve_date=(not any_service_changed),
        service_platforms=service_platforms)
    files_written += _emit_state_json(out_dir, date, old_dir=old_dir)
    return built, files_written, report


def _default_date():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="SynlenceRule generator: rebuild a blackmatrix7-grade "
                    "ruleset from the fork base plus live update sources.")
    parser.add_argument("--base-dir", required=True,
                        help="Fork rule/ directory (SynlenceLab/ios_rule_script).")
    parser.add_argument("--skeleton-dir", default=None,
                        help="rulegen output dir (geosite/, geoip/).")
    parser.add_argument("--refine-dir", default=None,
                        help="Refinement sources dir (one subdir per source).")
    parser.add_argument("--source-dir", default=None,
                        help="Handmade source/ lists dir.")
    parser.add_argument("--out-dir", required=True,
                        help="Output Rules/ directory.")
    parser.add_argument("--old-dir", default=None,
                        help="Previous Rules/ directory; when given, unchanged "
                             "services keep their prior UPDATED/UPSTREAM dates "
                             "so no-op rebuilds produce zero git diff.")
    parser.add_argument("--date-dir", default=None,
                        help="Previous Rules/ directory known to carry "
                             "accurate dates (one-time recovery); a service "
                             "whose rules still match it takes its dates "
                             "from there instead of from --old-dir.")
    parser.add_argument("--dates-file", default=None,
                        help="Service dates JSON (tools/service-dates.json): "
                             "the durable UPDATED/UPSTREAM dates plus the "
                             "content hash; a service whose hash matches "
                             "keeps its stored dates.")
    parser.add_argument("--dates-out", default=None,
                        help="Write the refreshed service dates JSON here "
                             "(the workflow commits it).")
    parser.add_argument("--platforms", default=",".join(PLATFORMS),
                        help="Comma-separated platforms to emit.")
    parser.add_argument("--date", default=None,
                        help="UPDATED date (YYYY-MM-DD, default today UTC).")
    parser.add_argument("--base-date", default="2026-10-27",
                        help="Frozen fork snapshot date (YYYY-MM-DD); used "
                             "as UPSTREAM for base-only services.")
    parser.add_argument("--meta-file", default=None,
                        help="JSON metadata file: lowercase service name -> "
                             "{chinese_name, icon_url}; best-effort, a "
                             "missing file just omits names/icons.")
    parser.add_argument("--services", default=None,
                        help="Comma-separated services to build (default all).")
    parser.add_argument("--stats-only", action="store_true",
                        help="Load and merge, print stats, write nothing.")
    args = parser.parse_args(argv)

    stats = collections.Counter()
    stats["skipped"] = 0
    stats["skipped_regex"] = 0
    stats["skipped_include"] = 0
    stats["load_errors"] = 0
    services = {}
    load_base(services, args.base_dir, stats)
    load_skeleton(services, args.skeleton_dir, stats)
    load_refine(services, args.refine_dir, stats)
    load_source(services, args.source_dir, stats)

    platforms = [p.strip() for p in args.platforms.split(",") if p.strip()]
    unknown = [p for p in platforms if p not in PLATFORMS]
    if unknown:
        print(f"error: unknown platform(s): {', '.join(unknown)}",
              file=sys.stderr)
        return 2
    only = None
    if args.services:
        only = {s.strip() for s in args.services.split(",") if s.strip()}
    date = args.date or _default_date()

    print(f"services loaded: {len(services)}")
    print(f"rules loaded (unique per service, before dedup): "
          f"{sum(len(s['rules']) for s in services.values())}")
    total_skipped = (stats['skipped'] + stats['skipped_regex']
                     + stats['skipped_include'])
    print(f"skipped lines: {total_skipped} "
          f"(other: {stats['skipped']}, "
          f"regex: {stats['skipped_regex']}, "
          f"includes: {stats['skipped_include']}, "
          f"load errors: {stats['load_errors']})")
    if args.stats_only:
        for name in sorted(services):
            svc = services[name]
            print(f"  {name}: {len(svc['rules'])} rules "
                  f"from {', '.join(sorted(svc['sources']))}")
        return 0

    built, files_written, report = build(
        services, args.out_dir, platforms, date, stats, only,
        base_date=args.base_date, meta=load_meta(args.meta_file),
        old_dir=args.old_dir, date_dir=args.date_dir,
        dates_file=args.dates_file, dates_out=args.dates_out)
    print(f"services built: {built} "
          f"(unchanged preserved: {stats.get('unchanged_services', 0)})")
    print(f"files written: {files_written}")
    if stats.get("folded_sub_services"):
        print(f"sub-services folded (op 7): "
              f"{', '.join(stats['folded_sub_services'])}")
    total_before = sum(r["before_dedup"] for r in report.values())
    total_after = sum(r["after_dedup"] for r in report.values())
    print(f"rules before dedup ops 2-5: {total_before}")
    print(f"rules after dedup ops 2-5: {total_after} "
          f"(-{total_before - total_after})")
    op_totals = collections.Counter()
    for r in report.values():
        op_totals.update(r["ops"])
    for op, count in sorted(op_totals.items()):
        print(f"  {op}: {count}")
    for name in sorted(report):
        r = report[name]
        print(f"  {name}: {r['before_dedup']} -> {r['after_dedup']} "
              f"({', '.join(r['sources'])})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
