#!/usr/bin/env python3
"""SynlenceRule generator -- post-processing layer for rebuilding a
blackmatrix7-grade ruleset from live upstream sources.

Pipeline (follows blackmatrix7's method, with live inputs):

    base (user's fork SynlenceLab/ios_rule_script, rule/ dir)
      + skeleton (ddranic rulegen output: geosite/<platform>/*.list,
                  geoip/<platform>/*.list -- flat per-category lists)
      + refinement sources (ACL4SSR, Loyalsoldier, SukkaW, QuixoticHeart,
                  anti-AD, gfwlist -- per-service lists)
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
    Rules/Clash/<Service>/<Service>.list
    Rules/Clash/<Service>/<Service>.yaml           (classical, resolve)
    Rules/Clash/<Service>/<Service>_No_Resolve.yaml
    Rules/Clash/<Service>/<Service>_Domain.yaml    (domain behaviour)
    Rules/Clash/<Service>/<Service>_Domain.txt     (bare domains)
    Rules/Stash/<Service>/<Service>.yaml           (classical + USER-AGENT)
    Rules/SingBox/<Service>/<Service>.json         (sing-box rule-set v5)
    Rules/Egern/<Service>/<Service>.yaml           (egern rule-set YAML)
    Rules/state.json                               (integrity manifest)

Conventions verified against blackmatrix7's files (2026-12-01):
- Default .list files carry `,no-resolve` on IP-CIDR/IP-CIDR6/IP-ASN lines;
  the `_Resolve` variant omits it. Clash is the opposite: the default
  `.yaml` omits no-resolve and `_No_Resolve.yaml` adds it.
- .list files write IPv6 CIDRs as `IP-CIDR` (no IP-CIDR6 type);
  Surge/Loon/Clash/QX split IP-CIDR and IP-CIDR6.
- Surge merges multiple IP-ASN into one trailing
  `OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve),...)` line.
- PROCESS-NAME appears only in Surge and Clash output.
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
    # Sing-box rule-set v5 JSON: only the fields below are emitted
    # (DOMAIN-WILDCARD, URL-REGEX and IP-ASN are dropped, matching
    # MultiClientProxyCore's emitter).
    "SingBox": ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"],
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
                "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"},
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
    "Advertising",
    "AdvertisingLite",
    "AdvertisingMiTV",
    "AdvertisingTest",
    "BlockHttpDNS",
    "EasyPrivacy",
    "Hijacking",
    "MIUIPrivacy",
    "Privacy",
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
    # both LM-Firefly services). DmcaSensitive is download-tool
    # PROCESS-NAME rules (Xunlei, uTorrent, qBittorrent, aria2c, ...)
    # plus Xunlei domains (1,118 lines); VideoCrack is video-parsing
    # / paywall-bypass site domains (72 lines). Neither fits the
    # rule set; the LM-Firefly source stays connected for its other
    # 12 new services.
    "DmcaSensitive",
    "VideoCrack",
})

# Composite services (2026-12-01, user decision: rebuild the >=90%
# fork-only services from live sources, accepting the bloat where a
# component is a much larger parent service). A composite target's
# fork snapshot is skipped; its rules are the union of the listed
# component services' rules (each component is itself a live service
# built from the same inputs). Component names are the generator's
# normalized service names. "CN" is the geoip service (IP rules
# only) and supplies the IP part for ChinaMax / ChinaMaxNoMedia.
SERVICE_COMPOSITES = {
    "AppleFirmware": ["Apple"],
    "AppleHardware": ["Apple"],
    "BardAI": ["Gemini"],
    "BiliBiliIntl": ["Bilibilihmt"],
    "Bootcss": ["Bootcdn"],
    "CEB": ["Everbright"],
    "CHT": ["Hinet", "Litv"],
    "ChinaMax": ["China", "CN"],
    "ChinaMaxNoIP": ["China"],
    "ChinaMaxNoMedia": ["China", "CN"],
    "ChinaTest": ["China"],
    "ChunYou": ["4399"],
    "Cryptocurrency": ["Crypto"],
    "DiLianWangLuo": ["Dwion"],
    "Game": ["CategoryGames"],
    "GaoDe": ["Amap"],
    "HBOAsia": ["HboGoHkg"],
    "HBOUSA": ["Hbo"],
    "HKOpenTV": ["Cabletv"],
    "HuluUSA": ["Hulu"],
    "JiGuangTuiSong": ["Jiguang"],
    "JingDong": ["Jd"],
    "Lan": ["Private"],
    "MOMOShop": ["Momo"],
    "ParamountPlus": ["Cbs"],
    "ShiJiChaoXing": ["Chaoxing"],
    "UBI": ["Ubisoft"],
    "USMedia": ["Hulu", "Cbs", "Disney"],
    "VOA": ["Voanews"],
    "VipShop": ["Vip"],
    "WenJuanXing": ["Wjx"],
    "XieCheng": ["Ctrip"],
    "XingKongWuXian": ["Xingkongwuxianmedia"],
    "YiChe": ["Bitauto"],
    "ZhongGuoShiHua": ["Sinopec"],
    "iQIYIIntl": ["Iqiyi", "Iqiyihmt"],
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


def apply_differences(services, stats):
    """Replace each difference target's rules with its parent
    service's rules minus its exclusion services' rules (the
    target's own fork snapshot is dropped). A missing parent keeps
    the target's fork snapshot; a missing exclusion service is
    skipped with a warning. The subtraction is suffix-aware: a
    DOMAIN-SUFFIX exclusion also removes any parent rule whose
    domain falls under that suffix (child suffixes, exact domains,
    wildcards). Without this, removing a parent suffix (e.g.
    youku.com) leaves its child suffixes (e.g.
    statis.api.3g.youku.com) in the result, which the fork's
    ChinaNoMedia does not contain."""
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
        # Exact set subtraction, then suffix-aware subtraction.
        rules -= exclusion_rules
        suffixes = {r.value for r in exclusion_rules
                    if r.rtype == "DOMAIN-SUFFIX"}
        if suffixes:
            rules -= _rules_covered_by_suffixes(rules, suffixes)
        services[target]["rules"] = rules
        services[target]["sources"] = sources
        applied.append(target)
    stats["difference_services"] = applied
    return applied

SERVICE_ALIASES = {
    "cn": "China",
    "gfw": "GFW",
    "proxy": "Proxy",
    "private": "Private",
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
    "in": "India",
    "br": "Brazil",
    "au": "Australia",
    "ca": "Canada",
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
}

# GeoIP country-code files become their own services (uppercase code),
# separate from the domain-based service of the same country
# (e.g. "CN" is the IP list; "China" is the domain list).
GEOIP_SERVICE_PREFIX = ""

# Country codes excluded from the GeoIP load. Each code collides
# (case-insensitively) with a domain service of the same name, and
# the case-insensitive merge in _add_rules would fold the country's
# IP ranges into that service's rule set:
#   AI - Anguilla IPs into the AI-services service
#   HM - Heard Island IPs into H&M (hm.com)
#   SB - Solomon Islands IPs into the .sb-domain service (dns.sb, ip.sb)
#   ST - Sao Tome and Principe IPs into STMicroelectronics (st.com)
# These are small countries whose ranges are not needed for routing,
# so the codes are skipped instead of renaming the services.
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


def make_rule(rtype, value):
    """Build a Rule, normalising the value. Returns None if invalid."""
    if value is None:
        return None
    value = str(value).strip()
    if not value:
        return None
    if rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                 "DOMAIN-WILDCARD"):
        value = _norm_domain(value)
        if not value or " " in value:
            return None
        # A wildcard keeps its leading "*." for the value; the domain part
        # is normalised the same way.
        if rtype == "DOMAIN-WILDCARD" and not value.startswith("*."):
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
        digits = re.sub(r"\D", "", value)
        if not digits:
            return None
        return Rule("IP-ASN", digits)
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
    parts = re.split(r"[-_\s]+", key)
    out = "".join(
        WORD_FIXES.get(p, p[:1].upper() + p[1:]) for p in parts if p)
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

# A QuantumultX trailing policy name is a bare word (the service name).
_POLICY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9 _\-]*$")


def _split_list_line(line):
    """Split a `TYPE,value[,no-resolve]` line. Returns (type, value).
    The value is everything after the first comma, so commas inside a
    URL-REGEX pattern (or a USER-AGENT string) are preserved. A trailing
    `,no-resolve` is stripped for IP rule types only."""
    if "," not in line:
        return None, None
    rtype, value = line.split(",", 1)
    rtype = rtype.strip().upper()
    value = value.strip()
    if rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
        # Strip a trailing ",no-resolve". Loon-style files write it
        # with a space after the comma (", no-resolve").
        low = value.lower()
        if low.endswith(",no-resolve"):
            value = value[:-len(",no-resolve")].rstrip()
        elif low.endswith(", no-resolve"):
            value = value[:-len(", no-resolve")].rstrip()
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
        if line.upper().startswith("OR,("):
            # Surge merged ASN line: OR,((IP-ASN,1,...),(IP-ASN,2,...))
            for asn in re.findall(r"IP-ASN,(\d+)", line):
                rule = make_rule("IP-ASN", asn)
                if rule:
                    rules.add(rule)
            continue
        if line.upper().startswith(("OR(", "AND(", "FINAL")):
            stats["skipped"] += 1
            continue
        rtype, value = _split_list_line(line)
        if rtype is None:
            # A bare domain line (DOMAIN-SET style) is a suffix.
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
    trailing policy name (e.g. `HOST-SUFFIX,example.com,Telegram`).
    The value is the middle field(s): a URL-REGEX pattern may contain
    commas, so the trailing policy (a bare word) is stripped and the
    remaining middle fields are rejoined."""
    rules = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            stats["skipped"] += 1
            continue
        qtype = parts[0].upper()
        if qtype not in QX_TYPE_MAP:
            stats["skipped"] += 1
            continue
        if len(parts) >= 3 and _POLICY_RE.match(parts[-1]):
            value = ",".join(parts[1:-1])
        else:
            value = ",".join(parts[1:])
        rtype = QX_TYPE_MAP[qtype]
        rule = make_rule(rtype, value)
        if rule:
            rules.add(rule)
        else:
            stats["skipped"] += 1
    return rules


def parse_clash_yaml_text(text, source, stats):
    """Parse a Clash yaml payload. Two behaviours:
    - classical: `  - DOMAIN,example.com` rule lines;
    - domain: `  - 'example.com'` / `  - '+.example.com'` bare domains.
    Behaviour is detected per file: if any payload line contains a comma
    and a known type, it is classical; otherwise it is domain."""
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line == "payload:":
            continue
        if line.startswith("- "):
            lines.append(line[2:].strip().strip("'\""))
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
            # '+.example.com' -> DOMAIN-SUFFIX.
            value = ln.strip().strip("'\"")
            if value.startswith("+."):
                rule = make_rule("DOMAIN-SUFFIX", value[2:])
            elif value.startswith("."):
                rule = make_rule("DOMAIN-SUFFIX", value[1:])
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
                # Includes are resolved by the caller when the target
                # file is present; here they are only recorded.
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
    `||domain` -> suffix, `|http://domain` -> suffix, plain domain ->
    suffix, `@@` exceptions and `/regex/` lines are skipped."""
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
            value = line[2:].split("/")[0].split("^")[0]
            rule = make_rule("DOMAIN-SUFFIX", value)
        elif line.startswith("|"):
            value = re.sub(r"^https?://", "", line[1:]).split("/")[0]
            rule = make_rule("DOMAIN-SUFFIX", value)
        elif re.match(r"^[A-Za-z0-9][A-Za-z0-9.\-]*$", line):
            rule = make_rule("DOMAIN-SUFFIX", line)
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
    SukkaW .conf). Lines are bare domains (`.example.com` or
    `example.com`, both treated as suffix per Surge DOMAIN-SET semantics)
    or `TYPE,value` rule lines."""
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
                continue
            if rtype in ("URL-REGEX", "DOMAIN-REGEX"):
                stats["skipped_regex"] += 1
                continue
        # Bare domain: leading dot or not, both are suffix matches.
        value = line.lstrip(".")
        rule = make_rule("DOMAIN-SUFFIX", value)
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
    content sample."""
    name = os.path.basename(path).lower()
    head = "\n".join(
        ln for ln in text.splitlines()[:20]
        if ln.strip() and not ln.strip().startswith("#")
    )
    if name.startswith("gfwlist") or "[autoproxy" in text[:200].lower():
        return "gfwlist"
    if "_ip" in name:
        # blackmatrix7's <Service>_IP.txt / <Service>_IP.yaml: bare CIDRs.
        return "ip"
    if name.endswith((".yaml", ".yml")):
        return "clash_yaml"
    if "||" in head and "^" in head:
        return "filter_list"
    if re.search(r"^HOST(-SUFFIX|-KEYWORD|-WILDCARD)?,", head, re.M):
        return "qx"
    if re.search(r"^(full|domain|keyword|regexp|include):", head, re.M):
        return "dlc"
    if name.endswith((".txt", ".conf")) and re.search(
            r"^(\.|[A-Za-z0-9])", head, re.M):
        # Loyalsoldier / SukkaW domain-set files.
        if "," in head and re.search(
                r"^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR)", head, re.M):
            return "list"
        return "domainset"
    if "_domain" in name and not re.search(
            r"^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR)", head, re.M):
        return "bare_domain"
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


def parse_file(path, source, stats):
    """Parse one file, auto-detecting its format."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    fmt = sniff_format(path, text)
    return _PARSERS[fmt](text, source, stats), fmt


# ---------------------------------------------------------------------------
# blackmatrix7's 7 dedup/merge operations.
# Op 1 (remove duplicates) is inherent: rules live in sets.
# Op 6 (merge IP-ASN into one Surge OR line) happens at emit time.
# Op 7 (fold sub-rules) runs over the whole service map, not per service.
# ---------------------------------------------------------------------------


def _parent_suffixes(domain):
    """All parent suffixes of a domain: 'a.b.c' -> ['b.c', 'c']."""
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(1, len(labels))]


def op_drop_domain_covered_by_suffix(rules):
    """Op 2: drop a DOMAIN if a DOMAIN-SUFFIX covers it."""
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


def _header_counts(rules, platform):
    """Per-type counts for a file header, alphabetical by the platform's
    type names. .list merges IP-CIDR6 into the IP-CIDR count."""
    counts = collections.Counter()
    for rule in rules:
        if platform == "Shadowrocket" and rule.rtype == "IP-CIDR6":
            counts["IP-CIDR"] += 1
        elif platform == "QuantumultX":
            counts[QX_TYPE_NAMES[rule.rtype]] += 1
        else:
            counts[rule.rtype] += 1
    if platform == "Surge":
        asns = [r for r in rules if r.rtype == "IP-ASN"]
        if len(asns) > 1:
            counts["OR"] += 1
    return counts


def _header(service, rules, sources, date, platform, upstream_date=None,
            icon_url=None):
    """blackmatrix7-style header comment block.
    UPDATED is the generation date; UPSTREAM is the date the upstream
    data for this service is current as of (the frozen fork snapshot
    date for base-only services, the generation date when a live
    source contributed). ICON is the service icon URL (from MagicRule
    metadata) when one is known, so a proxy client can display the
    service icon for the rule file."""
    counts = _header_counts(rules, platform)
    lines = [
        f"# NAME: {service}",
        f"# AUTHOR: {AUTHOR}",
        f"# REPO: {REPO}",
    ]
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
              upstream_date=None, icon_url=None):
    """Emit a .list file for Shadowrocket, Surge, Loon or Clash.
    `resolve=False` is the default (IP lines carry ,no-resolve)."""
    supported = PLATFORM_TYPES[platform]
    usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER[platform]
    lines = _header(service, usable, sources, date, platform, upstream_date,
                    icon_url)
    asns = sorted(
        (r for r in usable if r.rtype == "IP-ASN"),
        key=lambda r: int(r.value))
    for rule in sort_rules(usable, order):
        lines.append(_list_line(rule, platform, resolve))
    if platform == "Surge" and len(asns) > 1:
        inner = ",".join(
            f"(IP-ASN,{a.value}{_ip_suffix(resolve)})" for a in asns)
        lines.append(f"OR,({inner})")
    return lines


def emit_qx(rules, service, date, sources, upstream_date=None,
            icon_url=None):
    """Emit a QuantumultX .list file: HOST/HOST-SUFFIX/... lines with the
    service name appended as the policy. No no-resolve, no PROCESS-NAME."""
    supported = PLATFORM_TYPES["QuantumultX"]
    usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER["QuantumultX"]
    lines = _header(service, usable, sources, date, "QuantumultX",
                    upstream_date, icon_url)
    for rule in sort_rules(usable, order):
        qtype = QX_TYPE_NAMES[rule.rtype]
        lines.append(f"{qtype},{rule.value},{service}")
    return lines


def emit_clash_yaml(rules, service, resolve, date, sources, behaviour,
                    upstream_date=None, icon_url=None):
    """Emit a Clash yaml payload.
    behaviour 'classical': all rules as `  - TYPE,value` lines.
    behaviour 'domain': only DOMAIN / DOMAIN-SUFFIX as bare domains."""
    if behaviour == "domain":
        usable = {r for r in rules
                  if r.rtype in ("DOMAIN", "DOMAIN-SUFFIX")}
        lines = _header(service, rules, sources, date, "Clash",
                        upstream_date, icon_url)
        lines.append("payload:")
        for rule in sort_rules(usable, PLATFORM_ORDER["Clash"]):
            if rule.rtype == "DOMAIN":
                lines.append(f"  - '{rule.value}'")
            else:
                lines.append(f"  - '+.{rule.value}'")
        return lines
    supported = PLATFORM_TYPES["Clash"]
    usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER["Clash"]
    lines = _header(service, usable, sources, date, "Clash", upstream_date,
                    icon_url)
    lines.append("payload:")
    for rule in sort_rules(usable, order):
        if rule.rtype == "DOMAIN-WILDCARD":
            # Clash has no wildcard type; `*.domain` is a suffix.
            lines.append(f"  - DOMAIN-SUFFIX,{rule.value[2:]}")
            continue
        if rule.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            lines.append(
                f"  - {rule.rtype},{rule.value}{_ip_suffix(resolve)}")
            continue
        lines.append(f"  - {rule.rtype},{rule.value}")
    return lines


def emit_clash_domain_txt(rules, service):
    """Bare-domain text file for Clash DOMAIN-SET use."""
    usable = sorted(
        {r.value for r in rules if r.rtype == "DOMAIN-SUFFIX"}
        | {r.value for r in rules if r.rtype == "DOMAIN"})
    return list(usable)


def emit_stash(rules, service, resolve, date, sources,
               upstream_date=None, icon_url=None):
    """Emit a Stash yaml payload. Identical to Clash classical, except
    USER-AGENT rules are kept (MultiClientProxyCore emits Clash without
    USER-AGENT and Stash with it)."""
    supported = PLATFORM_TYPES["Stash"]
    usable = {r for r in rules if r.rtype in supported}
    order = PLATFORM_ORDER["Stash"]
    lines = _header(service, usable, sources, date, "Stash", upstream_date,
                    icon_url)
    lines.append("payload:")
    for rule in sort_rules(usable, order):
        if rule.rtype == "DOMAIN-WILDCARD":
            # Stash, like Clash, has no wildcard type; `*.domain` is a
            # suffix.
            lines.append(f"  - DOMAIN-SUFFIX,{rule.value[2:]}")
            continue
        if rule.rtype in ("IP-CIDR", "IP-CIDR6", "IP-ASN"):
            lines.append(
                f"  - {rule.rtype},{rule.value}{_ip_suffix(resolve)}")
            continue
        lines.append(f"  - {rule.rtype},{rule.value}")
    return lines


def emit_singbox_json(rules, service):
    """Emit a sing-box rule-set JSON (version 5, source format).
    Mirrors MultiClientProxyCore's emitter: DOMAIN-WILDCARD, URL-REGEX
    and IP-ASN are dropped (not expressible in a sing-box rule set);
    IP-CIDR and IP-CIDR6 merge into one sorted `ip_cidr` array."""
    supported = PLATFORM_TYPES["SingBox"]
    usable = {r for r in rules if r.rtype in supported}
    rule = {}
    for rtype, key in (("DOMAIN", "domain"),
                       ("DOMAIN-SUFFIX", "domain_suffix"),
                       ("DOMAIN-KEYWORD", "domain_keyword")):
        vals = sorted({r.value for r in usable if r.rtype == rtype})
        if vals:
            rule[key] = vals
    ips = sorted({r.value for r in usable
                  if r.rtype in ("IP-CIDR", "IP-CIDR6")})
    if ips:
        rule["ip_cidr"] = ips
    procs = sorted({r.value for r in usable if r.rtype == "PROCESS-NAME"})
    if procs:
        rule["process_name"] = procs
    text = json.dumps({"version": 5, "rules": [rule]}, indent=2,
                      ensure_ascii=False)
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
    colons, regexes and wildcards)."""
    if (set_name in ("ip_cidr6_set", "url_regex_set")
            or "*" in value):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


def emit_egern(rules, service, date, sources,
               upstream_date=None, icon_url=None):
    """Emit an Egern rule-set YAML. Mirrors MultiClientProxyCore's
    emitter; PROCESS-NAME is dropped (not supported by Egern rule
    sets). `no_resolve: true` is written when the service has IP
    rules."""
    supported = PLATFORM_TYPES["Egern"]
    usable = {r for r in rules if r.rtype in supported}
    lines = _header(service, usable, sources, date, "Egern", upstream_date,
                    icon_url)
    if any(r.rtype in ("IP-CIDR", "IP-CIDR6") for r in usable):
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
            for fpath in typed:
                try:
                    rules, _fmt = parse_file(fpath, "fork", stats)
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
            if service in GEOIP_EXCLUDE_CODES:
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
    label is the immediate parent directory name."""
    if not refine_dir or not os.path.isdir(refine_dir):
        return
    for root, _dirs, files in os.walk(refine_dir):
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            service = service_from_filename(fname)
            if not service:
                continue
            source = os.path.basename(root)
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


def _emit_state_json(out_dir, date):
    """Write state.json: an integrity manifest of every file this build
    wrote (path, size, SHA-256), borrowing MultiClientProxyCore's
    state.json idea so a downloaded file can be checked against the
    build that produced it. The manifest itself is not listed.
    Returns the number of files written (1)."""
    entries = []
    for root, _dirs, files in os.walk(out_dir):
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
    state = {
        "version": 1,
        "generated_at": date,
        "files": entries,
    }
    with open(os.path.join(out_dir, "state.json"), "w",
              encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return 1


def _emit_rules_index(out_dir, platforms, entries, date, meta=None):
    """Write the service index. GitHub truncates the rendered view of a
    single very large Markdown file (the 2,137-service table is about
    600 KB with relative links, and far larger with Raw URLs), so the
    index is split by first letter: Rules/README.md is a hub that
    links to one Rules/index-<letter>.md file per letter, each small
    enough to render completely. Each letter file is the same
    four-column table (icon, service, Chinese name, rule files): the
    five platform links share one cell, so the table fits the display
    width without a horizontal scrollbar. A separate column per
    platform made the table wider than the viewport, and GitHub puts
    the horizontal scrollbar at the very bottom of the table, hiding
    the right-hand columns. Links are full Raw URLs
    (raw.githubusercontent.com), not relative paths, so a link can be
    copied straight into a proxy client as a rule-set subscription.
    `meta` maps lowercase service name -> {"chinese_name", "icon_url"}
    (from MagicRule's index); services without metadata get empty
    icon / Chinese-name cells."""
    primary = {
        "Shadowrocket": ("Shadowrocket", lambda n: f"Shadowrocket/{n}/{n}.list"),
        "Surge": ("Surge", lambda n: f"Surge/{n}/{n}.list"),
        "Loon": ("Loon", lambda n: f"Loon/{n}/{n}.list"),
        "QuantumultX": ("QX", lambda n: f"QuantumultX/{n}/{n}.list"),
        "Clash": ("Clash", lambda n: f"Clash/{n}/{n}.yaml"),
        "Stash": ("Stash", lambda n: f"Stash/{n}/{n}.yaml"),
        "SingBox": ("SingBox", lambda n: f"SingBox/{n}/{n}.json"),
        "Egern": ("Egern", lambda n: f"Egern/{n}/{n}.yaml"),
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
            links = []
            for platform in platforms:
                label, path_fn = primary[platform]
                links.append(f"[{label}]({RAW_BASE}{path_fn(name)})")
            rows.append("| " + " | ".join([icon_cell, name, cn,
                                           " ".join(links)]) + " |")
        return rows

    grouped = {}
    for name in entries:
        grouped.setdefault(letter_of(name), []).append(name)
    letters = sorted(grouped)
    hub = [
        "# 规则集索引",
        "",
        f"共 {len(entries)} 个服务，更新于 {date}。各平台目录在 GitHub 网页上"
        "只显示前 1,000 条，索引按首字母分表，链接为 Raw 地址，复制后可直接"
        "粘贴到代理软件中订阅对应平台的规则文件。",
        "",
    ]
    for letter in letters:
        count = len(grouped[letter])
        label = "0-9" if letter == "0" else letter
        hub.append(f"- [{label}](index-{letter}.md)（{count} 个服务）")
    hub.append("")
    _write(os.path.join(out_dir, "README.md"), hub)
    for idx, letter in enumerate(letters):
        names = grouped[letter]
        label = "0-9" if letter == "0" else letter
        lines = [
            f"# 规则集索引 · {label}",
            "",
            f"共 {len(names)} 个服务，更新于 {date}。链接为 Raw 地址，复制后"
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
        _write(os.path.join(out_dir, f"index-{letter}.md"), lines)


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


def build(services, out_dir, platforms, date, stats, only=None,
          base_date=None, meta=None):
    """Dedup, fold sub-rules and emit every service for every platform.
    Returns (services_built, files_written, per_service_report).
    `base_date` is the frozen fork snapshot date; a service whose rules
    come only from the fork gets UPSTREAM=base_date, otherwise
    UPSTREAM=date (a live source contributed)."""
    # Drop excluded services (ad-blocking) before anything else, so
    # they are neither emitted nor listed in the index, and do not
    # take part in sub-service folding.
    for name in list(services):
        if name in EXCLUDED_SERVICES:
            del services[name]
    stats["excluded_services"] = sorted(EXCLUDED_SERVICES)
    # Composite services: replace each target's fork snapshot with
    # the union of its live component services' rules.
    apply_composites(services, stats)
    # Difference services: replace each target's fork snapshot with
    # its parent service's rules minus its exclusion services' rules.
    apply_differences(services, stats)
    # Op 7: fold sub-services fully contained in their parent.
    folded = op_fold_sub_rules(services)
    stats["folded_sub_services"] = folded
    report = {}
    files_written = 0
    built = 0
    built_services = []
    for name in sorted(services):
        if only and name not in only:
            continue
        svc = services[name]
        rules, op_counts, before = dedup_service(svc["rules"])
        svc["rules"] = rules
        report[name] = {
            "before_dedup": before,
            "after_dedup": len(rules),
            "ops": op_counts,
            "sources": sorted(svc["sources"]),
        }
        if not rules:
            continue
        built += 1
        built_services.append(name)
        upstream_date = (base_date if svc["sources"] == {"fork"}
                         else date)
        icon_url = (meta or {}).get(name.lower(), {}).get("icon_url")
        for platform in platforms:
            pdir = os.path.join(out_dir, platform, name)
            if platform in ("Shadowrocket", "Surge", "Loon"):
                _write(os.path.join(pdir, f"{name}.list"),
                       emit_list(rules, name, platform, False, date,
                                 svc["sources"], upstream_date, icon_url))
                files_written += 1
                _write(os.path.join(pdir, f"{name}_Resolve.list"),
                       emit_list(rules, name, platform, True, date,
                                 svc["sources"], upstream_date, icon_url))
                files_written += 1
            elif platform == "QuantumultX":
                _write(os.path.join(pdir, f"{name}.list"),
                       emit_qx(rules, name, date, svc["sources"],
                               upstream_date, icon_url))
                files_written += 1
            elif platform == "Clash":
                _write(os.path.join(pdir, f"{name}.list"),
                       emit_list(rules, name, "Clash", False, date,
                                 svc["sources"], upstream_date, icon_url))
                files_written += 1
                _write(os.path.join(pdir, f"{name}.yaml"),
                       emit_clash_yaml(rules, name, True, date,
                                       svc["sources"], "classical",
                                       upstream_date, icon_url))
                files_written += 1
                _write(os.path.join(pdir, f"{name}_No_Resolve.yaml"),
                       emit_clash_yaml(rules, name, False, date,
                                       svc["sources"], "classical",
                                       upstream_date, icon_url))
                files_written += 1
                _write(os.path.join(pdir, f"{name}_Domain.yaml"),
                       emit_clash_yaml(rules, name, True, date,
                                       svc["sources"], "domain",
                                       upstream_date, icon_url))
                files_written += 1
                _write(os.path.join(pdir, f"{name}_Domain.txt"),
                       emit_clash_domain_txt(rules, name))
                files_written += 1
            elif platform == "Stash":
                _write(os.path.join(pdir, f"{name}.yaml"),
                       emit_stash(rules, name, True, date,
                                  svc["sources"], upstream_date, icon_url))
                files_written += 1
            elif platform == "SingBox":
                _write(os.path.join(pdir, f"{name}.json"),
                       emit_singbox_json(rules, name))
                files_written += 1
            elif platform == "Egern":
                _write(os.path.join(pdir, f"{name}.yaml"),
                       emit_egern(rules, name, date,
                                  svc["sources"], upstream_date, icon_url))
                files_written += 1
    _emit_rules_index(out_dir, platforms, built_services, date, meta)
    files_written += 1
    files_written += _emit_state_json(out_dir, date)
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
        base_date=args.base_date, meta=load_meta(args.meta_file))
    print(f"services built: {built}")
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
