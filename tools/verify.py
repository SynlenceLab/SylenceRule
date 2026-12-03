#!/usr/bin/env python3
"""SynlenceRule cross-verification: check the rebuilt ruleset against
the live upstreams (NOT the fork base -- the fork is frozen and serves
only as the foundation files, so it is never a verification reference).

Three checks, run after the generator and before Rules/ is replaced:
  1. Live upstream coverage: for each live source (skeleton/DLC+geoip,
     each refine source, handmade source/), sample its rules and verify
     they are covered in the new output (exact match, or subsumed by a
     broader suffix, which is what the generator's dedup legitimately
     does). Fails when a source's coverage is under the threshold.
  2. Regression vs the previous build: a service that disappears, or
     whose rule count drops by more than the drop threshold, fails.
  3. Canary domains: a fixed list of (service, domain) pairs that must
     be present in the new output.

Any failure exits non-zero, so the workflow stops before rsync/commit
and nothing is pushed. The failure output is the warning.
"""

import argparse
import collections
import importlib.util
import ipaddress
import json
import os
import re
import sys
from urllib.parse import unquote as _url_unquote

# ---------------------------------------------------------------------------
# Load the generator module (same directory) to reuse its parser and
# loaders, so verification speaks the exact same rule model as the build.
# ---------------------------------------------------------------------------

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "synlence_generator", os.path.join(_HERE, "generator.py"))
gen = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gen)

COVERAGE_THRESHOLD = 0.90   # per-source sampled coverage must reach this
DROP_THRESHOLD = 0.50       # a service losing more than this fails
SERVICE_DROP_THRESHOLD = 0.05  # total services dropping more fails
GROWTH_THRESHOLD = 0.15    # a core service growing more than this fails

# One-time exemption for the intentional SukkaW removal (2026-12-03,
# accepted loss of 10,214 rules): the four services whose rules were
# mostly SukkaW-only. Fires only on the rebuild where the old build
# still lists sukkaw and the new one does not; any later drop in these
# services fails normally.
SUKKAW_REMOVAL_EXEMPT_SERVICES = frozenset({
    "CDN", "Download", "Speedtest", "Gamedownload",
})
CORE_SERVICES = frozenset({
    "China", "Apple", "Google", "Microsoft", "Telegram", "OpenAI",
    "Netflix", "YouTube", "Spotify", "GitHub",
})
SAMPLE_PER_SOURCE = 300     # per-service sample floor, scaled by size
SAMPLE_MAX = 3000           # per-service sample cap

# Core refine sources that must never silently drop out; empty or
# missing fails Check 1. Best-effort sources (lmfirefly, fmz200) emit
# a prominent ::warning:: when empty (AI still stays complete via
# the DLC AI categories + per-vendor DLC services + source/AI.list).
REQUIRED_REFINE_SOURCES = frozenset({
    "acl4ssr",
    "loyalsoldier",
    "quixoticheart",
    "gfwlist",
})

# (service, domain) pairs that must be present in the new output.
CANARIES = [
    ("AI", "openai.com"),
    ("AI", "chatgpt.com"),
    ("AI", "anthropic.com"),
    ("AI", "claude.ai"),
    ("AI", "gemini.google.com"),
    ("AI", "x.ai"),
    ("AI", "grok.com"),
    ("AI", "perplexity.ai"),
    ("AI", "cursor.com"),
    ("Telegram", "telegram.org"),
    ("Telegram", "t.me"),
    ("Google", "google.com"),
    ("Google", "youtube.com"),
    ("Google", "googlevideo.com"),
    ("YouTube", "youtube.com"),
    ("Netflix", "netflix.com"),
    ("GitHub", "github.com"),
    ("Apple", "apple.com"),
    ("AppleFirmware", "mesu.apple.com"),
    ("iQIYIIntl", "iq.com"),
    ("OpenAI", "openai.com"),
    ("Microsoft", "microsoft.com"),
    ("Twitter", "twitter.com"),
    ("Cloudflare", "cloudflare.com"),
    ("Amazon", "amazon.com"),
    ("Facebook", "facebook.com"),
    ("Instagram", "instagram.com"),
    ("Spotify", "spotify.com"),
    ("Steam", "steampowered.com"),
    ("PayPal", "paypal.com"),
    ("China", "baidu.com"),
    ("ChinaMax", "baidu.com"),
    ("GFW", "google.com"),
]


# ---------------------------------------------------------------------------
# Output reading
# ---------------------------------------------------------------------------

def read_output_rules(new_dir, service, platform="Shadowrocket"):
    """Parse a service's new <platform> .list into a per-service
    index: the (rtype, value) set, the DOMAIN-SUFFIX value set, and the
    IP network lists (for containment checks). IP-CIDR6 is written as
    IP-CIDR in .list files, so both spellings are kept for lookup.
    Returns None when the file is missing (service absent)."""
    path = os.path.join(new_dir, platform, service,
                        f"{service}.list")
    if not os.path.isfile(path):
        return None
    stats = collections.Counter()
    rules, _fmt = gen.parse_file(path, "output", stats)
    rules_set = set()
    suffixes = set()
    ip_index = {4: [], 6: []}
    for r in rules:
        rules_set.add((r.rtype, r.value))
        if r.rtype == "DOMAIN-SUFFIX":
            suffixes.add(r.value)
        if r.rtype == "IP-CIDR6":
            rules_set.add(("IP-CIDR", r.value))
        if r.rtype in ("IP-CIDR", "IP-CIDR6"):
            try:
                net = ipaddress.ip_network(r.value, strict=False)
            except ValueError:
                continue
            ip_index[net.version].append(net)
    return {"rules": rules_set, "suffixes": suffixes, "ip": ip_index}


def rule_covered(rule, out):
    """Whether one source rule is covered in the built output, using
    the generator's own dedup semantics (op2-op5): a DOMAIN subsumed
    by a suffix or a parent suffix; a DOMAIN-SUFFIX merged into a
    parent suffix; a DOMAIN-KEYWORD dropped only when it equals a
    suffix; an IP-CIDR(6) merged into a broader supernet."""
    if out is None:
        return False
    rules = out["rules"]
    if (rule.rtype, rule.value) in rules:
        return True
    if rule.rtype == "IP-CIDR6" and ("IP-CIDR", rule.value) in rules:
        return True
    if rule.rtype in ("IP-CIDR", "IP-CIDR6"):
        try:
            net = ipaddress.ip_network(rule.value, strict=False)
        except ValueError:
            return False
        for supernet in out["ip"].get(net.version, []):
            if net.subnet_of(supernet):
                return True
        return False
    suffixes = out["suffixes"]
    if rule.rtype == "DOMAIN":
        if rule.value in suffixes:
            return True
        return any(p in suffixes
                   for p in gen._parent_suffixes(rule.value))
    if rule.rtype == "DOMAIN-KEYWORD":
        return rule.value in suffixes
    if rule.rtype == "DOMAIN-SUFFIX":
        return any(p in suffixes
                   for p in gen._parent_suffixes(rule.value))
    if (rule.rtype == "DOMAIN-WILDCARD"
            and rule.value.startswith("*.")
            and "*" not in rule.value[2:]
            and "?" not in rule.value[2:]):
        dom = rule.value[2:]
        return dom in suffixes or any(
            p in suffixes for p in gen._parent_suffixes(dom))
    return False


def all_output_services(base_dir):
    """Return sorted union of service directory names across all platforms."""
    found = set()
    if not base_dir or not os.path.isdir(base_dir):
        return []
    for plat in gen.PLATFORMS:
        pdir = os.path.join(base_dir, plat)
        if os.path.isdir(pdir):
            found.update(
                d for d in os.listdir(pdir)
                if os.path.isdir(os.path.join(pdir, d))
            )
    return sorted(found)


def read_output_total(new_dir, service):
    """TOTAL from a service's primary header (Shadowrocket first, falling
    back to Surge / Stash / Clash for desktop- or UA-only services)."""
    candidates = (
        os.path.join(new_dir, "Shadowrocket", service, f"{service}.list"),
        os.path.join(new_dir, "Surge", service, f"{service}.list"),
        os.path.join(new_dir, "Stash", service, f"{service}.yaml"),
        os.path.join(new_dir, "Clash", service, f"{service}.yaml"),
    )
    for path in candidates:
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("# TOTAL:"):
                    try:
                        return int(line.split(":", 1)[1].strip())
                    except ValueError:
                        break
    return None


def read_output_sources(base_dir, service):
    """SOURCES list from a service's primary header (Shadowrocket first,
    falling back to Surge / Stash / Clash)."""
    candidates = (
        os.path.join(base_dir, "Shadowrocket", service, f"{service}.list"),
        os.path.join(base_dir, "Surge", service, f"{service}.list"),
        os.path.join(base_dir, "Stash", service, f"{service}.yaml"),
        os.path.join(base_dir, "Clash", service, f"{service}.yaml"),
    )
    for path in candidates:
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("# SOURCES:"):
                    return [s.strip() for s in
                            line.split(":", 1)[1].split(",") if s.strip()]
    return None


def domain_covered(out, domain):
    """Whether a canary domain is present: exact DOMAIN, exact
    DOMAIN-SUFFIX, or under a broader DOMAIN-SUFFIX."""
    if out is None:
        return False
    rules = out["rules"]
    if ("DOMAIN", domain) in rules or ("DOMAIN-SUFFIX", domain) in rules:
        return True
    suffixes = out["suffixes"]
    return any(p in suffixes for p in gen._parent_suffixes(domain))


# ---------------------------------------------------------------------------
# Live-source loading (each source loaded alone, so its rules are
# attributable to it; the fork base is deliberately never loaded here)
# ---------------------------------------------------------------------------

def load_one_refine(refine_subdir, services, stats):
    """Load one refine subdirectory (e.g. refine/acl4ssr or nested
    refine/lmfirefly/<category>/) recursively, matching generator.py."""
    source = os.path.basename(refine_subdir.rstrip("/\\"))
    if not os.path.isdir(refine_subdir):
        return
    for root, dirs, files in os.walk(refine_subdir):
        dirs.sort()
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if not os.path.isfile(fpath):
                continue
            service = gen.service_from_filename(fname)
            if not service:
                continue
            try:
                rules, _fmt = gen.parse_file(fpath, source, stats)
            except Exception as exc:  # noqa: BLE001
                stats["load_errors"] += 1
                print(f"warning: cannot parse {fpath}: {exc}",
                      file=sys.stderr)
                continue
            gen._add_rules(services, service, rules, source, stats)


def load_live_sources(skeleton_dir, refine_dir, source_dir):
    """Return {source_label: {service: {rules}}} for the live sources
    only. The fork base is excluded by design."""
    live = {}
    stats = collections.Counter()

    def _drop_excluded(svc):
        # A source file that maps to an intentionally excluded service
        # (case-insensitively) must not be coverage-checked: its rules
        # are dropped by the generator by design.
        for name in list(svc):
            if name.lower() in gen.EXCLUDED_SERVICES_LOWER:
                del svc[name]
        return svc

    if skeleton_dir and os.path.isdir(skeleton_dir):
        svc = {}
        gen.load_skeleton(svc, skeleton_dir, stats)
        svc = _drop_excluded(svc)
        if svc:
            live["skeleton(dlc+geoip)"] = svc
    if refine_dir and os.path.isdir(refine_dir):
        for sub in sorted(os.listdir(refine_dir)):
            sdir = os.path.join(refine_dir, sub)
            if not os.path.isdir(sdir):
                continue
            svc = {}
            load_one_refine(sdir, svc, stats)
            svc = _drop_excluded(svc)
            if svc:
                live[f"refine/{sub}"] = svc
    if source_dir and os.path.isdir(source_dir):
        svc = {}
        gen.load_source(svc, source_dir, stats)
        svc = _drop_excluded(svc)
        if svc:
            live["handmade"] = svc
    return live


def sample_rules(rules, limit):
    """Deterministic strided sample of a rule set (sorted by type and
    value, so repeated runs check the same rules)."""
    ordered = sorted(rules, key=lambda r: (r.rtype, r.value))
    if len(ordered) <= limit:
        return ordered
    step = len(ordered) / float(limit)
    return [ordered[int(i * step)] for i in range(limit)]


def _sample_limit(total):
    """Per-service sample size, scaled by service size: at least
    SAMPLE_PER_SOURCE, 1% of the service, at most SAMPLE_MAX."""
    return min(max(SAMPLE_PER_SOURCE, total // 100), SAMPLE_MAX)


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_source_health(skeleton_dir, refine_dir, source_dir, live):
    """Detect empty or missing live upstream sources so a failed fetch
    never degrades silently behind `if svc:` skipping.
    - Missing/empty skeleton or handmade dir (when passed) fails.
    - Missing/empty core refine source fails.
    - Missing/empty best-effort refine source (e.g. lmfirefly, fmz200)
      emits a GitHub Actions ::warning:: annotation."""
    failures = []
    report = []
    if skeleton_dir and "skeleton(dlc+geoip)" not in live:
        failures.append("skeleton(dlc+geoip) loaded 0 rules")
        report.append("  skeleton(dlc+geoip): EMPTY (0 rules)")
    if source_dir and "handmade" not in live:
        failures.append("handmade source/ loaded 0 rules")
        report.append("  handmade: EMPTY (0 rules)")
    if refine_dir:
        if not os.path.isdir(refine_dir):
            failures.append(f"refine_dir does not exist: {refine_dir}")
            report.append(f"  refine/: MISSING DIRECTORY ({refine_dir})")
            return failures, report
        subdirs = sorted(
            d for d in os.listdir(refine_dir)
            if os.path.isdir(os.path.join(refine_dir, d))
        )
        # Check every present subdir plus any required source that may
        # have been omitted entirely.
        check_names = sorted(set(subdirs) | set(REQUIRED_REFINE_SOURCES))
        for sub in check_names:
            label = f"refine/{sub}"
            if label in live:
                continue
            if sub in REQUIRED_REFINE_SOURCES:
                failures.append(f"required live source {label} is empty")
                report.append(f"  {label}: EMPTY (REQUIRED -- FAIL)")
            else:
                msg = (f"live source {label} is empty "
                       f"(fetch failed or degraded)")
                print(f"::warning::{msg}")
                report.append(f"  {label}: EMPTY (best-effort warning)")
    return failures, report


def check_coverage(new_dir, live):
    """Check 1: per-live-source sampled coverage in the new output."""
    failures = []
    report = []
    # Output service names across all platforms, keyed by lowercase for
    # case-insensitive lookup (the generator merges service names
    # case-insensitively, and desktop/UA-only services omit Shadowrocket).
    output_names = set(all_output_services(new_dir))
    lower_to_canonical = {n.lower(): n for n in output_names}
    composite_targets_lower = {k.lower() for k in gen.SERVICE_COMPOSITES}
    # Drop targets (2026-12-03 dedup) behave like the old
    # single-component composites: their own-source rules are replaced
    # by the designated live components by design, so they are exempt
    # from coverage the same way (e.g. LM-Firefly's AppleFirmware.list
    # with appleid.com is dropped from the pure-OTA AppleFirmware).
    composite_targets_lower |= {
        s.lower() for s in gen.DROP_FORK_SNAPSHOT
    }
    output_cache = {}
    surge_cache = {}

    def resolve_output_service(service):
        """Map a source service to the output service whose ruleset holds
        its rules: exact name, case-insensitive match, or the parent
        service when the generator folded a regional sub-service
        (op7: a sub-service is dropped only when its rules are a
        subset of the parent's). Returns None when no output service
        holds the rules."""
        if service in output_names:
            return service
        if service.lower() in lower_to_canonical:
            return lower_to_canonical[service.lower()]
        parent = gen.is_sub_service(service, output_names)
        if parent:
            return parent
        upper_name = service.upper()
        for suffix in gen.COUNTRY_SUFFIXES:
            if upper_name.endswith(suffix) and len(service) > len(suffix):
                cand = service[: -len(suffix)].lower()
                if cand in lower_to_canonical and cand != service.lower():
                    return lower_to_canonical[cand]
        return None

    for label, svcmap in sorted(live.items()):
        total_rules = sum(len(s["rules"]) for s in svcmap.values())
        checked = 0
        covered = 0
        for service in sorted(svcmap):
            rules = svcmap[service]["rules"]
            resolved = resolve_output_service(service)
            if resolved is None:
                # No output service holds this service's rules at all.
                checked += len(sample_rules(rules, _sample_limit(len(rules))))
                continue
            if resolved.lower() in composite_targets_lower:
                # Composite targets replace non-component snapshots with
                # their declared component union by design.
                continue
            if resolved not in output_cache:
                output_cache[resolved] = read_output_rules(new_dir,
                                                           resolved)
            out = output_cache[resolved]
            if resolved not in surge_cache:
                surge_cache[resolved] = read_output_rules(new_dir,
                                                          resolved,
                                                          "Surge")
            out_surge = surge_cache[resolved]
            for rule in sample_rules(rules, _sample_limit(len(rules))):
                if gen.is_service_rule_denied(resolved, rule):
                    continue
                checked += 1
                # PROCESS-NAME is not a Shadowrocket rule type (only
                # Surge and Clash emit it), so check it in Surge.
                target = out_surge if rule.rtype == "PROCESS-NAME" else out
                if rule_covered(rule, target):
                    covered += 1
        cov = (covered / checked) if checked else 0.0
        report.append(
            f"  {label}: {covered}/{checked} sampled rules covered "
            f"({cov:.1%}; source has {total_rules} rules, "
            f"{len(svcmap)} services)")
        if cov < COVERAGE_THRESHOLD:
            failures.append(
                f"{label} coverage {cov:.1%} < {COVERAGE_THRESHOLD:.0%}")
    return failures, report


def _is_pruned_geoip_service(old_dir, service):
    """Return True if `service` in old_dir was a pure GeoIP 2-letter
    country service pruned by `gen.GEOIP_ALLOWED_CODES`."""
    if not (len(service) == 2 and service.isalpha() and service.isupper()):
        return False
    if service in gen.GEOIP_ALLOWED_CODES:
        return False
    old_sources = read_output_sources(old_dir, service)
    return old_sources == ["geoip"]


def check_regression(new_dir, old_dir):
    """Check 2: no service disappears and no service loses more than
    DROP_THRESHOLD of its rules vs the previous build."""
    failures = []
    report = []
    old_services = all_output_services(old_dir)
    if not old_services:
        report.append("  (no previous build found, regression check "
                      "skipped)")
        return failures, report
    new_services = all_output_services(new_dir)
    old_set, new_set = set(old_services), set(new_services)
    new_lower = {n.lower(): n for n in new_set}
    pruned_geoip = {s for s in (old_set - new_set)
                    if _is_pruned_geoip_service(old_dir, s)}
    if pruned_geoip:
        report.append(
            f"  pruned non-whitelisted GeoIP services: {len(pruned_geoip)}")
    missing = sorted(old_set - new_set - pruned_geoip)
    # Intentionally excluded services (case-insensitive) and empty 0-rule
    # legacy shell directories are not regressions.
    missing = [
        s for s in missing
        if s.lower() not in gen.EXCLUDED_SERVICES_LOWER
        and (read_output_total(old_dir, s) or 0) > 0
    ]
    # Regional sub-services folded into their parent by Op 7 are not
    # lost when every rule from the old sub-service is covered in the
    # parent's new output.
    folded_ok = []
    still_missing = []
    for s in missing:
        parent = gen.is_sub_service(s, new_set)
        if parent is None:
            # Alias-merged services (e.g. AppleTvplus -> AppleTV,
            # X -> Twitter, Kugou&kuwo -> KugouKuwo): not lost when
            # every old rule is covered in the merge target.
            # Case-insensitive: normalize_service returns the joined
            # spelling's casing ("CategoryBankCn" -> "Bankcn") while
            # the output service is "BankCn".
            canon = gen.normalize_service(s)
            if canon and canon != s:
                parent = new_lower.get(canon.lower())
        if parent:
            old_sub = read_output_rules(old_dir, s)
            new_par = read_output_rules(new_dir, parent)
            if old_sub and new_par:
                old_rules = [gen.Rule(t, v) for t, v in old_sub["rules"]]
                if old_rules and all(rule_covered(r, new_par)
                                     for r in old_rules):
                    folded_ok.append(f"{s}->{parent}")
                    continue
        still_missing.append(s)
    if folded_ok:
        report.append(f"  folded into parent (op 7): {', '.join(folded_ok)}")
    missing = still_missing
    # A service whose directory exists but whose primary file is gone is
    # just as lost as one whose directory is gone.
    for service in sorted(old_set & new_set):
        if read_output_total(new_dir, service) is None:
            missing.append(service)
    missing = sorted(set(missing))
    if missing:
        failures.append(f"{len(missing)} services disappeared: "
                        f"{', '.join(missing[:10])}"
                        f"{'...' if len(missing) > 10 else ''}")
    old_effective = {
        s for s in old_set
        if s.lower() not in gen.EXCLUDED_SERVICES_LOWER
        and s not in pruned_geoip
        and (read_output_total(old_dir, s) or 0) > 0
    }
    if (len(old_effective)
            and (len(old_effective) - len(new_set)) / len(old_effective)
            > SERVICE_DROP_THRESHOLD):
        failures.append(
            f"service count dropped {len(old_effective)} -> {len(new_set)}")
    drops = []
    for service in sorted(old_set & new_set):
        old_total = read_output_total(old_dir, service)
        new_total = read_output_total(new_dir, service)
        if old_total is None or new_total is None or old_total == 0:
            continue
        if (old_total - new_total) / old_total > DROP_THRESHOLD:
            old_sources = read_output_sources(old_dir, service) or []
            new_sources = read_output_sources(new_dir, service) or []
            # One-time exemption for the intentional GeoIP exclusion
            # (generator.GEOIP_EXCLUDE_CODES).
            if (service.upper() in gen.GEOIP_EXCLUDE_CODES
                    and "geoip" in old_sources
                    and "geoip" not in new_sources):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(-{(old_total - new_total) / old_total:.0%}, "
                    f"geoip excluded by design)")
                continue
            # One-time exemption for the intentional SukkaW removal
            # (2026-12-03, accepted loss of 10,214 rules: CDN -99.94%,
            # Download -99.29%, Speedtest -98.02%, Gamedownload -63.64%).
            # Self-limiting: fires only when the old build still lists
            # sukkaw and the new one does not, and only for these four
            # services. A later drop in any of them fails normally.
            if (service in SUKKAW_REMOVAL_EXEMPT_SERVICES
                    and "sukkaw" in old_sources
                    and "sukkaw" not in new_sources):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(-{(old_total - new_total) / old_total:.0%}, "
                    f"sukkaw removed by design 2026-12-03)")
                continue
            # Self-limiting one-time exemption for de-bloated composites
            # (AppleFirmware/AppleHardware detached from Apple's sukkaw
            # union; iQIYIIntl detached from mainland Iqiyi's dlc union).
            if (service in ("AppleFirmware", "AppleHardware")
                    and "sukkaw" in old_sources
                    and "sukkaw" not in new_sources):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(detached from full Apple composite by design)")
                continue
            if (service == "iQIYIIntl"
                    and "dlc" in old_sources
                    and "dlc" not in new_sources):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(detached from mainland Iqiyi by design)")
                continue
            # Self-limiting exemption when old_dir contained legacy
            # comma-polluted domain/UA lines that were cleaned up.
            old_path = os.path.join(old_dir, "Shadowrocket", service,
                                    f"{service}.list")
            old_polluted = 0
            if os.path.isfile(old_path):
                with open(old_path, encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if s.startswith(("DOMAIN,", "DOMAIN-SUFFIX,",
                                         "DOMAIN-KEYWORD,")):
                            if "," in s.split(",", 1)[1]:
                                old_polluted += 1
            old_clean = old_total - old_polluted
            if (old_polluted > 0 and old_clean > 0
                    and (old_clean - new_total) / old_clean <= DROP_THRESHOLD):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(cleaned {old_polluted} legacy malformed rules)")
                continue
            drops.append((service, old_total, new_total))
    drops.sort(key=lambda d: (d[1] - d[2]) / d[1], reverse=True)
    for service, old_total, new_total in drops[:10]:
        report.append(
            f"  {service}: {old_total} -> {new_total} "
            f"(-{(old_total - new_total) / old_total:.0%})")
    if drops:
        failures.append(
            f"{len(drops)} services lost >{DROP_THRESHOLD:.0%} of rules "
            f"(worst: {drops[0][0]})")
    # A core service growing sharply is as suspicious as one shrinking:
    # it usually means an upstream dump or a bad merge, not real growth.
    # New services are not checked (only the old/new intersection).
    growths = []
    for service in sorted(old_set & new_set):
        if service not in CORE_SERVICES:
            continue
        old_total = read_output_total(old_dir, service)
        new_total = read_output_total(new_dir, service)
        if old_total is None or new_total is None or old_total == 0:
            continue
        if (new_total - old_total) / old_total > GROWTH_THRESHOLD:
            growths.append((service, old_total, new_total))
    growths.sort(key=lambda g: (g[2] - g[1]) / g[1], reverse=True)
    for service, old_total, new_total in growths:
        report.append(
            f"  {service}: {old_total} -> {new_total} "
            f"(+{(new_total - old_total) / old_total:.0%})")
    if growths:
        failures.append(
            f"{len(growths)} core services grew >{GROWTH_THRESHOLD:.0%} "
            f"(worst: {growths[0][0]})")
    report.append(f"  services: old {len(old_set)} (effective "
                  f"{len(old_effective)}), new {len(new_set)}, "
                  f"disappeared {len(missing)}, steep drops {len(drops)}, "
                  f"steep growth {len(growths)}")
    return failures, report


def check_canaries(new_dir):
    """Check 3: every canary (service, domain) is present."""
    failures = []
    report = []
    output_cache = {}
    active = [(s, d) for s, d in CANARIES
              if s.lower() not in gen.EXCLUDED_SERVICES_LOWER]
    for service, domain in active:
        if service not in output_cache:
            output_cache[service] = read_output_rules(new_dir, service)
        if not domain_covered(output_cache[service], domain):
            failures.append(f"canary missing: {service} lacks {domain}")
    report.append(f"  {len(active) - len(failures)}/{len(active)} "
                  f"canaries present")
    return failures, report


def _check_yaml_scalar_hazard(val):
    """Return True if an unquoted YAML list value has syntax/type hazards."""
    if ((val.startswith("'") and val.endswith("'"))
            or (val.startswith('"') and val.endswith('"'))):
        return False
    if not val:
        return True
    if val.lower() in gen._YAML_KEYWORDS:
        return True
    if val[0] in gen._YAML_LEADING_HAZARDS:
        return True
    if ": " in val or val.endswith(":") or " #" in val:
        return True
    return False


def check_platform_integrity(new_dir):
    """Check 4: cross-platform syntax & structural integrity across all
    8 platforms, index links, state.json, and anti-pollution invariants."""
    failures = []
    report = []
    sr_dir = os.path.join(new_dir, "Shadowrocket")
    if not os.path.isdir(sr_dir):
        failures.append("missing Shadowrocket output directory")
        return failures, report
    services = all_output_services(new_dir)

    empty_shell_files = []
    bad_domain_lines = []
    bad_qx_lines = []
    bad_surge_or = []
    bad_clash_yaml = []
    bad_clash_domain_hdr = []
    bad_clash_domain_txt = []
    bad_stash_yaml = []
    bad_singbox = []
    bad_egern = []
    dead_index_links = []

    for svc in services:
        # 0. Reject empty `.list` files on all .list platforms
        for plat in ("Shadowrocket", "Surge", "Loon", "QuantumultX", "Clash"):
            lp = os.path.join(new_dir, plat, svc, f"{svc}.list")
            if os.path.isfile(lp):
                rule_cnt = sum(
                    1 for ln in open(lp, encoding="utf-8", errors="replace")
                    if ln.strip() and not ln.lstrip().startswith("#")
                )
                if rule_cnt == 0:
                    empty_shell_files.append(f"{plat}/{svc}/{svc}.list")

        # 1. Shadowrocket domain sanity
        sr_path = os.path.join(sr_dir, svc, f"{svc}.list")
        if os.path.isfile(sr_path):
            with open(sr_path, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    ln = raw.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    if ln.startswith(("DOMAIN,", "DOMAIN-SUFFIX,",
                                      "DOMAIN-KEYWORD,")):
                        rtype, val = ln.split(",", 1)
                        if "," in val:
                            bad_domain_lines.append((svc, ln))
                        elif (rtype in ("DOMAIN", "DOMAIN-SUFFIX")
                              and any(c in gen._ILLEGAL_DOMAIN_CHARS
                                      or c.isspace() for c in val)):
                            bad_domain_lines.append((svc, ln))

        # 2. Surge OR vs individual IP-ASN duplication
        surge_path = os.path.join(new_dir, "Surge", svc, f"{svc}.list")
        if os.path.isfile(surge_path):
            s_lines = open(surge_path, encoding="utf-8",
                           errors="replace").read().splitlines()
            has_or = any(l.startswith("OR,(") for l in s_lines)
            has_asn = any(l.startswith("IP-ASN,") for l in s_lines)
            if has_or and has_asn:
                bad_surge_or.append(svc)

        # 3. QuantumultX HOST* exact 3 fields
        qx_path = os.path.join(new_dir, "QuantumultX", svc, f"{svc}.list")
        if os.path.isfile(qx_path):
            with open(qx_path, encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    ln = raw.strip()
                    if ln.startswith(("HOST,", "HOST-SUFFIX,",
                                      "HOST-KEYWORD,", "HOST-WILDCARD,")):
                        if len(ln.split(",")) != 3:
                            bad_qx_lines.append((svc, ln))

        # 4. Clash classical YAML & Stash YAML (must be non-empty)
        for plat, bucket in (("Clash", bad_clash_yaml),
                             ("Stash", bad_stash_yaml)):
            yp = os.path.join(new_dir, plat, svc, f"{svc}.yaml")
            if not os.path.isfile(yp):
                continue
            lines = open(yp, encoding="utf-8",
                         errors="replace").read().splitlines()
            hdr_total = None
            payload_items = []
            for ln in lines:
                if ln.startswith("# TOTAL:"):
                    try:
                        hdr_total = int(ln.split(":", 1)[1].strip())
                    except ValueError:
                        pass
                elif ln.startswith("  - "):
                    item = ln[4:]
                    payload_items.append(item)
                    if _check_yaml_scalar_hazard(item):
                        bucket.append((svc, f"yaml hazard: {ln}"))
                    unq = gen._unquote_yaml_item(item)
                    if (unq.startswith("DOMAIN-SUFFIX,")
                            and ("*" in unq or "?" in unq)):
                        bucket.append((svc, f"wildcard in suffix: {ln}"))
            if hdr_total is not None and hdr_total != len(payload_items):
                bucket.append((svc, f"header TOTAL={hdr_total} != "
                                    f"payload={len(payload_items)}"))
            if not payload_items:
                empty_shell_files.append(f"{plat}/{svc}/{svc}.yaml")

        # 5. Clash _Domain.yaml & _Domain.txt (must be non-empty & paired)
        cdy = os.path.join(new_dir, "Clash", svc, f"{svc}_Domain.yaml")
        cdt = os.path.join(new_dir, "Clash", svc, f"{svc}_Domain.txt")
        if os.path.isfile(cdy) != os.path.isfile(cdt):
            bad_clash_domain_txt.append((svc, "unpaired _Domain.yaml/.txt"))
        if os.path.isfile(cdy):
            lines = open(cdy, encoding="utf-8",
                         errors="replace").read().splitlines()
            hdr_total = None
            dom_items = []
            for ln in lines:
                if ln.startswith("# TOTAL:"):
                    try:
                        hdr_total = int(ln.split(":", 1)[1].strip())
                    except ValueError:
                        pass
                elif ln.startswith("  - "):
                    dom_items.append(gen._unquote_yaml_item(ln[4:]))
            if hdr_total is not None and hdr_total != len(dom_items):
                bad_clash_domain_hdr.append(
                    (svc, hdr_total, len(dom_items)))
            if not dom_items:
                empty_shell_files.append(f"Clash/{svc}/{svc}_Domain.yaml")
            if os.path.isfile(cdt):
                txt_items = [l.strip() for l in open(
                    cdt, encoding="utf-8", errors="replace") if l.strip()]
                if not txt_items:
                    empty_shell_files.append(f"Clash/{svc}/{svc}_Domain.txt")
                elif set(txt_items) != set(dom_items):
                    bad_clash_domain_txt.append(
                        (svc, len(txt_items), len(dom_items)))
        elif os.path.isfile(cdt):
            txt_items = [l.strip() for l in open(
                cdt, encoding="utf-8", errors="replace") if l.strip()]
            if not txt_items:
                empty_shell_files.append(f"Clash/{svc}/{svc}_Domain.txt")

        # 6. SingBox JSON validity, version, non-empty rules array & objects
        sb_path = os.path.join(new_dir, "SingBox", svc, f"{svc}.json")
        if os.path.isfile(sb_path):
            try:
                data = json.load(open(sb_path, encoding="utf-8"))
                if data.get("version") not in (1, 2, 3):
                    bad_singbox.append((svc, f"version={data.get('version')}"))
                rules_arr = data.get("rules")
                if not isinstance(rules_arr, list) or not rules_arr:
                    empty_shell_files.append(f"SingBox/{svc}/{svc}.json")
                elif any(not isinstance(r, dict) or not r for r in rules_arr):
                    bad_singbox.append((svc, "empty or invalid rule object"))
                else:
                    # B3-02: every domain_regex (converted from
                    # DOMAIN-WILDCARD) must compile; the CI .srs compile
                    # step would also catch this, but fail here first.
                    for r in rules_arr:
                        for pat in r.get("domain_regex", []):
                            try:
                                re.compile(pat)
                            except re.error as exc:
                                bad_singbox.append(
                                    (svc, f"bad domain_regex {pat!r}: {exc}"))
            except Exception as exc:  # noqa: BLE001
                bad_singbox.append((svc, f"invalid json: {exc}"))

        # 7. Egern YAML quoting, non-empty sets & no_resolve
        eg_path = os.path.join(new_dir, "Egern", svc, f"{svc}.yaml")
        if os.path.isfile(eg_path):
            e_lines = open(eg_path, encoding="utf-8",
                           errors="replace").read().splitlines()
            has_ip_or_asn = any(
                l in ("ip_cidr_set:", "ip_cidr6_set:", "asn_set:")
                for l in e_lines)
            has_no_resolve = "no_resolve: true" in e_lines
            if has_ip_or_asn and not has_no_resolve:
                bad_egern.append((svc, "missing no_resolve: true"))
            cur_set = None
            eg_items = 0
            for ln in e_lines:
                if ln.endswith(":") and not ln.startswith(" "):
                    cur_set = ln[:-1]
                elif ln.startswith("  - "):
                    eg_items += 1
                    if cur_set != "asn_set" and _check_yaml_scalar_hazard(ln[4:]):
                        bad_egern.append((svc, f"yaml hazard: {ln}"))
            if eg_items == 0:
                empty_shell_files.append(f"Egern/{svc}/{svc}.yaml")

    # 7b. Verify every Raw link in Rules/index-*.md points to an emitted file
    raw_link_re = re.compile(re.escape(gen.RAW_BASE) + r"([^\s)]+)")
    for fname in sorted(os.listdir(new_dir)):
        if fname.startswith("index-") and fname.endswith(".md"):
            idx_path = os.path.join(new_dir, fname)
            txt = open(idx_path, encoding="utf-8", errors="replace").read()
            for m in raw_link_re.finditer(txt):
                rel_decoded = _url_unquote(m.group(1)).replace("/", os.sep)
                if not os.path.isfile(os.path.join(new_dir, rel_decoded)):
                    dead_index_links.append((fname, m.group(1)))

    # 8. Composite / difference / anti-pollution invariants
    cnm_out = read_output_rules(new_dir, "ChinaMaxNoMedia")
    cm_out = read_output_rules(new_dir, "ChinaMedia")
    if cnm_out and cm_out:
        leaked_media = cnm_out["suffixes"] & cm_out["suffixes"]
        if leaked_media:
            failures.append(
                f"ChinaMaxNoMedia still contains {len(leaked_media)} "
                f"ChinaMedia suffixes (e.g. {sorted(leaked_media)[0]})")
    cni_out = read_output_rules(new_dir, "ChinaMaxNoIP")
    if cni_out:
        ip_cnt = (len(cni_out["ip"][4]) + len(cni_out["ip"][6])
                  + sum(1 for t, _ in cni_out["rules"] if t == "IP-ASN"))
        if ip_cnt > 0:
            failures.append(
                f"ChinaMaxNoIP still contains {ip_cnt} IP/ASN rules")

    # 8b. Anti-pollution invariants on AI and China family
    for guarded_svc in ("AI", "China", "ChinaMax", "ChinaMaxNoIP",
                        "ChinaNoMedia", "ChinaMaxNoMedia"):
        g_out = read_output_rules(new_dir, guarded_svc)
        if not g_out:
            continue
        leaked = sorted(
            f"{t},{v}" for t, v in g_out["rules"]
            if gen.is_service_rule_denied(guarded_svc, gen.Rule(t, v))
        )
        if leaked:
            failures.append(
                f"{guarded_svc} contains {len(leaked)} denied rules "
                f"(e.g. {leaked[0]})")

    # 8c. AppleFirmware & iQIYIIntl semantic guards
    af_out = read_output_rules(new_dir, "AppleFirmware")
    if af_out:
        for bad_apple_dom in ("appleid.com", "icloud.com"):
            if domain_covered(af_out, bad_apple_dom):
                failures.append(
                    f"AppleFirmware must not cover {bad_apple_dom}")
    iq_out = read_output_rules(new_dir, "iQIYIIntl")
    if iq_out:
        for bad_iq_dom in ("iqiyi.com", "71.am"):
            if ("DOMAIN-SUFFIX", bad_iq_dom) in iq_out["rules"]:
                failures.append(
                    f"iQIYIIntl must not contain mainland suffix {bad_iq_dom}")

    # 9. state.json integrity, deterministic sorting & file-set match
    state_path = os.path.join(new_dir, "state.json")
    if os.path.isfile(state_path):
        try:
            st = json.load(open(state_path, encoding="utf-8"))
            st_paths = [e["path"] for e in st.get("files", [])]
            if st_paths != sorted(st_paths):
                failures.append("state.json entries are not sorted by path")
            actual = set()
            for root, _dirs, files in os.walk(new_dir):
                for f in files:
                    if f == "state.json":
                        continue
                    actual.add(os.path.relpath(
                        os.path.join(root, f), new_dir).replace(os.sep, "/"))
            listed = set(st_paths)
            if listed != actual:
                not_listed = sorted(actual - listed)[:5]
                not_on_disk = sorted(listed - actual)[:5]
                failures.append(
                    f"state.json file set mismatch: "
                    f"{len(actual - listed)} files on disk not listed"
                    f"{' (' + ', '.join(not_listed) + ')' if not_listed else ''}, "
                    f"{len(listed - actual)} listed but missing"
                    f"{' (' + ', '.join(not_on_disk) + ')' if not_on_disk else ''}")
        except Exception as exc:  # noqa: BLE001
            failures.append(f"state.json invalid JSON: {exc}")
    else:
        failures.append("state.json missing")

    checks = [
        ("empty shell files", empty_shell_files),
        ("dead index links", dead_index_links),
        ("malformed domain lines", bad_domain_lines),
        ("Surge duplicated IP-ASN+OR", bad_surge_or),
        ("QuantumultX !=3-field HOST lines", bad_qx_lines),
        ("Clash YAML issues", bad_clash_yaml),
        ("Clash _Domain.yaml header/payload issues", bad_clash_domain_hdr),
        ("Clash _Domain.txt parity issues", bad_clash_domain_txt),
        ("Stash YAML issues", bad_stash_yaml),
        ("SingBox JSON issues", bad_singbox),
        ("Egern YAML issues", bad_egern),
    ]
    for label, bucket in checks:
        if bucket:
            failures.append(f"{label}: {len(bucket)} (e.g. {bucket[0]})")
        report.append(f"  {label}: {len(bucket)}")
    return failures, report


def check_ai_watchlists(new_dir, watch_ai_dir):
    """Check 5 (Advisory, non-blocking): cross-validate the rebuilt AI
    service against external community AI lists (e.g. iab0x00, ddgksf2013,
    fmz200) to surface newly added AI domains without polluting AI or
    breaking CI on third-party noise/outages."""
    report = []
    if not watch_ai_dir or not os.path.isdir(watch_ai_dir):
        report.append("  (no --watch-ai-dir provided; AI watchlist check skipped)")
        return report
    ai_out = read_output_rules(new_dir, "AI")
    apple_ai_out = read_output_rules(new_dir, "AppleIntelligence")
    if ai_out is None:
        report.append("  (AI service missing in output; watchlist check skipped)")
        return report

    stats = collections.Counter()
    candidates = collections.defaultdict(list)
    subdirs = sorted(
        d for d in os.listdir(watch_ai_dir)
        if os.path.isdir(os.path.join(watch_ai_dir, d))
    )
    if not subdirs:
        report.append("  (watch-ai-dir has no source subdirectories)")
        return report

    for sub in subdirs:
        sdir = os.path.join(watch_ai_dir, sub)
        rules = set()
        for root, dirs, files in os.walk(sdir):
            dirs.sort()
            for fname in sorted(files):
                fpath = os.path.join(root, fname)
                if not os.path.isfile(fpath):
                    continue
                try:
                    rs, _fmt = gen.parse_file(fpath, sub, stats)
                    rules |= rs
                except Exception as exc:  # noqa: BLE001
                    print(f"warning: cannot parse watch file {fpath}: {exc}",
                          file=sys.stderr)
        if not rules:
            report.append(f"  watch/{sub}: EMPTY (fetch failed or unavailable)")
            continue
        covered = 0
        filtered = 0
        src_cands = []
        for r in sorted(rules, key=lambda x: (x.rtype, x.value)):
            if rule_covered(r, ai_out):
                covered += 1
            elif (gen.is_service_rule_denied("AI", r)
                  or (apple_ai_out and rule_covered(r, apple_ai_out))):
                filtered += 1
            else:
                src_cands.append(r)
                candidates[(r.rtype, r.value)].append(sub)
        report.append(
            f"  watch/{sub}: {covered}/{len(rules)} covered in AI, "
            f"{filtered} filtered (guard/AppleIntelligence), "
            f"{len(src_cands)} candidate(s)"
        )

    consensus = sorted(
        (f"{t},{v}", srcs) for (t, v), srcs in candidates.items()
        if len(srcs) >= 2
    )
    singletons = sorted(
        (f"{t},{v}", srcs) for (t, v), srcs in candidates.items()
        if len(srcs) == 1
    )
    if consensus:
        items_str = ", ".join(
            f"{rule} ({'+'.join(srcs)})" for rule, srcs in consensus[:15])
        print(f"::notice::AI watchlist consensus (>=2 sources) candidates "
              f"not in AI: {items_str}")
        report.append(f"  consensus candidates (>=2 sources): {len(consensus)}")
        for rule, srcs in consensus[:15]:
            report.append(f"    * [{', '.join(srcs)}] {rule}")
    if singletons:
        report.append(f"  single-source candidates: {len(singletons)}")
        for rule, srcs in singletons[:25]:
            report.append(f"    - [{srcs[0]}] {rule}")
        if len(singletons) > 25:
            report.append(f"    ... ({len(singletons) - 25} more)")
    if not consensus and not singletons:
        report.append("  no uncovered AI candidates across all watch sources")
    return report


# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------

# Designed identical-content pairs that are NOT duplicates: ChinaMaxNoIP
# is China with its IP/ASN rules stripped (15 IP rules in production);
# it is a deliberate IP-strip variant, not an accidental duplicate.
ALLOWED_IDENTICAL_PAIRS = frozenset({
    frozenset({"China", "ChinaMaxNoIP"}),
})


def check_no_duplicate_services(new_dir):
    """Check 6: no two services may have identical rule sets.
    (2026-12-03 dedup: one file per rule set, different sources merge
    into a single file.) Empty services are skipped."""
    failures = []
    report = []
    groups = {}
    for s in all_output_services(new_dir):
        parsed = read_output_rules(new_dir, s)
        if parsed is None or not parsed["rules"]:
            continue
        groups.setdefault(frozenset(parsed["rules"]), []).append(s)
    dupes = sorted(
        (names for names in groups.values() if len(names) > 1),
        key=lambda names: names[0])
    for names in dupes:
        if frozenset(names) in ALLOWED_IDENTICAL_PAIRS:
            report.append(
                f"  allowed identical pair (designed variant): "
                f"{', '.join(sorted(names))}")
            continue
        failures.append(
            f"duplicate rule sets: {', '.join(sorted(names))}")
        report.append(
            f"  FAIL: identical rule sets: {', '.join(sorted(names))}")
    if not dupes:
        report.append("  no duplicate rule sets")
    elif not failures:
        report.append("  no unexpected duplicate rule sets")
    return failures, report


def main(argv=None):
    global COVERAGE_THRESHOLD, DROP_THRESHOLD
    parser = argparse.ArgumentParser(
        description="Cross-verify a rebuilt SynlenceRule ruleset against "
                    "the live upstreams (fork base excluded).")
    parser.add_argument("--new-dir", required=True,
                        help="Newly built Rules/ directory.")
    parser.add_argument("--old-dir", default=None,
                        help="Previous build's Rules/ directory "
                             "(for the regression check).")
    parser.add_argument("--skeleton-dir", default=None,
                        help="rulegen skeleton dir (live DLC+geoip).")
    parser.add_argument("--refine-dir", default=None,
                        help="Refinement sources dir (live upstreams).")
    parser.add_argument("--source-dir", default=None,
                        help="Handmade source/ lists dir.")
    parser.add_argument("--watch-ai-dir", default=None,
                        help="Advisory AI cross-validation watchlist dir "
                             "(e.g. iab0x00, ddgksf2013, fmz200).")
    parser.add_argument("--coverage-threshold", type=float,
                        default=COVERAGE_THRESHOLD)
    parser.add_argument("--drop-threshold", type=float,
                        default=DROP_THRESHOLD)
    args = parser.parse_args(argv)

    COVERAGE_THRESHOLD = args.coverage_threshold
    DROP_THRESHOLD = args.drop_threshold

    all_failures = []

    print("== Check 1: live upstream coverage ==")
    live = load_live_sources(args.skeleton_dir, args.refine_dir,
                             args.source_dir)
    sh_failures, sh_report = check_source_health(
        args.skeleton_dir, args.refine_dir, args.source_dir, live)
    if sh_report:
        print("\n".join(sh_report))
    all_failures += sh_failures
    if not live:
        print("  (no live sources found; coverage check skipped)")
    else:
        failures, report = check_coverage(args.new_dir, live)
        print("\n".join(report))
        all_failures += failures

    print("== Check 2: regression vs previous build ==")
    failures, report = check_regression(args.new_dir, args.old_dir)
    print("\n".join(report))
    all_failures += failures

    print("== Check 3: canary domains ==")
    failures, report = check_canaries(args.new_dir)
    print("\n".join(report))
    all_failures += failures

    print("== Check 4: cross-platform syntax & structural integrity ==")
    failures, report = check_platform_integrity(args.new_dir)
    print("\n".join(report))
    all_failures += failures

    print("== Check 5: AI watchlist cross-validation (advisory) ==")
    w_report = check_ai_watchlists(args.new_dir, args.watch_ai_dir)
    print("\n".join(w_report))

    print("== Check 6: no duplicate rule sets ==")
    failures, report = check_no_duplicate_services(args.new_dir)
    print("\n".join(report))
    all_failures += failures

    print()
    if all_failures:
        print("WARNING: verification FAILED -- do not commit this build:")
        for f in all_failures:
            print(f"  - {f}")
        return 1
    print("VERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
