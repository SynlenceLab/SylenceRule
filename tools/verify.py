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
import os
import sys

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
SAMPLE_PER_SOURCE = 300     # max sampled rules checked per live source

# (service, domain) pairs that must be present in the new output.
CANARIES = [
    ("Telegram", "telegram.org"),
    ("Telegram", "t.me"),
    ("Google", "google.com"),
    ("YouTube", "youtube.com"),
    ("Netflix", "netflix.com"),
    ("GitHub", "github.com"),
    ("Apple", "apple.com"),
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
    ("Advertising", "doubleclick.net"),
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
    return False


def read_output_total(new_dir, service):
    """TOTAL from a service's new Shadowrocket .list header."""
    path = os.path.join(new_dir, "Shadowrocket", service,
                        f"{service}.list")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("# TOTAL:"):
                try:
                    return int(line.split(":", 1)[1].strip())
                except ValueError:
                    return None
    return None


def read_output_sources(base_dir, service):
    """SOURCES list from a service's Shadowrocket .list header.
    Returns a list of source labels, or None when the file is
    missing or has no SOURCES line."""
    path = os.path.join(base_dir, "Shadowrocket", service,
                        f"{service}.list")
    if not os.path.isfile(path):
        return None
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
    """Load one refine subdirectory (e.g. refine/acl4ssr) alone."""
    source = os.path.basename(refine_subdir.rstrip("/"))
    if not os.path.isdir(refine_subdir):
        return
    for fname in sorted(os.listdir(refine_subdir)):
        fpath = os.path.join(refine_subdir, fname)
        if not os.path.isfile(fpath):
            continue
        service = gen.service_from_filename(fname)
        if not service:
            continue
        try:
            rules, _fmt = gen.parse_file(fpath, source, stats)
        except Exception as exc:  # noqa: BLE001
            stats["load_errors"] += 1
            print(f"warning: cannot parse {fpath}: {exc}", file=sys.stderr)
            continue
        gen._add_rules(services, service, rules, source, stats)


def load_live_sources(skeleton_dir, refine_dir, source_dir):
    """Return {source_label: {service: {rules}}} for the live sources
    only. The fork base is excluded by design."""
    live = {}
    stats = collections.Counter()

    def _drop_excluded(svc):
        # A source file that maps to an intentionally excluded service
        # (e.g. loyalsoldier reject.txt -> Advertising, or the handmade
        # source/Advertising.list) must not be coverage-checked: its
        # rules are dropped by the generator, so requiring them would
        # fail the build for doing exactly what was asked.
        for name in list(svc):
            if name in gen.EXCLUDED_SERVICES:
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


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_coverage(new_dir, live):
    """Check 1: per-live-source sampled coverage in the new output."""
    failures = []
    report = []
    # Output service names, keyed by lowercase for case-insensitive
    # lookup (the generator merges service names case-insensitively,
    # so the output spelling can differ from a source filename).
    shadowrocket_dir = os.path.join(new_dir, "Shadowrocket")
    output_names = set()
    if os.path.isdir(shadowrocket_dir):
        output_names = set(os.listdir(shadowrocket_dir))
    lower_to_canonical = {n.lower(): n for n in output_names}
    output_cache = {}
    surge_cache = {}

    def resolve_output_service(service):
        """Map a source service to the output service whose .list holds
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
        parent_lower = gen.is_sub_service(service.lower(),
                                          {n.lower() for n in output_names})
        if parent_lower:
            return lower_to_canonical.get(parent_lower, parent_lower)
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
                checked += len(sample_rules(rules, SAMPLE_PER_SOURCE))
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
            for rule in sample_rules(rules, SAMPLE_PER_SOURCE):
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


def check_regression(new_dir, old_dir):
    """Check 2: no service disappears and no service loses more than
    DROP_THRESHOLD of its rules vs the previous build."""
    failures = []
    report = []
    if not old_dir or not os.path.isdir(os.path.join(old_dir,
                                                     "Shadowrocket")):
        report.append("  (no previous build found, regression check "
                      "skipped)")
        return failures, report
    old_services = sorted(os.listdir(os.path.join(old_dir, "Shadowrocket")))
    new_services = sorted(os.listdir(os.path.join(new_dir, "Shadowrocket")))
    old_set, new_set = set(old_services), set(new_services)
    missing = sorted(old_set - new_set)
    # Intentionally excluded services (generator.EXCLUDED_SERVICES,
    # e.g. ad-blocking) are not a regression: they were removed by
    # design, so they do not count as disappeared.
    missing = [s for s in missing if s not in gen.EXCLUDED_SERVICES]
    # A service whose directory exists but whose .list file is gone is
    # just as lost as one whose directory is gone.
    for service in sorted(old_set & new_set):
        if read_output_total(new_dir, service) is None:
            missing.append(service)
    missing = sorted(set(missing))
    if missing:
        failures.append(f"{len(missing)} services disappeared: "
                        f"{', '.join(missing[:10])}"
                        f"{'...' if len(missing) > 10 else ''}")
    if len(old_set) and (len(old_set) - len(new_set)) / len(old_set) \
            > SERVICE_DROP_THRESHOLD:
        failures.append(
            f"service count dropped {len(old_set)} -> {len(new_set)}")
    drops = []
    for service in sorted(old_set & new_set):
        old_total = read_output_total(old_dir, service)
        new_total = read_output_total(new_dir, service)
        if old_total is None or new_total is None or old_total == 0:
            continue
        if (old_total - new_total) / old_total > DROP_THRESHOLD:
            # One-time exemption for the intentional GeoIP exclusion
            # (generator.GEOIP_EXCLUDE_CODES): the old build carried
            # the country's IP ranges, the new build does not, so the
            # steep drop is the removal itself, not a regression.
            # This is self-limiting: once the new build lands, the
            # old baseline no longer has geoip, so the exemption
            # stops applying and future drops are caught normally.
            old_sources = read_output_sources(old_dir, service) or []
            new_sources = read_output_sources(new_dir, service) or []
            if (service.upper() in gen.GEOIP_EXCLUDE_CODES
                    and "geoip" in old_sources
                    and "geoip" not in new_sources):
                report.append(
                    f"  {service}: {old_total} -> {new_total} "
                    f"(-{(old_total - new_total) / old_total:.0%}, "
                    f"geoip excluded by design)")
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
    report.append(f"  services: old {len(old_set)}, new {len(new_set)}, "
                  f"disappeared {len(missing)}, steep drops {len(drops)}")
    return failures, report


def check_canaries(new_dir):
    """Check 3: every canary (service, domain) is present."""
    failures = []
    report = []
    output_cache = {}
    # Canaries for intentionally excluded services (e.g. Advertising,
    # removed with all ad-blocking rules) are skipped: the service
    # no longer exists, so its domain cannot be present.
    active = [(s, d) for s, d in CANARIES if s not in gen.EXCLUDED_SERVICES]
    for service, domain in active:
        if service not in output_cache:
            output_cache[service] = read_output_rules(new_dir, service)
        if not domain_covered(output_cache[service], domain):
            failures.append(f"canary missing: {service} lacks {domain}")
    report.append(f"  {len(active) - len(failures)}/{len(active)} "
                  f"canaries present")
    return failures, report


# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------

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
