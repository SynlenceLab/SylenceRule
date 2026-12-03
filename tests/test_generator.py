#!/usr/bin/env python3
"""Self-contained verification suite for SynlenceRule Batch 1 fixes."""

import collections
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import generator as gen  # noqa: E402
import verify as ver  # noqa: E402


def _write_lines(path, lines):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")


def test_sniff_domainset_and_domain_chars():
    stats = collections.Counter()
    # Mixed +.suffix and bare exact domain in _Domain.txt
    mixed = "+.0x0.st\nexample.com\n_dmarc.example.org\n中国.cn\nxn--fiqs8s\n"
    fmt = gen.sniff_format("0x0_Domain.txt", mixed)
    assert fmt == "domainset", f"expected domainset, got {fmt}"
    rules = gen._PARSERS[fmt](mixed, "test", stats)
    assert gen.Rule("DOMAIN-SUFFIX", "0x0.st") in rules
    assert gen.Rule("DOMAIN", "example.com") in rules
    assert gen.Rule("DOMAIN", "_dmarc.example.org") in rules
    assert gen.Rule("DOMAIN", "中国.cn") in rules
    assert gen.Rule("DOMAIN", "xn--fiqs8s") in rules
    assert all("+" not in r.value for r in rules), f"+ leaked: {rules}"

    # Pure +.suffix lines at file start followed by exact domain after line 20
    many_plus = "\n".join(f"+.sub{i}.example.net" for i in range(25)) + "\nexact.only.org\n"
    fmt2 = gen.sniff_format("Test_Domain.txt", many_plus)
    assert fmt2 == "domainset", f"expected domainset, got {fmt2}"
    rules2 = gen._PARSERS[fmt2](many_plus, "test", stats)
    assert gen.Rule("DOMAIN-SUFFIX", "sub0.example.net") in rules2
    assert gen.Rule("DOMAIN", "exact.only.org") in rules2

    # Pure bare-domain _Domain.txt (fork style, no +. lines) routes to
    # bare_domain, i.e. suffix semantics (F1-02)
    bare = "example.com\nsub.example.org\n.windows.net\n"
    fmt3 = gen.sniff_format("China_Domain.txt", bare)
    assert fmt3 == "bare_domain", f"expected bare_domain, got {fmt3}"
    rules3 = gen._PARSERS[fmt3](bare, "test", stats)
    assert gen.Rule("DOMAIN-SUFFIX", "example.com") in rules3
    assert gen.Rule("DOMAIN-SUFFIX", "sub.example.org") in rules3
    assert gen.Rule("DOMAIN-SUFFIX", "windows.net") in rules3


def test_sukkaw_removal_exemption():
    """B3-03: one-time exemption for the intentional SukkaW removal
    (2026-12-03, accepted loss of 10,214 rules). The four services whose
    rules were mostly SukkaW-only (CDN, Download, Speedtest, Gamedownload)
    pass the regression check exactly once -- on the rebuild where the
    old build still lists sukkaw and the new one does not. A
    non-exempted service with the same drop still fails, and the
    exemption stops firing once sukkaw is gone from the old build too."""
    tmp = tempfile.mkdtemp(prefix="sukkaw-removal-")
    try:
        old_dir = os.path.join(tmp, "old")
        new_dir = os.path.join(tmp, "new")
        # (service, old_total, new_total, old_sources, new_sources)
        cases = [
            ("CDN", 4701, 3, "quixoticheart, sukkaw", "quixoticheart"),
            ("Download", 1984, 14, "acl4ssr, fork, lmfirefly, sukkaw",
             "acl4ssr, fork, lmfirefly"),
            ("Speedtest", 3580, 71, "dlc, fork, quixoticheart, sukkaw",
             "dlc, fork, quixoticheart"),
            ("Gamedownload", 55, 20, "acl4ssr, sukkaw", "acl4ssr"),
            # Control: same >50% drop, no sukkaw involved -- must fail.
            ("Victim", 100, 10, "acl4ssr", "acl4ssr"),
        ]
        for service, old_total, new_total, old_src, new_src in cases:
            _write_lines(
                os.path.join(old_dir, "Shadowrocket", service,
                             f"{service}.list"),
                [f"# NAME: {service}", f"# TOTAL: {old_total}",
                 f"# SOURCES: {old_src}",
                 "DOMAIN-SUFFIX,example.com"])
            _write_lines(
                os.path.join(new_dir, "Shadowrocket", service,
                             f"{service}.list"),
                [f"# NAME: {service}", f"# TOTAL: {new_total}",
                 f"# SOURCES: {new_src}",
                 "DOMAIN-SUFFIX,example.com"])
        failures, report = ver.check_regression(new_dir, old_dir)
        assert len(failures) == 1, f"expected exactly 1 failure: {failures}"
        assert "Victim" in failures[0], \
            f"control service not flagged: {failures}"
        for service in ("CDN", "Download", "Speedtest", "Gamedownload"):
            assert service not in failures[0], \
                f"{service} wrongly flagged: {failures}"
        joined = "\n".join(report)
        for service in ("CDN", "Download", "Speedtest", "Gamedownload"):
            assert service in joined, \
                f"{service} exemption not reported"

        # Second rebuild: sukkaw already gone from the old build, so the
        # exemption must NOT fire again -- a further drop fails.
        old2_dir = os.path.join(tmp, "old2")
        new2_dir = os.path.join(tmp, "new2")
        _write_lines(
            os.path.join(old2_dir, "Shadowrocket", "CDN", "CDN.list"),
            ["# NAME: CDN", "# TOTAL: 3", "# SOURCES: quixoticheart",
             "DOMAIN-SUFFIX,example.com"])
        _write_lines(
            os.path.join(new2_dir, "Shadowrocket", "CDN", "CDN.list"),
            ["# NAME: CDN", "# TOTAL: 1", "# SOURCES: quixoticheart",
             "DOMAIN-SUFFIX,example.com"])
        failures2, _report2 = ver.check_regression(new2_dir, old2_dir)
        assert failures2, "exemption fired twice -- must be one-time"
        assert "CDN" in failures2[0], \
            f"CDN drop not flagged on second rebuild: {failures2}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_parse_list_text():
    stats = collections.Counter()
    # Bare line without a dot is junk, not a suffix (B2-04)
    rules = gen.parse_list_text("example.com\nstrayword\n# comment\n",
                                "test", stats)
    assert gen.Rule("DOMAIN-SUFFIX", "example.com") in rules
    assert all(r.value != "strayword" for r in rules)
    # Surge merged ASN line
    rules2 = gen.parse_list_text(
        "OR,((IP-ASN,4134,no-resolve),(IP-ASN,4837,no-resolve))\n",
        "test", stats)
    assert gen.Rule("IP-ASN", "4134") in rules2
    assert gen.Rule("IP-ASN", "4837") in rules2
    # PROCESS-NAME trailing policy is stripped (B2-05)
    rules3 = gen.parse_list_text("PROCESS-NAME,mstsc.exe,RemoteDesktop\n",
                                 "test", stats)
    assert gen.Rule("PROCESS-NAME", "mstsc.exe") in rules3


def test_parse_qx_text():
    stats = collections.Counter()
    # Trailing inline comment is stripped (B2-06)
    text = ("HOST-SUFFIX,example.com,Telegram # official\n"
            "HOST,exact.org,Telegram\n")
    rules = gen.parse_qx_text(text, "test", stats)
    assert gen.Rule("DOMAIN-SUFFIX", "example.com") in rules
    assert gen.Rule("DOMAIN", "exact.org") in rules
    assert all("#" not in r.value for r in rules)
    # Invalid URL-REGEX is dropped (B2-06)
    rules2 = gen.parse_qx_text(
        "URL-REGEX,^https?://ads\\.,REJECT\nURL-REGEX,(unclosed,REJECT\n",
        "test", stats)
    assert gen.Rule("URL-REGEX", "^https?://ads\\.") in rules2
    assert len([r for r in rules2 if r.rtype == "URL-REGEX"]) == 1
    # QX has no PROCESS-NAME type: such lines are skipped, not misread
    rules3 = gen.parse_qx_text("PROCESS-NAME,ToDesk.exe,RemoteDesktop\n",
                               "test", stats)
    assert not rules3


def test_china_denylist():
    ms = gen.Rule("DOMAIN-SUFFIX", "ms")
    assert gen.is_service_rule_denied("China", ms)
    assert gen.is_service_rule_denied("ChinaMax", ms)
    assert not gen.is_service_rule_denied(
        "China", gen.Rule("DOMAIN-SUFFIX", "aka.ms"))
    assert gen.is_service_rule_denied(
        "China", gen.Rule("DOMAIN-KEYWORD", "beplay"))
    assert gen.is_service_rule_denied(
        "China", gen.Rule("DOMAIN-SUFFIX", "kimi.ai"))
    assert gen.is_service_rule_denied(
        "China", gen.Rule("DOMAIN-SUFFIX", "google.com"))
    assert not gen.is_service_rule_denied(
        "China", gen.Rule("DOMAIN-SUFFIX", "microsoft.com"))
    assert not gen.is_service_rule_denied(
        "Google", gen.Rule("DOMAIN-SUFFIX", "google.com"))


def test_service_name_normalization():
    assert gen.normalize_service("AppleTvplus") == "AppleTV"
    assert gen.normalize_service("Disneyplus") == "Disney"
    assert gen.normalize_service("X") == "Twitter"
    assert gen.normalize_service("Youku&Tudou") == "Youku"
    assert gen.normalize_service("Kugou&kuwo") == "KugouKuwo"
    assert gen.normalize_service("ProxyGFWlist") == "ProxyGFWlist"
    assert gen.service_from_filename("proxygfwlist.list") == "ProxyGFWlist"
    # Separator spellings join to the same form and must merge too:
    # the DLC category is "apple-tvplus", not "appletvplus".
    assert gen.normalize_service("apple-tvplus") == "AppleTV"
    assert gen.normalize_service("apple_tvplus") == "AppleTV"
    assert gen.normalize_service("youku-tudou") == "Youku"
    assert gen.normalize_service("proxy-gfwlist") == "ProxyGFWlist"
    assert gen.normalize_service("disney-plus") == "Disney"


def test_surge_asn_threshold_and_clash_wildcard():
    # 16 ASNs stay as individual lines (B2-03); 2 merge into one OR line
    many = {gen.Rule("IP-ASN", str(1000 + i)) for i in range(16)}
    lines = gen.emit_list(many, "Test", "Surge", False, "2026-12-02",
                          ["test"])
    assert not any(ln.startswith("OR,(") for ln in lines)
    assert sum(1 for ln in lines if ln.startswith("IP-ASN,")) == 16
    few = {gen.Rule("IP-ASN", "4134"), gen.Rule("IP-ASN", "4837")}
    lines2 = gen.emit_list(few, "Test", "Surge", False, "2026-12-02",
                           ["test"])
    assert any(ln.startswith("OR,((") for ln in lines2)
    # Pure *.domain stays DOMAIN-WILDCARD for Clash (B2-07)
    rules = {gen.Rule("DOMAIN-WILDCARD", "*.example.com")}
    out = gen._normalize_clash_rules(rules, gen.PLATFORM_TYPES["Clash"])
    assert gen.Rule("DOMAIN-WILDCARD", "*.example.com") in out


def test_wildcard_to_domain_regex():
    import re
    cases = {
        # TLD wildcard (note: `*` crosses dots, as in the original glob,
        # so apple.com.evil.org.evil also matches -- same as Shadowrocket)
        "apple.*": (r"^apple\..*$", ["apple.com", "apple.co.uk"],
                    ["xapple.com"]),
        "amazon.*": (r"^amazon\..*$", ["amazon.cn"], ["amazon"]),
        "youtube.*": (r"^youtube\..*$", ["youtube.com"], ["youtube"]),
        # Infix wildcard
        "*-content.icloud.com.cn": (
            r"^.*\-content\.icloud\.com\.cn$",
            ["a-content.icloud.com.cn"],
            ["content.icloud.com.cn", "a-content.icloud.com"]),
        # Single-character wildcard
        "dc?livedazn.akamaized.net": (
            r"^dc.livedazn\.akamaized\.net$",
            ["dc1livedazn.akamaized.net"],
            ["dclivedazn.akamaized.net", "dc12livedazn.akamaized.net"]),
        # Prefix wildcard inside a label
        "init*.push.apple.com": (
            r"^init.*\.push\.apple\.com$",
            ["init1.push.apple.com", "init.push.apple.com"],
            ["xinit.push.apple.com", "init.push.apple.com.evil"]),
        "aboutamazon*": (r"^aboutamazon.*$", ["aboutamazon.com"],
                         ["xaboutamazon.com"]),
        "netflixdnstest*.com": (
            r"^netflixdnstest.*\.com$",
            ["netflixdnstest1.com", "netflixdnstest.com"],
            ["netflixdnstest.org"]),
        # Mid-label / multi-wildcard
        "appleworldwidedeveloper.*.net": (
            r"^appleworldwidedeveloper\..*\.net$",
            ["appleworldwidedeveloper.foo.net"],
            ["appleworldwidedeveloper.net"]),
        "apple.com.*": (r"^apple\.com\..*$", ["apple.com.au"],
                        ["apple.com", "apple.org"]),
        "youtube.*.*": (r"^youtube\..*\..*$",
                        ["youtube.a.b", "youtube.co.uk"],
                        ["youtube.com"]),
        "windows-*.net": (r"^windows\-.*\.net$",
                          ["windows-11.net"], ["windows.net"]),
        "youtubego.co.*": (r"^youtubego\.co\..*$",
                           ["youtubego.co.jp"], ["youtubego.com"]),
    }
    for pattern, (expected, should_match, should_not_match) in cases.items():
        got = gen.wildcard_to_domain_regex(pattern)
        assert got == expected, f"{pattern}: got {got}, want {expected}"
        rx = re.compile(got)
        for dom in should_match:
            assert rx.match(dom), f"{got} should match {dom}"
        for dom in should_not_match:
            assert not rx.match(dom), f"{got} should not match {dom}"


def test_emit_singbox_json_wildcard():
    import json
    rules = {
        gen.Rule("DOMAIN", "example.com"),
        gen.Rule("DOMAIN-WILDCARD", "apple.*"),
        gen.Rule("DOMAIN-WILDCARD", "dc?livedazn.akamaized.net"),
        gen.Rule("URL-REGEX", r"^https?://ads\."),
        gen.Rule("IP-ASN", "4134"),
    }
    lines = gen.emit_singbox_json(rules, "Test")
    data = json.loads("\n".join(lines))
    assert data["version"] == 1
    rule = data["rules"][0]
    assert rule["domain"] == ["example.com"]
    assert rule["domain_regex"] == [
        "^apple\\..*$", "^dc.livedazn\\.akamaized\\.net$"]
    assert "ip_cidr" not in rule  # IP-ASN still dropped
    # URL-REGEX is still dropped; a wildcard-only service still emits
    only_wild = {gen.Rule("DOMAIN-WILDCARD", "youtube.*")}
    lines2 = gen.emit_singbox_json(only_wild, "Test2")
    data2 = json.loads("\n".join(lines2))
    assert data2["rules"][0]["domain_regex"] == ["^youtube\\..*$"]


def test_sample_limit():
    assert ver._sample_limit(100) == 300
    assert ver._sample_limit(110629) == 1106
    assert ver._sample_limit(500000) == 3000


def test_verify_singbox_domain_regex():
    import json
    tmp = tempfile.mkdtemp(prefix="synlence_verify_regex_")
    try:
        # Minimal fixture: one service with a Shadowrocket list + a
        # SingBox JSON. A bad domain_regex must be flagged (B3-02);
        # a good one must pass Check 4 silently.
        _write_lines(os.path.join(tmp, "Shadowrocket/Svc/Svc.list"), [
            "# NAME: Svc", "# TOTAL: 1", "# SOURCES: test",
            "DOMAIN-SUFFIX,example.com",
        ])
        good = {"version": 1, "rules": [{"domain": ["example.com"],
                                          "domain_regex": ["^apple\\..*$"]}]}
        os.makedirs(os.path.join(tmp, "SingBox/Svc"), exist_ok=True)
        with open(os.path.join(tmp, "SingBox/Svc/Svc.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(good, fh)
        failures, _report = ver.check_platform_integrity(tmp)
        assert not [f for f in failures if "SingBox" in f], failures
        bad = {"version": 1, "rules": [{"domain_regex": ["^(unclosed"]}]}
        with open(os.path.join(tmp, "SingBox/Svc/Svc.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(bad, fh)
        failures2, _report2 = ver.check_platform_integrity(tmp)
        assert any("SingBox" in f and "domain_regex" in f
                   for f in failures2), failures2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_end_to_end_pipeline_and_verifier():
    tmp = tempfile.mkdtemp(prefix="synlence_test_")
    try:
        base_dir = os.path.join(tmp, "base_rule")
        skel_dir = os.path.join(tmp, "skeleton")
        refine_dir = os.path.join(tmp, "refine")
        src_dir = os.path.join(tmp, "source")
        old_dir = os.path.join(tmp, "old_rules")
        out_dir = os.path.join(tmp, "new_rules")
        out_dir2 = os.path.join(tmp, "new_rules_2")

        # 1. Populate fork base (including polluted China, iQIYIIntl, AppleHardware,
        # ChinaASN, MOOMusic, RemoteDesktop, ChinaMedia, ChinaMax, etc.)
        _write_lines(os.path.join(base_dir, "Shadowrocket/China/China.list"), [
            "DOMAIN-SUFFIX,baidu.com",
            "DOMAIN-SUFFIX,ms",
            "DOMAIN-SUFFIX,microsoft.com",
            "DOMAIN-SUFFIX,windows.net",
            "DOMAIN-KEYWORD,microsoft",
            "DOMAIN-KEYWORD,officecdn",
            "DOMAIN-KEYWORD,beplay",
            "DOMAIN-SUFFIX,kimi.com",
            "DOMAIN-SUFFIX,moonshot.cn",
            "DOMAIN-SUFFIX,iqiyi.com",
        ])
        for deriv in ("ChinaMax", "ChinaMaxNoIP", "ChinaNoMedia", "ChinaMaxNoMedia", "ChinaTest"):
            _write_lines(os.path.join(base_dir, f"Shadowrocket/{deriv}/{deriv}.list"), [
                "DOMAIN-SUFFIX,baidu.com",
            ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/ChinaMedia/ChinaMedia.list"), [
            "DOMAIN-SUFFIX,iqiyi.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/Iqiyi/Iqiyi.list"), [
            "DOMAIN-SUFFIX,iqiyi.com",
            "DOMAIN-SUFFIX,71.am",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/iQIYIIntl/iQIYIIntl.list"), [
            "DOMAIN-SUFFIX,iq.com",
            "DOMAIN-SUFFIX,intl.iqiyi.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/Apple/Apple.list"), [
            "DOMAIN-SUFFIX,apple.com",
            "DOMAIN-SUFFIX,appleid.com",
            "DOMAIN-SUFFIX,icloud.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/PayPal/PayPal.list"), [
            "DOMAIN-SUFFIX,paypal.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/AppleFirmware/AppleFirmware.list"), [
            "DOMAIN-SUFFIX,appleid.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/AppleHardware/AppleHardware.list"), [
            "DOMAIN-SUFFIX,applestore.com",
            "DOMAIN-SUFFIX,applecare.cc",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/ChinaASN/ChinaASN.list"), [
            "IP-ASN,4134,no-resolve",
            "IP-ASN,4837,no-resolve",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/MOOMusic/MOOMusic.list"), [
            "USER-AGENT,TencentMidasConnect*",
        ])
        _write_lines(os.path.join(base_dir, "Surge/RemoteDesktop/RemoteDesktop.list"), [
            "PROCESS-NAME,mstsc.exe",
            "PROCESS-NAME,ToDesk.exe",
        ])

        # 2. Populate skeleton (DLC + GeoIP including canary services, Test, and cold GeoIPs)
        canary_dlc = {
            "category-ai-!cn": ["DOMAIN-SUFFIX,openai.com", "DOMAIN-SUFFIX,chatgpt.com",
                                "DOMAIN-SUFFIX,anthropic.com", "DOMAIN-SUFFIX,claude.ai",
                                "DOMAIN,gemini.google.com", "DOMAIN-SUFFIX,x.ai",
                                "DOMAIN-SUFFIX,grok.com", "DOMAIN-SUFFIX,perplexity.ai",
                                "DOMAIN-SUFFIX,cursor.com", "DOMAIN-SUFFIX,kimi.ai",
                                "DOMAIN-SUFFIX,moonshot.ai", "DOMAIN-SUFFIX,minimax.io",
                                "DOMAIN-SUFFIX,qoder.com"],
            "apple-update": ["DOMAIN-SUFFIX,mesu.apple.com", "DOMAIN-SUFFIX,appldnld.apple.com"],
            "telegram": ["DOMAIN-SUFFIX,telegram.org", "DOMAIN-SUFFIX,t.me"],
            "google": ["DOMAIN-SUFFIX,google.com", "DOMAIN-SUFFIX,youtube.com",
                       "DOMAIN-SUFFIX,googlevideo.com"],
            "youtube": ["DOMAIN-SUFFIX,youtube.com"],
            "netflix": ["DOMAIN-SUFFIX,netflix.com"],
            "github": ["DOMAIN-SUFFIX,github.com"],
            "openai": ["DOMAIN-SUFFIX,openai.com"],
            "microsoft": ["DOMAIN-SUFFIX,microsoft.com"],
            "twitter": ["DOMAIN-SUFFIX,twitter.com"],
            "cloudflare": ["DOMAIN-SUFFIX,cloudflare.com"],
            "amazon": ["DOMAIN-SUFFIX,amazon.com"],
            "facebook": ["DOMAIN-SUFFIX,facebook.com"],
            "instagram": ["DOMAIN-SUFFIX,instagram.com"],
            "spotify": ["DOMAIN-SUFFIX,spotify.com"],
            "steam": ["DOMAIN-SUFFIX,steampowered.com"],
            "paypal": ["DOMAIN-SUFFIX,paypal.com"],
            "test": ["DOMAIN,test.example.com"],
            # 0x0 (B3-03 follow-up): single DLC rule, must be excluded.
            "0x0": ["DOMAIN-SUFFIX,0x0.st"],
        }
        for cat, lines in canary_dlc.items():
            _write_lines(os.path.join(skel_dir, f"geosite/shadowrocket/{cat}.list"), lines)

        for code, cidr in (
            ("cn", "IP-CIDR,223.5.5.0/24,no-resolve"),
            ("hk", "IP-CIDR,203.80.96.0/24,no-resolve"),
            ("us", "IP-CIDR,8.8.8.0/24,no-resolve"),
            ("ad", "IP-CIDR,194.158.64.0/19,no-resolve"),
            ("za", "IP-CIDR,196.4.0.0/16,no-resolve"),
            ("test", "IP-CIDR,127.0.0.0/8,no-resolve"),
        ):
            _write_lines(os.path.join(skel_dir, f"geoip/shadowrocket/{code}.list"), [cidr])

        # 3. Populate all required refine sources + LM-Firefly
        _write_lines(os.path.join(refine_dir, "acl4ssr/Iqiyihmt.list"), [
            "DOMAIN-SUFFIX,iq.com",
            "DOMAIN,cache.video.iqiyi.com",
        ])
        _write_lines(os.path.join(refine_dir, "acl4ssr/RemoteDesktop.list"), [
            "PROCESS-NAME,mstsc.exe",
        ])
        _write_lines(os.path.join(refine_dir, "loyalsoldier/direct.txt"), [
            ".baidu.com",
            ".kimi.ai",
            ".moonshot.ai",
            ".minimax.io",
            ".qoder.com",
        ])
        _write_lines(os.path.join(refine_dir, "loyalsoldier/gfw.txt"), [".google.com"])
        _write_lines(os.path.join(refine_dir, "quixoticheart/direct-need-to-remove.list"), [
            "HOST-SUFFIX,bad-example.com",
        ])
        _write_lines(os.path.join(refine_dir, "quixoticheart/telegram.list"), [
            "HOST-SUFFIX,t.me,Telegram",
        ])
        _write_lines(os.path.join(refine_dir, "gfwlist/gfwlist.txt"), [
            "W0F1dG9Qcm94eSAwLjIuOV0KfHxnb29nbGUuY29tCg==",
        ])
        _write_lines(os.path.join(refine_dir, "lmfirefly/Global-Services/iQIYI-Intl.list"), [
            "PROCESS-NAME,com.iqiyi.i18n",
            "DOMAIN-SUFFIX,iq.com",
            "DOMAIN-SUFFIX,inter.iqiyi.com",
        ])
        _write_lines(os.path.join(refine_dir, "lmfirefly/Apple/AppleFirmware.list"), [
            "DOMAIN-SUFFIX,appleid.com",
        ])

        # 4. Handmade source/ (F1-01: the three Microsoft shortener suffixes
        # live here, not in the fork base, so the .ms narrowing keeps them)
        _write_lines(os.path.join(src_dir, "China.list"), [
            "DOMAIN-SUFFIX,people.com.cn",
            "DOMAIN-SUFFIX,aka.ms",
            "DOMAIN-SUFFIX,1drv.ms",
            "DOMAIN-SUFFIX,sfx.ms",
        ])
        _write_lines(os.path.join(src_dir, "GFW.list"), ["DOMAIN-SUFFIX,nytimes.com"])

        # 5. Simulate legacy old_dir (bloated AppleFirmware/Hardware, polluted iQIYIIntl,
        # cold GeoIP AD/ZA, and 0-rule Shadowrocket/RemoteDesktop)
        rc = gen.main([
            "--base-dir", base_dir,
            "--skeleton-dir", skel_dir,
            "--refine-dir", refine_dir,
            "--source-dir", src_dir,
            "--out-dir", old_dir,
            "--date", "2026-12-01",
            "--base-date", "2026-10-27",
        ])
        assert rc == 0
        # Inject simulated pre-fix state into old_dir to verify transition check_regression!
        _write_lines(os.path.join(old_dir, "Shadowrocket/AD/AD.list"), [
            "# NAME: AD", "# TOTAL: 1", "# SOURCES: geoip", "IP-CIDR,194.158.64.0/19,no-resolve",
        ])
        _write_lines(os.path.join(old_dir, "Shadowrocket/ZA/ZA.list"), [
            "# NAME: ZA", "# TOTAL: 1", "# SOURCES: geoip", "IP-CIDR,196.4.0.0/16,no-resolve",
        ])
        _write_lines(os.path.join(old_dir, "Shadowrocket/RemoteDesktop/RemoteDesktop.list"), [
            "# NAME: RemoteDesktop", "# TOTAL: 0", "# SOURCES: acl4ssr, fork",
        ])
        _write_lines(os.path.join(old_dir, "Shadowrocket/AppleFirmware/AppleFirmware.list"), [
            "# NAME: AppleFirmware", "# TOTAL: 1618", "# SOURCES: dlc, fork, sukkaw",
            "DOMAIN-SUFFIX,apple.com",
        ])
        _write_lines(os.path.join(old_dir, "Shadowrocket/AppleHardware/AppleHardware.list"), [
            "# NAME: AppleHardware", "# TOTAL: 1618", "# SOURCES: dlc, fork, sukkaw",
            "DOMAIN-SUFFIX,apple.com",
        ])
        _write_lines(os.path.join(old_dir, "Shadowrocket/iQIYIIntl/iQIYIIntl.list"), [
            "# NAME: iQIYIIntl", "# TOTAL: 64", "# SOURCES: acl4ssr, dlc, fork",
            "DOMAIN-SUFFIX,iqiyi.com",
        ])

        # 6. Run generator (transition build) + verifier
        rc = gen.main([
            "--base-dir", base_dir,
            "--skeleton-dir", skel_dir,
            "--refine-dir", refine_dir,
            "--source-dir", src_dir,
            "--out-dir", out_dir,
            "--old-dir", old_dir,
            "--date", "2026-12-02",
            "--base-date", "2026-10-27",
        ])
        assert rc == 0
        vrc = ver.main([
            "--new-dir", out_dir,
            "--old-dir", old_dir,
            "--skeleton-dir", skel_dir,
            "--refine-dir", refine_dir,
            "--source-dir", src_dir,
        ])
        assert vrc == 0, "verifier failed on transition build!"

        # 7. Assert exact business invariants on out_dir
        china_txt = open(os.path.join(out_dir, "Shadowrocket/China/China.list"), encoding="utf-8").read()
        assert "DOMAIN-SUFFIX,ms\n" not in china_txt
        assert "DOMAIN-KEYWORD,beplay" not in china_txt
        assert "kimi.ai" not in china_txt
        assert "moonshot.ai" not in china_txt
        assert "minimax.io" not in china_txt
        assert "qoder.com" not in china_txt
        # Microsoft & domestic Kimi/Moonshot preserved!
        assert "DOMAIN-SUFFIX,microsoft.com" in china_txt
        assert "DOMAIN-KEYWORD,microsoft" in china_txt
        assert "DOMAIN-SUFFIX,windows.net" in china_txt
        assert "DOMAIN-SUFFIX,aka.ms" in china_txt
        assert "DOMAIN-SUFFIX,1drv.ms" in china_txt
        assert "DOMAIN-SUFFIX,sfx.ms" in china_txt
        assert "DOMAIN-SUFFIX,kimi.com" in china_txt
        assert "DOMAIN-SUFFIX,moonshot.cn" in china_txt

        # Excluded junk & cold GeoIP absent
        for dropped in ("DirectNeedToRemove", "Test", "ChinaTest", "AD", "ZA", "0x0"):
            assert not os.path.exists(os.path.join(out_dir, "Shadowrocket", dropped)), dropped
        # Whitelisted GeoIP kept, without empty _Domain.txt
        for kept_geo in ("CN", "HK", "US"):
            assert os.path.isfile(os.path.join(out_dir, f"Shadowrocket/{kept_geo}/{kept_geo}.list"))
            assert not os.path.exists(os.path.join(out_dir, f"Clash/{kept_geo}/{kept_geo}_Domain.txt"))
            assert not os.path.exists(os.path.join(out_dir, f"Clash/{kept_geo}/{kept_geo}_Domain.yaml"))

        # Empty shell interception across platforms
        assert not os.path.exists(os.path.join(out_dir, "Shadowrocket/RemoteDesktop"))
        assert not os.path.exists(os.path.join(out_dir, "Egern/RemoteDesktop"))
        assert os.path.isfile(os.path.join(out_dir, "Surge/RemoteDesktop/RemoteDesktop.list"))
        assert os.path.isfile(os.path.join(out_dir, "SingBox/RemoteDesktop/RemoteDesktop.json"))
        assert not os.path.exists(os.path.join(out_dir, "SingBox/ChinaASN"))
        assert not os.path.exists(os.path.join(out_dir, "SingBox/MOOMusic"))
        assert not os.path.exists(os.path.join(out_dir, "Clash/MOOMusic"))
        assert os.path.isfile(os.path.join(out_dir, "Stash/MOOMusic/MOOMusic.yaml"))

        # AppleFirmware & iQIYIIntl semantics
        af_txt = open(os.path.join(out_dir, "Shadowrocket/AppleFirmware/AppleFirmware.list"), encoding="utf-8").read()
        assert "DOMAIN-SUFFIX,mesu.apple.com" in af_txt
        assert "appleid.com" not in af_txt
        iq_txt = open(os.path.join(out_dir, "Shadowrocket/iQIYIIntl/iQIYIIntl.list"), encoding="utf-8").read()
        assert "DOMAIN-SUFFIX,iq.com" in iq_txt
        assert "DOMAIN-SUFFIX,inter.iqiyi.com" in iq_txt
        assert "DOMAIN-SUFFIX,iqiyi.com" not in iq_txt

        # 8. Steady-state zero-diff rebuild check (day +1 with no upstream changes)
        rc2 = gen.main([
            "--base-dir", base_dir,
            "--skeleton-dir", skel_dir,
            "--refine-dir", refine_dir,
            "--source-dir", src_dir,
            "--out-dir", out_dir2,
            "--old-dir", out_dir,
            "--date", "2026-12-03",
            "--base-date", "2026-10-27",
        ])
        assert rc2 == 0
        assert open(os.path.join(out_dir, "state.json"), "rb").read() == open(
            os.path.join(out_dir2, "state.json"), "rb").read(), "zero-diff state.json broken!"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_dedup_aliases_and_short_names():
    # Dedup aliases (2026-12-03): dropped names resolve to the kept
    # fork name, in both hyphenated-stem and joined spellings.
    assert gen.normalize_service("google-gemini") == "Gemini"
    assert gen.normalize_service("googlegemini") == "Gemini"
    assert gen.normalize_service("google-deepmind") == "Gemini"
    assert gen.normalize_service("googledeepmind") == "Gemini"
    assert gen.normalize_service("GoogleGemini") == "Gemini"
    assert gen.normalize_service("GoogleDeepmind") == "Gemini"
    assert gen.normalize_service("mailru-group") == "Mailru"
    assert gen.normalize_service("category-ai-chat-!cn") == "AI"
    assert gen.normalize_service("category-web-archive") == "Archive"
    assert gen.normalize_service("talkatone") == "Voip"
    assert gen.normalize_service("governmentcn") == "GovCN"
    assert gen.normalize_service("government-cn") == "GovCN"
    assert gen.normalize_service("apple-update") == "AppleFirmware"
    assert gen.normalize_service("anthropic") == "Claude"
    assert gen.normalize_service("claudeai") == "Claude"
    assert gen.normalize_service("ubisoft") == "UBI"
    assert gen.normalize_service("jd") == "JingDong"
    assert gen.normalize_service("cryptocurrency") == "Crypto"
    assert gen.normalize_service("hbousa") == "HBO"
    assert gen.normalize_service("huluusa") == "Hulu"
    assert gen.normalize_service("hkopentv") == "CableTV"
    assert gen.normalize_service("paramountplus") == "CBS"
    assert gen.normalize_service("chunyou") == "4399"
    assert gen.normalize_service("private") == "Lan"
    # Category prefix strip (no alias needed: the stripped name is the
    # kept service, merged case-insensitively by _add_rules).
    assert gen.normalize_service("category-games-!cn") == "Games"
    assert gen.normalize_service("category-cas") == "Cas"
    assert gen.normalize_service("category-stun") == "Stun"
    assert gen.normalize_service("category-emby") == "Emby"
    assert gen.normalize_service("category-porn") == "Porn"
    assert gen.normalize_service("category-speedtest") == "Speedtest"
    assert gen.normalize_service("category-bank-cn") == "BankCn"
    assert gen.normalize_service("category-voip") == "Voip"
    assert gen.normalize_service("category-cdn-!cn") == "Cdn"
    assert gen.normalize_service("category-scholar-!cn") == "Scholar"
    # "!cn" suffix strip.
    assert gen.normalize_service("bytedance-ai-!cn") == "BytedanceAi"
    assert gen.normalize_service("category-ai-!cn") == "AI"
    assert gen.normalize_service("geolocation-!cn") == "Geolocation"
    assert gen.normalize_service("tld-!cn") == "Tld"
    assert gen.normalize_service("category-netdisk-!cn") == "Netdisk"
    # Excluded names keep their full form (no strip): the ad removal
    # must not come back as "Ads".
    assert gen.normalize_service("category-ads") == "CategoryAds"
    assert gen.normalize_service("category-telemetry") == "CategoryTelemetry"
    assert gen.normalize_service("category-httpdns-cn") == "CategoryHttpdnsCn"
    # Joined spellings (old service names) normalise to the same kept
    # name as the hyphenated DLC stem.
    assert gen.normalize_service("CategoryAcg") == "Acg"
    assert gen.normalize_service("CategoryCas") == "Cas"
    assert gen.normalize_service("CategoryRu") == "Russia"
    assert gen.normalize_service("CategoryIr") == "Iran"
    assert gen.normalize_service("CategoryTm") == "Turkmenistan"
    assert gen.normalize_service("CategoryBankCn") == "Bankcn"
    assert gen.normalize_service("CategoryGames!cn") == "Games"


def test_load_base_dedup():
    # A kept target's own fork snapshot is skipped, its component's
    # fork snapshot merges in, and an excluded name is dropped.
    tmp = tempfile.mkdtemp(prefix="synlence_test_base_")
    try:
        base_dir = os.path.join(tmp, "base")
        _write_lines(os.path.join(base_dir, "Shadowrocket/UBI/UBI.list"), [
            "DOMAIN-SUFFIX,ubi.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/Ubisoft/Ubisoft.list"), [
            "DOMAIN-SUFFIX,ubisoft.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/ChunYou/ChunYou.list"), [
            "DOMAIN-SUFFIX,4399.com",
        ])
        _write_lines(os.path.join(base_dir, "Shadowrocket/4399/4399.list"), [
            "DOMAIN-SUFFIX,4399.com",
        ])
        services = {}
        stats = collections.Counter()
        gen.load_base(services, base_dir, stats)
        assert "UBI" in services
        vals = {r.value for r in services["UBI"]["rules"]}
        assert "ubisoft.com" in vals
        assert "ubi.com" not in vals
        assert "ChunYou" not in services
        assert "4399" in services
        assert "4399.com" in {r.value for r in services["4399"]["rules"]}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_rules_match_ignores_header():
    tmp = tempfile.mkdtemp()
    try:
        old_dir = os.path.join(tmp, "old")
        _write_lines(os.path.join(old_dir, "Shadowrocket/Alpha/Alpha.list"), [
            "# NAME: Alpha",
            "# UPDATED: 2026-12-02",
            "# TOTAL: 1",
            "DOMAIN-SUFFIX,a.com",
        ])
        base = [
            "# NAME: Alpha",
            "# DESC: something new",
            "# UPDATED: 2026-12-03",
            "# TOTAL: 1",
            "",
            "DOMAIN-SUFFIX,a.com",
        ]
        key = os.path.join("Shadowrocket", "Alpha", "Alpha.list")
        # Same rules, different header (new DESC, blank line, new dates).
        assert gen._rules_match_dir(old_dir, {key: base})
        # A rule change is still detected.
        assert not gen._rules_match_dir(old_dir, {key: base + [
            "DOMAIN-SUFFIX,b.com",
        ]})
        # A missing file is still detected.
        assert not gen._rules_match_dir(old_dir, {
            key: base,
            os.path.join("Shadowrocket", "Alpha", "Alpha_Resolve.list"): [
                "DOMAIN-SUFFIX,a.com",
            ],
        })
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_dates_follow_rules_not_header():
    tmp = tempfile.mkdtemp()
    try:
        def svc():
            return {"Alpha": {"rules": {gen.Rule("DOMAIN-SUFFIX", "a.com")},
                              "sources": {"dlc"}}}
        stats = collections.Counter()
        d1 = os.path.join(tmp, "d1")
        gen.build(svc(), d1, ["Shadowrocket"], "2026-12-02", stats,
                  base_date="2026-10-27", meta={})
        p1 = os.path.join(d1, "Shadowrocket/Alpha/Alpha.list")
        assert "# UPDATED: 2026-12-02" in open(p1, encoding="utf-8").read()
        # Header-only change (new DESC) on day +1: dates must stay.
        gen.SERVICE_DESCRIPTIONS["Alpha"] = "a new description"
        try:
            d2 = os.path.join(tmp, "d2")
            gen.build(svc(), d2, ["Shadowrocket"], "2026-12-03", stats,
                      base_date="2026-10-27", meta={}, old_dir=d1)
            txt2 = open(os.path.join(d2, "Shadowrocket/Alpha/Alpha.list"),
                        encoding="utf-8").read()
            assert "# UPDATED: 2026-12-02" in txt2
            assert "# DESC: a new description" in txt2
            # Recovery: build without old_dir (dates reset to the build
            # date), then rebuild with date-dir pointing at d1: the
            # accurate dates come back.
            d3 = os.path.join(tmp, "d3")
            gen.build(svc(), d3, ["Shadowrocket"], "2026-12-03", stats,
                      base_date="2026-10-27", meta={})
            txt3 = open(os.path.join(d3, "Shadowrocket/Alpha/Alpha.list"),
                        encoding="utf-8").read()
            assert "# UPDATED: 2026-12-03" in txt3
            d4 = os.path.join(tmp, "d4")
            gen.build(svc(), d4, ["Shadowrocket"], "2026-12-04", stats,
                      base_date="2026-10-27", meta={}, old_dir=d3,
                      date_dir=d1)
            txt4 = open(os.path.join(d4, "Shadowrocket/Alpha/Alpha.list"),
                        encoding="utf-8").read()
            assert "# UPDATED: 2026-12-02" in txt4
        finally:
            gen.SERVICE_DESCRIPTIONS.pop("Alpha", None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_rules_hash_folds_v6():
    a = {gen.Rule("IP-CIDR6", "2001:db8::/32"),
         gen.Rule("DOMAIN-SUFFIX", "a.com")}
    b = {gen.Rule("IP-CIDR", "2001:db8::/32"),
         gen.Rule("DOMAIN-SUFFIX", "a.com")}
    assert gen._rules_hash(a) == gen._rules_hash(b)
    c = {gen.Rule("IP-CIDR6", "2001:db8::/32"),
         gen.Rule("DOMAIN-SUFFIX", "b.com")}
    assert gen._rules_hash(a) != gen._rules_hash(c)


def test_dates_file_preserves_accurate_dates():
    tmp = tempfile.mkdtemp()
    try:
        def svc():
            return {"Alpha": {"rules": {gen.Rule("DOMAIN-SUFFIX", "a.com")},
                              "sources": {"dlc"}}}
        stats = collections.Counter()
        d1 = os.path.join(tmp, "d1")
        gen.build(svc(), d1, ["Shadowrocket"], "2026-12-01", stats,
                  base_date="2026-10-27", meta={})
        # Seed a dates file with an accurate (old) date + the real hash.
        import json
        h = gen._rules_hash({gen.Rule("DOMAIN-SUFFIX", "a.com")})
        dates_path = os.path.join(tmp, "dates.json")
        with open(dates_path, "w", encoding="utf-8") as fh:
            json.dump({"Alpha": {"updated": "2026-11-15",
                                 "upstream": "2026-06-02",
                                 "rules_hash": h}}, fh)
        # Header-only change (new DESC) on a later day: the stored
        # accurate dates survive, and the file is rewritten unchanged.
        gen.SERVICE_DESCRIPTIONS["Alpha"] = "a new description"
        try:
            d2 = os.path.join(tmp, "d2")
            out2 = os.path.join(tmp, "dates2.json")
            gen.build(svc(), d2, ["Shadowrocket"], "2026-12-03", stats,
                      base_date="2026-10-27", meta={},
                      dates_file=dates_path, dates_out=out2)
            txt2 = open(os.path.join(d2, "Shadowrocket/Alpha/Alpha.list"),
                        encoding="utf-8").read()
            assert "# UPDATED: 2026-11-15" in txt2
            assert "# UPSTREAM: 2026-06-02" in txt2
            kept = json.load(open(out2, encoding="utf-8"))
            assert kept["Alpha"]["updated"] == "2026-11-15"
            assert kept["Alpha"]["rules_hash"] == h
            # A real rule change refreshes both dates to the build date.
            def svc2():
                return {"Alpha": {
                    "rules": {gen.Rule("DOMAIN-SUFFIX", "a.com"),
                              gen.Rule("DOMAIN-SUFFIX", "b.com")},
                    "sources": {"dlc"}}}
            d3 = os.path.join(tmp, "d3")
            out3 = os.path.join(tmp, "dates3.json")
            gen.build(svc2(), d3, ["Shadowrocket"], "2026-12-04", stats,
                      base_date="2026-10-27", meta={},
                      dates_file=out2, dates_out=out3)
            txt3 = open(os.path.join(d3, "Shadowrocket/Alpha/Alpha.list"),
                        encoding="utf-8").read()
            assert "# UPDATED: 2026-12-04" in txt3
            assert "# UPSTREAM: 2026-12-04" in txt3
            refreshed = json.load(open(out3, encoding="utf-8"))
            assert refreshed["Alpha"]["updated"] == "2026-12-04"
            assert refreshed["Alpha"]["rules_hash"] != h
        finally:
            gen.SERVICE_DESCRIPTIONS.pop("Alpha", None)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_header_blank_line():
    rules = {gen.Rule("DOMAIN-SUFFIX", "example.com")}
    lines = gen.emit_list(rules, "Gemini", "Shadowrocket", False,
                          "2026-12-03", {"dlc"}, None, None,
                          gen.SERVICE_DESCRIPTIONS["Gemini"])
    hdr_end = max(i for i, l in enumerate(lines) if l.startswith("#"))
    assert lines[hdr_end + 1] == ""
    assert lines[hdr_end + 2] == "DOMAIN-SUFFIX,example.com"
    qx = gen.emit_qx(rules, "Gemini", "2026-12-03", {"dlc"})
    hdr_end = max(i for i, l in enumerate(qx) if l.startswith("#"))
    assert qx[hdr_end + 1] == ""
    assert qx[hdr_end + 2] == "HOST-SUFFIX,example.com,Gemini"
    yaml_lines = gen.emit_clash_yaml(rules, "Gemini", False, "2026-12-03",
                                     {"dlc"}, "classical")
    hdr_end = max(i for i, l in enumerate(yaml_lines) if l.startswith("#"))
    assert yaml_lines[hdr_end + 1] == ""
    assert yaml_lines[hdr_end + 2] == "payload:"


def test_desc_header():
    rules = {gen.Rule("DOMAIN-SUFFIX", "example.com")}
    lines = gen.emit_list(rules, "Gemini", "Shadowrocket", False,
                          "2026-12-03", {"dlc"}, None, None,
                          gen.SERVICE_DESCRIPTIONS["Gemini"])
    assert any(l.startswith("# DESC:") and "GoogleGemini" in l
               for l in lines)
    lines2 = gen.emit_list(rules, "Apple", "Shadowrocket", False,
                           "2026-12-03", {"dlc"}, None, None, None)
    assert not any(l.startswith("# DESC:") for l in lines2)


def test_service_desc():
    meta = {
        "tencent": {"chinese_name": "腾讯"},
        "telegram": {"chinese_name": "Telegram"},
        "apple": {"chinese_name": "Apple"},
    }
    dom = {gen.Rule("DOMAIN-SUFFIX", "example.com")}
    ip = {gen.Rule("IP-CIDR", "1.2.3.0/24")}
    mixed = dom | ip
    ua = {gen.Rule("USER-AGENT", "Foo*")}
    # Manual descriptions win.
    assert gen.service_desc("Gemini", meta, dom).startswith("合并自")
    assert gen.service_desc("Proxy", meta, mixed) == "全部需代理的域名与 IP 规则"
    assert gen.service_desc("Games", meta, dom).startswith("原 CategoryGames!cn")
    # Chinese name from meta.json.
    assert gen.service_desc("Tencent", meta, dom) == "腾讯"
    # A Chinese name identical to the service name adds nothing.
    assert gen.service_desc("Telegram", meta, dom) == "Telegram 相关域名规则"
    assert gen.service_desc("Apple", meta, dom) == "Apple 相关域名规则"
    # GeoIP codes.
    assert gen.service_desc("CN", meta, ip) == "中国 IP 地址段"
    assert gen.service_desc("US", meta, ip) == "美国 IP 地址段"
    # Region + topic composition.
    assert gen.service_desc("BankCn", meta, dom) == "中国银行类域名"
    assert gen.service_desc("MediaRu", meta, dom) == "俄罗斯媒体类域名"
    assert gen.service_desc("ScholarHk", meta, dom) == "香港学术类域名"
    assert gen.service_desc("TldCn", meta, dom) == "中国顶级域名"
    assert gen.service_desc("Ntp", meta, dom) == "时间同步类域名"
    assert gen.service_desc("Media", meta, dom) == "媒体类域名"
    assert gen.service_desc("GameAccelerator", meta, dom) == "游戏加速器类域名"
    # Single region word.
    assert gen.service_desc("Russia", meta, dom) == "俄罗斯相关域名规则"
    # Brand fallback is kind-aware: IP-only is never called a domain list.
    assert gen.service_desc("ChinaASN", meta, ip) == "ChinaASN 相关IP规则"
    assert gen.service_desc("MOOMusic", meta, ua) == "MOOMusic 相关规则"
    assert gen.service_desc("1337x", meta, dom) == "1337x 相关域名规则"
    assert gen.service_desc("1337x", meta, mixed) == "1337x 相关域名与 IP规则"
    # A topic name with IP rules falls back to the brand form.
    assert gen.service_desc("BankCn", meta, mixed) == "BankCn 相关域名与 IP规则"


def test_verify_regression_rename():
    # A service renamed by the dedup (CategoryBankCn -> BankCn) is not
    # a regression when the new service covers all old rules. The
    # joined spelling normalises to "Bankcn", so the lookup is
    # case-insensitive.
    tmp = tempfile.mkdtemp(prefix="synlence_test_regr_")
    try:
        old_dir = os.path.join(tmp, "old")
        new_dir = os.path.join(tmp, "new")
        _write_lines(os.path.join(old_dir, "Shadowrocket/CategoryBankCn/CategoryBankCn.list"), [
            "# NAME: CategoryBankCn", "# TOTAL: 2", "# SOURCES: dlc",
            "DOMAIN-SUFFIX,example.com", "DOMAIN-SUFFIX,other.org",
        ])
        _write_lines(os.path.join(new_dir, "Shadowrocket/BankCn/BankCn.list"), [
            "# NAME: BankCn", "# TOTAL: 2", "# SOURCES: dlc",
            "DOMAIN-SUFFIX,example.com", "DOMAIN-SUFFIX,other.org",
        ])
        failures, _report = ver.check_regression(new_dir, old_dir)
        assert not failures, f"renamed service must not regress: {failures}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_verify_no_duplicate_services():
    tmp = tempfile.mkdtemp(prefix="synlence_test_dup_")
    try:
        # Two identical services -> failure; two different -> pass.
        _write_lines(os.path.join(tmp, "Shadowrocket/A/A.list"), [
            "# NAME: A", "DOMAIN-SUFFIX,example.com",
        ])
        _write_lines(os.path.join(tmp, "Shadowrocket/B/B.list"), [
            "# NAME: B", "DOMAIN-SUFFIX,example.com",
        ])
        failures, _report = ver.check_no_duplicate_services(tmp)
        assert failures, "identical services must fail Check 6"
        _write_lines(os.path.join(tmp, "Shadowrocket/B/B.list"), [
            "# NAME: B", "DOMAIN-SUFFIX,other.org",
        ])
        failures2, _report2 = ver.check_no_duplicate_services(tmp)
        assert not failures2, f"different services must pass: {failures2}"
        # The designed China/ChinaMaxNoIP pair is allowed.
        _write_lines(os.path.join(tmp, "Shadowrocket/China/China.list"), [
            "# NAME: China", "DOMAIN-SUFFIX,baidu.com",
        ])
        _write_lines(os.path.join(tmp, "Shadowrocket/ChinaMaxNoIP/ChinaMaxNoIP.list"), [
            "# NAME: ChinaMaxNoIP", "DOMAIN-SUFFIX,baidu.com",
        ])
        failures3, _report3 = ver.check_no_duplicate_services(tmp)
        assert not failures3, f"allowed pair must pass: {failures3}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_sniff_domainset_and_domain_chars()
    test_sukkaw_removal_exemption()
    test_parse_list_text()
    test_parse_qx_text()
    test_china_denylist()
    test_service_name_normalization()
    test_surge_asn_threshold_and_clash_wildcard()
    test_wildcard_to_domain_regex()
    test_emit_singbox_json_wildcard()
    test_verify_singbox_domain_regex()
    test_sample_limit()
    test_end_to_end_pipeline_and_verifier()
    test_dedup_aliases_and_short_names()
    test_load_base_dedup()
    test_desc_header()
    test_service_desc()
    test_rules_match_ignores_header()
    test_dates_follow_rules_not_header()
    test_rules_hash_folds_v6()
    test_dates_file_preserves_accurate_dates()
    test_header_blank_line()
    test_verify_regression_rename()
    test_verify_no_duplicate_services()
    print("ALL TESTS PASSED")
