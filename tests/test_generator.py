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


def test_sukkaw_watermarks():
    for wm in (
        "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe",
        "7h15.ru1353t.1s.m4d3.by.5ukk4w.skk.moe",
        "7h15_ru1353t_1s_m4d3_by_5ukk4w.skk.moe",
        "7h1s_rul35et_i5_mad3_by_5ukk4w-ruleset.skk.moe",
        "th1s_rule5et_1s_m4d3_by_5ukk4w_ruleset.skk.moe",
        "this_ruleset_is_made_by_sukkaw.ruleset.skk.moe",
    ):
        assert gen.make_rule("DOMAIN", wm) is None, f"watermark leaked: {wm}"
    for legit in ("cdn.skk.moe", "ruleset.skk.moe", "latency-test.skk.moe"):
        assert gen.make_rule("DOMAIN-SUFFIX", legit) is not None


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


def test_sample_limit():
    assert ver._sample_limit(100) == 300
    assert ver._sample_limit(110629) == 1106
    assert ver._sample_limit(500000) == 3000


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
        _write_lines(os.path.join(refine_dir, "sukkaw/apple_cdn.conf"), [
            "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe",
            ".aaplimg.com",
        ])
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
        for dropped in ("DirectNeedToRemove", "Test", "ChinaTest", "AD", "ZA"):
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


if __name__ == "__main__":
    test_sniff_domainset_and_domain_chars()
    test_sukkaw_watermarks()
    test_parse_list_text()
    test_parse_qx_text()
    test_china_denylist()
    test_service_name_normalization()
    test_surge_asn_threshold_and_clash_wildcard()
    test_sample_limit()
    test_end_to_end_pipeline_and_verifier()
    print("ALL TESTS PASSED")
