#!/usr/bin/env python3
"""Refresh tools/meta.json from the MagicRule public index (B3-04).

The build (tools/generator.py) reads ONLY the in-repo tools/meta.json;
the live index is never fetched at build time anymore (it rate-limits
with HTTP 429 and its coverage differs from the snapshot, which used to
flip `# ICON:` lines between builds). This script is the single,
low-frequency refresh path, run by .github/workflows/update-meta.yml
(monthly + manual).

Behaviour:
- Fetch the index, convert to {lowercase name: {chinese_name, icon_url}}.
- Compare with the existing file; print added/removed/changed counts.
- Write atomically (temp file + rename) only when the content changed.
- On ANY fetch/parse failure: exit 2 and leave the existing file
  untouched (a stale snapshot is better than a clobbered one).
"""
import argparse
import json
import os
import sys
import tempfile
import urllib.request

DEFAULT_URL = "https://magicrule.pages.dev/data/index/Shadowrocket.json"


def fetch_index(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "SynlenceRule-meta-refresh/1.0",
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        status = getattr(resp, "status", None)
        if status is not None and status != 200:
            raise RuntimeError(f"HTTP {status}")
        return json.load(resp)


def convert(data):
    meta = {}
    for row in data.get("rules", []):
        name = (row.get("name") or "").strip().lower()
        if not name:
            continue
        meta[name] = {
            "chinese_name": row.get("chinese_name") or "",
            "icon_url": row.get("icon_url") or "",
        }
    return meta


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Refresh tools/meta.json from the MagicRule index.")
    parser.add_argument("--url", default=DEFAULT_URL,
                        help="MagicRule index URL.")
    parser.add_argument("--out", default=None,
                        help="Output path (default: tools/meta.json next "
                             "to this script).")
    parser.add_argument("--dry-run", action="store_true",
                        help="Report the diff without writing.")
    args = parser.parse_args(argv)

    out_path = args.out or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "tools", "meta.json")
    try:
        data = fetch_index(args.url)
        new_meta = convert(data)
    except Exception as exc:  # noqa: BLE001 - report, don't clobber
        print(f"error: cannot refresh metadata from {args.url}: {exc}",
              file=sys.stderr)
        return 2
    if not new_meta:
        print("error: fetched index converted to 0 services; "
              "leaving existing file untouched", file=sys.stderr)
        return 2

    old_meta = {}
    if os.path.isfile(out_path):
        try:
            with open(out_path, encoding="utf-8") as fh:
                old_meta = json.load(fh)
        except Exception as exc:  # noqa: BLE001
            print(f"warning: existing {out_path} unreadable ({exc}); "
                  "treating as empty", file=sys.stderr)
            old_meta = {}

    added = sorted(set(new_meta) - set(old_meta))
    removed = sorted(set(old_meta) - set(new_meta))
    changed = sorted(
        k for k in set(new_meta) & set(old_meta)
        if new_meta[k] != old_meta[k])
    print(f"old: {len(old_meta)} services, new: {len(new_meta)} services")
    print(f"added: {len(added)}, removed: {len(removed)}, "
          f"changed: {len(changed)}")
    for k in added[:10]:
        print(f"  + {k}")
    for k in removed[:10]:
        print(f"  - {k}")
    for k in changed[:10]:
        print(f"  ~ {k}")
    if not added and not removed and not changed:
        print("meta.json unchanged.")
        return 0
    if args.dry_run:
        print("dry-run: not writing.")
        return 0
    tmp_fd, tmp_path = tempfile.mkstemp(
        dir=os.path.dirname(out_path), prefix=".meta.json.",
        suffix=".tmp")
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(new_meta, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
