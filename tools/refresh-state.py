#!/usr/bin/env python3
"""Recompute Rules/state.json after the CI .srs compile step (B3-02).

The generator writes state.json at the end of its own run, before the
.srs files exist. After `sing-box rule-set compile` adds the .srs files
next to the .json files, this script re-runs the same manifest logic
(generator._emit_state_json) so state.json lists the .srs files too;
otherwise verify.py Check 4 (state.json file-set match) would fail.

Passing old_dir (the previous committed Rules/) preserves the zero-diff
invariant: when the full manifest (rules + .srs) is unchanged, the
previous generated_at date is reused instead of today's date.
"""
import argparse
import datetime
import os
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import generator as gen  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Recompute state.json after .srs compilation.")
    parser.add_argument("out_dir", help="Built Rules/ directory.")
    parser.add_argument("old_dir", nargs="?", default=None,
                        help="Previous Rules/ directory (for date reuse).")
    parser.add_argument("--date", default=None,
                        help="UPDATED date (YYYY-MM-DD, default today UTC).")
    args = parser.parse_args(argv)
    date = args.date or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y-%m-%d")
    gen._emit_state_json(args.out_dir, date, old_dir=args.old_dir)
    print(f"state.json refreshed for {args.out_dir} (date {date})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
