#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
audit.py が吐いた report.json と waivers.json を読んで PASS/FAIL を決める。

exit 0 = PASS, exit 1 = FAIL, exit 2 = 実行エラー（入力が壊れている等）

判定:
    CRITICAL が1件でもあれば FAIL
    MAJOR    が1件でもあれば FAIL
    MINOR / INFO は報告のみ（FAIL にしない）
    有効な waiver でカバーされている finding は上の集計から除外する
    期限切れ（expires < 今日）の waiver は無効として扱う（=カバーしない）
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_WAIVERS = SCRIPT_DIR.parent / "auditor" / "waivers.json"

FAIL_SEVERITIES = {"CRITICAL", "MAJOR"}


def load_waivers(path: Path) -> list:
    if not path.is_file():
        print(f"[gate] waivers ファイルが無い（{path}）。免除ゼロとして扱う。")
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"[gate][WARN] waivers ファイルの JSON が壊れている: {e}。免除ゼロとして扱う。")
        return []
    return data.get("waivers", [])


def waiver_is_valid_today(w: dict, today: date) -> bool:
    expires = w.get("expires")
    if not expires:
        return False  # 期限の無い免除は認めない
    try:
        exp_date = datetime.strptime(expires, "%Y-%m-%d").date()
    except ValueError:
        return False  # 形式不正は無効
    return today <= exp_date


def waiver_matches(w: dict, finding: dict) -> bool:
    if w.get("id") != finding.get("id"):
        return False
    # waiver に file が指定されていれば、その file とも一致する必要がある
    w_file = w.get("file")
    if w_file is not None and w_file != finding.get("file"):
        return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Control Plane 品質ゲート")
    ap.add_argument("report", help="audit.py が出力した report.json")
    ap.add_argument("--waivers", default=str(DEFAULT_WAIVERS), help="waivers.json のパス")
    args = ap.parse_args()

    report_path = Path(args.report)
    if not report_path.is_file():
        print(f"[gate][FATAL] report が存在しない: {report_path}", file=sys.stderr)
        return 2

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"[gate][FATAL] report の JSON が壊れている: {e}", file=sys.stderr)
        return 2

    waivers = load_waivers(Path(args.waivers))
    today = date.today()
    valid_waivers = [w for w in waivers if waiver_is_valid_today(w, today)]
    expired_waivers = [w for w in waivers if not waiver_is_valid_today(w, today)]

    findings = report.get("findings", [])
    waived: list = []
    active: list = []
    for f in findings:
        matched = next((w for w in valid_waivers if waiver_matches(w, f)), None)
        if matched:
            waived.append((f, matched))
        else:
            active.append(f)

    active_counts = {"CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFO": 0}
    for f in active:
        active_counts[f["severity"]] = active_counts.get(f["severity"], 0) + 1

    print(f"[gate] commit={report.get('commit')}")
    print(f"[gate] report={report_path}")
    print(f"[gate] waivers={args.waivers} (有効={len(valid_waivers)} 期限切れ={len(expired_waivers)})")
    print(f"[gate] findings total={len(findings)} waived={len(waived)} active={len(active)}")
    print(f"[gate] active counts: CRITICAL={active_counts['CRITICAL']} MAJOR={active_counts['MAJOR']} "
          f"MINOR={active_counts['MINOR']} INFO={active_counts['INFO']}")

    if waived:
        print("[gate] waived findings:")
        for f, w in waived:
            print(f"  - [{f['severity']}] {f['id']} {f['file']}: {f['detail']}"
                  f"  <- waiver reason={w.get('reason')!r} approved_by={w.get('approved_by')!r} "
                  f"expires={w.get('expires')!r}")

    if expired_waivers:
        print("[gate][WARN] 期限切れの waiver（無効として扱った）:")
        for w in expired_waivers:
            print(f"  - id={w.get('id')} expires={w.get('expires')} reason={w.get('reason')!r}")

    if active:
        print("[gate] active findings:")
        for f in active:
            print(f"  - [{f['severity']}] {f['id']} {f['file']}: {f['detail']}")

    fail = any(f["severity"] in FAIL_SEVERITIES for f in active)
    print(f"[gate] RESULT: {'FAIL' if fail else 'PASS'}")
    return 1 if fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
