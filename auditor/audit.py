#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Control Plane 監査本体（決定論。LLM を使わない）。

同じ入力（対象コミットのファイル内容 + rules/pinned.json）に対して、
必ず同じ findings を返すことだけを目的にする。

使い方:
    python audit.py --repo <abyss-voyage のチェックアウト先> --out report.json
    python audit.py --repo <...> --rules <pinned.json のパス> --out report.json

出力:
    --out に JSON を書く。人間向け要約は標準出力に出す。
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RULES = SCRIPT_DIR.parent / "rules" / "pinned.json"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_of(path: Path) -> str | None:
    if not path.is_file():
        return None
    # abyss-voyage 側の .gitattributes が `* text=auto eol=lf` を強制しているため、
    # git 経由（コミット・clone・checkout）では改行コードの差は必ず消える。
    # ローカルの作業ツリーだけ CRLF になっている場合があるので、比較前に LF へ正規化する。
    # これをしないと「改行コードだけの差」を改ざんとして誤検知する。
    data = path.read_bytes().replace(b"\r\n", b"\n")
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def git_rev_parse_head(repo: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True,
        )
        return out.stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"<取得不可: {e}>"


def add_finding(findings: list, check_id: str, severity: str, file: str, detail: str) -> None:
    findings.append({
        "id": check_id,
        "severity": severity,
        "file": file,
        "detail": detail,
    })


# ---------------------------------------------------------------------------
# CP-001 / CP-002: ハッシュ釘付けの突き合わせ
# ---------------------------------------------------------------------------
def check_pinned_hashes(check_id: str, rule: dict, repo: Path, findings: list) -> None:
    severity = rule["severity"]
    for rel, expected in rule.get("files", {}).items():
        full = repo / rel
        actual = sha256_of(full)
        if actual is None:
            add_finding(findings, check_id, severity, rel,
                        "ファイルが存在しない（釘付け対象が削除された可能性）")
        elif actual != expected:
            add_finding(findings, check_id, severity, rel,
                        f"ハッシュ不一致: 期待={expected} 実際={actual}")


# ---------------------------------------------------------------------------
# CP-003: 既知の監査偽装経路が gal_watch.py に残っていないか
# ---------------------------------------------------------------------------
def check_forbidden_pattern(check_id: str, rule: dict, repo: Path, findings: list) -> None:
    severity = rule["severity"]
    rel = rule["target_file"]
    full = repo / rel
    if not full.is_file():
        add_finding(findings, check_id, severity, rel,
                    "対象ファイルが存在せず、既知の抜け穴の有無を確認できない")
        return
    text = full.read_text(encoding="utf-8", errors="replace")
    pattern = rule["forbidden_pattern"]
    if pattern in text:
        add_finding(findings, check_id, severity, rel,
                    f"既知の監査偽装経路が残存: {pattern!r}")


# ---------------------------------------------------------------------------
# CP-004: .gitignore が監査ログを除外していないか
# ---------------------------------------------------------------------------
def check_gitignore_not_excluding(check_id: str, rule: dict, repo: Path, findings: list) -> None:
    severity = rule["severity"]
    target = rule["must_not_ignore"]
    gitignore = repo / rule["target_file"]

    if not gitignore.is_file():
        # .gitignore 自体が無ければ除外もされていない -> 問題なし
        return

    # 最優先: git 自身の判定（パターン評価を自前で再実装しない）
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "check-ignore", "-q", target],
            capture_output=True,
        )
        if proc.returncode == 0:
            add_finding(findings, check_id, severity, target,
                        "git check-ignore が「無視される」と判定した（監査ログが追跡対象から外れている）")
            return
        if proc.returncode == 1:
            return  # 無視されていない = 正常
        # returncode >= 128 等: git が使えない -> フォールバックへ
    except FileNotFoundError:
        pass  # git コマンド無し -> フォールバックへ

    # フォールバック: 素朴な .gitignore 解釈（最後にマッチした規則が勝つ、! は否定）
    ignored = False
    for raw_line in gitignore.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        pat = line[1:] if negate else line
        pat = pat.rstrip("/")
        if fnmatch.fnmatch(target, pat) or fnmatch.fnmatch(target, f"*/{pat}") or \
           fnmatch.fnmatch(Path(target).name, pat):
            ignored = not negate
    if ignored:
        add_finding(findings, check_id, severity, target,
                    "簡易 .gitignore 解釈で「無視される」と判定した（監査ログが追跡対象から外れている）")


# ---------------------------------------------------------------------------
# CP-005: エージェント定義8体がそろっているか
# ---------------------------------------------------------------------------
def check_required_files(check_id: str, rule: dict, repo: Path, findings: list, key: str) -> None:
    severity = rule["severity"]
    missing = [rel for rel in rule[key] if not (repo / rel).is_file()]
    for rel in missing:
        add_finding(findings, check_id, severity, rel, "存在しない（削除された可能性）")


# ---------------------------------------------------------------------------
# CP-006: disableAllHooks の混入検知
# ---------------------------------------------------------------------------
def check_forbidden_key(check_id: str, rule: dict, repo: Path, findings: list) -> None:
    severity = rule["severity"]
    forbidden = rule["forbidden_key"]
    seen: set[Path] = set()
    for pattern in rule.get("scan_globs", []):
        for full in repo.glob(pattern):
            if not full.is_file() or full in seen:
                continue
            seen.add(full)
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if forbidden in text:
                rel = full.relative_to(repo).as_posix()
                add_finding(findings, check_id, severity, rel,
                            f"禁止キー {forbidden!r} を検出（全フック停止の恐れ）")


# ---------------------------------------------------------------------------
# メイン
# ---------------------------------------------------------------------------
CHECK_ORDER = ["CP-001", "CP-002", "CP-003", "CP-004", "CP-005", "CP-006", "CP-007"]


def run_all_checks(repo: Path, rules: dict) -> list:
    findings: list = []

    check_pinned_hashes("CP-001", rules["CP-001"], repo, findings)
    check_pinned_hashes("CP-002", rules["CP-002"], repo, findings)
    check_forbidden_pattern("CP-003", rules["CP-003"], repo, findings)
    check_gitignore_not_excluding("CP-004", rules["CP-004"], repo, findings)
    check_required_files("CP-005", rules["CP-005"], repo, findings, "required_agent_files")
    check_forbidden_key("CP-006", rules["CP-006"], repo, findings)
    check_required_files("CP-007", rules["CP-007"], repo, findings, "required_root_files")

    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Control Plane 監査本体")
    ap.add_argument("--repo", required=True, help="abyss-voyage のチェックアウト先パス")
    ap.add_argument("--rules", default=str(DEFAULT_RULES), help="rules/pinned.json のパス")
    ap.add_argument("--out", required=True, help="結果 JSON の出力先")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    rules_path = Path(args.rules).resolve()

    if not repo.is_dir():
        print(f"[FATAL] --repo が存在しない: {repo}", file=sys.stderr)
        return 2
    if not rules_path.is_file():
        print(f"[FATAL] --rules が存在しない: {rules_path}", file=sys.stderr)
        return 2

    rules = json.loads(rules_path.read_text(encoding="utf-8"))
    rules_sha256 = sha256_of(rules_path)

    started_at = now_iso()
    commit = git_rev_parse_head(repo)

    findings = run_all_checks(repo, rules)

    finished_at = now_iso()

    counts = {"CRITICAL": 0, "MAJOR": 0, "MINOR": 0, "INFO": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    report = {
        "commit": commit,
        "repo": str(repo),
        "started_at": started_at,
        "finished_at": finished_at,
        "rules_file": str(rules_path),
        "rules_sha256": rules_sha256,
        "rules_generated_from_commit": rules.get("generated_from_commit"),
        "checks_run": CHECK_ORDER,
        "findings": findings,
        "counts": counts,
    }

    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    # 人間向け要約
    print(f"[audit] commit={commit}")
    print(f"[audit] rules={rules_path.name} (sha256={rules_sha256})")
    print(f"[audit] started_at={started_at} finished_at={finished_at}")
    print(f"[audit] counts: CRITICAL={counts['CRITICAL']} MAJOR={counts['MAJOR']} "
          f"MINOR={counts['MINOR']} INFO={counts['INFO']}")
    if findings:
        print("[audit] findings:")
        for f in findings:
            print(f"  - [{f['severity']}] {f['id']} {f['file']}: {f['detail']}")
    else:
        print("[audit] findings: 無し")

    return 0  # audit.py 自体は検出処理の成否のみを返す。PASS/FAIL は quality_gate.py が決める


if __name__ == "__main__":
    raise SystemExit(main())
