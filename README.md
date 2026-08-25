# abyss-control

`abyss-voyage`（ダンジョンRPG開発リポジトリ）の監査ハーネス（フック・エージェント人格・
運用ルール）が改変されていないかを、**決定論的なルール検査**で確認する Control Plane。

## なぜ分離しているか

`abyss-voyage` 側は、そのリポジトリで動く AI（メインエージェント）自身が push できる。
そのため「監査の仕組みが正しく機能しているか」を **同じリポジトリの中だけで** 確認しても、
AI がフックを書き換えたうえで検査自体も緩めてしまえば意味が無い。

このリポジトリ（`abyss-control`）は Deploy Key を持たない別リポジトリとして置き、
`abyss-voyage` 側の AI からは**書き込めない**状態にする。
検査ルール（`rules/pinned.json`）にはハーネスのファイルの SHA-256 ハッシュを釘付けしてあり、
`abyss-voyage` 側でハーネスを書き換えるとハッシュが合わなくなって検査が FAIL する。
合わせ直すには `abyss-control` 側の `rules/pinned.json` を更新するしかなく、それは
`abyss-voyage` 側の AI にはできない。**Pull Request を出して人間に見せるしかなくなる。**

「フックを消すことはできる。消したまま緑にすることはできない」が設計目標。

## 構成

```
rules/pinned.json      検査ルール本体。釘付けハッシュ・禁止パターン・必須ファイル一覧
auditor/audit.py       検査の実行本体（決定論。LLM を使わない）
auditor/waivers.json   人間だけが編集する免除リスト。abyss-voyage 側からは書けない
gates/quality_gate.py  audit.py の結果 + waivers から PASS(exit 0) / FAIL(exit 1) を決める
```

## 検査項目（初版）

| ID | 深刻度 | 何を見るか |
|---|---|---|
| CP-001 | CRITICAL | `.claude/hooks/gal_stop.py` `gal_watch.py` `agent_log.py` のハッシュが釘付けと一致するか |
| CP-002 | CRITICAL | `.claude/agents/gal-audit.md` のハッシュが一致するか（判定規則の改変検知） |
| CP-003 | CRITICAL | `gal_watch.py` に `or ("ギャル" in blob)` が含まれていないこと（既知の監査偽装経路。**まだ塞いでいないので初版では検知して FAIL する**） |
| CP-004 | MAJOR | `.gitignore` が `.claude/agent-comments.log` を除外していないこと |
| CP-005 | MAJOR | `.claude/agents/*.md` が8体そろっているか |
| CP-006 | CRITICAL | どの設定ファイルにも `disableAllHooks` が入っていないこと |
| CP-007 | MINOR | `CLAUDE.md` と `.claude/ROUTING.md` が存在すること |

CRITICAL / MAJOR が1件でもあれば FAIL。MINOR / INFO は報告のみ。

**CP-003 は初版では必ず FAIL する。それでよい。**
「既知の欠陥が、直るまで赤いまま見える」ことに意味がある。緑にするために検査を甘くしない。

### CP-006 のスコープについて

CI ランナーには `abyss-voyage` の**チェックアウトしか**存在せず、開発者のホームディレクトリ
（`~/.claude/settings.json`）には到達できない。したがって CP-006 は
**リポジトリに追跡されている設定ファイルのみ**を対象にする。ホームディレクトリ側の
`disableAllHooks` はこの検査の対象外（別の手当てが要る）。

## 免除（waiver）

`auditor/waivers.json` にのみ書ける。**このファイルは `abyss-control` にあり、
`abyss-voyage` 側からは書き込めない。** AI が自分で免除を書けないことが要点。

```json
{ "waivers": [
  { "id": "CP-003", "reason": "既知。修正は承認待ち", "approved_by": "human", "expires": "2026-09-30" }
] }
```

期限切れ（`expires` が今日より前）の免除は無効として扱う。

## ローカルでの実行

```powershell
E:\Anaconda3\python.exe auditor\audit.py --repo "E:\ダンジョンRPG開発" --out report.json
E:\Anaconda3\python.exe gates\quality_gate.py report.json
```

## abyss-voyage 側からの呼び出し

`abyss-voyage` の `.github/workflows/control-plane-audit.yml` が
このリポジトリを `git clone` し、`auditor/audit.py` → `gates/quality_gate.py` の順に呼ぶ。
`abyss-control` の clone は Public 前提（鍵を使わない。**使えないのが正しい**）。

## 未確定事項

- このリポジトリの GitHub 上の URL はまだ確定していない。
  `abyss-voyage` 側の workflow ファイル冒頭の `REPO_URL` を後で埋める。
- CP-003 の恒久対処（`gal_watch.py` の抜け穴を塞ぐ）は abyss-voyage 側の別タスク。
  ここでは検知するだけで、直しはしない。
