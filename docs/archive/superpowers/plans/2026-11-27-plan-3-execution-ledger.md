# SDD ledger — plan: docs/superpowers/plans/2026-11-27-plan-3-desktop.md

Spec: docs/superpowers/specs/2026-11-25-soc-audidashboard-design.md (§15). Branch feat/plan-3-desktop from main @ 53f6760 (+ plan docs 0e88afd).

## Pre-flight scan
| Pair / task | Finding / ruling |
|---|---|
| T1↔T4/T5/T6 | service façade signatures consumed by desktop — Ruling: T1 Interfaces block is binding |
| T5↔core runner | cancellation added in T5 only |
| T2 CI | PySide6 on ubuntu runners may need system libs — Ruling: T2 adds apt deps step if needed |
| T8↔T5 | interpreter.py used by runner — Ruling: T8 wires it; T5 uses run_local unchanged except cancel |
| T7↔T4 | secret hygiene tests in T7 cover dialogs from T4 |

## Progress
Task 1: dispatched (base 0e88afd)
Task 1: Ruling accepted: enroll(confirmed_fingerprint=…) keyword keeps the insecure-mode returned-CA equality check (desktop must pass it)
Task 1: review → Important: insecure mode with no confirmed_fingerprint sends token before refusing
Task 1: Ruling: same round: malformed ca_pem in insecure mode → ServiceError and must agree with confirmed_fingerprint; strengthen validation test with match=; document/underscore transport param (desktop must not pass it)
Task 1: minor (deferred): token_valid_until double read
Task 1: fix round 1/5 (2 addressed; commits 1fd4a0b..a5ee4b5)
Task 1: complete (commits 0e88afd..a5ee4b5, review clean after 1 fix round)
Task 1: minor (deferred): docstring spacing; enroll >50 lines; confirmed_fingerprint mandatory not documented
Task 2: dispatched (base a5ee4b5)
Task 2: Rulings: accepted test_version count change and mypy exclude for desktop conftest; Ruling: switch dep to PySide6-Essentials (smaller, no WebEngine) in the review fix round
Task 2: review → Important: CI uv sync --locked doesn't install audidash-desktop/pytest-qt
Task 2: Ruling: same round: PySide6-Essentials; root deps include audidash-desktop (+pytest-qt dev) so plain sync installs it; drift test all token fields; settings is not None; --version test asserts no QApplication
Task 2: minor (deferred): duplicate QSS files; Windows gui-script --version stdout None; focus border shift; event-loop test
Task 2: fix round 1/5 (2 addressed; commits 7fabbd3..be30a0d); server image verified free of PySide6
Task 2: complete (commits a5ee4b5..be30a0d, review clean after 1 fix round)
Task 2: minor (deferred): desktop conftest excluded from mypy
Task 3: dispatched (base be30a0d)
Task 3: Rulings accepted: read_sources/render_source used (source_text doesn't exist); catalog load on GUI thread (local IO, documented); packaged_public_key moved to catalog.py
Task 3: review → Important: unbounded plugins/ walk-up (frozen/installed)
Task 3: Ruling: same round: stale verified hint; strict missing-file test; read size cap with truncation note; hermetic default_config_dir in tests; badge tests for all tiers
Task 3: minor (deferred): theme toggle re-reads sources
Task 3: fix round 1/5 (2 addressed; commits 037bb1d..3aaebc0)
Task 3: complete (commits be30a0d..3aaebc0, review clean after 1 fix round)
Task 4: dispatched (base 3aaebc0)
Task 4: Rulings accepted: no force UI (re-enroll shows error); non-cancellable network calls with 5s shutdown wait; session_status on GUI thread (local IO); step-1 edits invalidate verification
Task 4: complete (commits 3aaebc0..d6d7343, review clean)
Carry to Task 7: TOTP field undo (use PasswordEchoOnEdit or recreate); refresh_status after dialog-closed success; sync button re-enable during sync; real verified_synced wiring test; MainWindow tests isolate default_config_dir; PT-BR mapping for ClientError messages shown in UI
Task 5: dispatched (base d6d7343)
Task 5: Rulings accepted: integrity check for all tiers before dialog (stricter than CLI); assets load on first show + Atualizar; default 300 s timeout. Carry to Task 7: review dialog size cap like catalog (512 KiB, oversize not runnable)
Task 5: review → Important: param description tooltip renders rich text
Task 5: Ruling: same round: omit int/bool params without default unless user changed them (tri-state/unset); re-check trust against current catalog in _launch; shutdown handles wait result
Task 5: minor (deferred): GUI-thread hashing (Task 7 size cap); duplicate session reads; stale-dialog race test
Task 5: fix round 1/5 (2 addressed; commits 6af77e8..9d64bc8)
Task 5: complete (commits d6d7343..9d64bc8, review clean after 1 fix round)
Carry to Task 7: plain_tooltip use Qt.convertFromPlainText (& shows as &amp;)
Task 6: dispatched (base 9d64bc8)
Task 6: Rulings accepted: Reenviar only for status ok; run.py uploaded signal
Flake watch: server test_ops.py::test_concurrent_creators_converge_on_one_ca failed once under load (passes on rerun) — triage in final review
Task 6: complete (commits 9d64bc8..1d1f514, review clean)
Carry to Task 7: results detail clean() for evidence/recommendation/references; _on_resent non-UploadSummary = failure; guard auto-upload vs Reenviar overlap; prune _fresh
Task 6: minor (deferred): asset matched by name; wall-clock key ordering
Task 7: dispatched (base 1d1f514)
Task 7: Rulings accepted: interpreter detection in desktop module (Task 8 moves/uses); test file renames; removed rewiring test
Task 7: complete (commits 1d1f514..d097eb0, review clean)
Carry to Task 8: runner consumes python_path setting via core interpreter policy; log dir/file chmod 0700/0600; filter must not mutate shared record (copy); Windows which() skip CWD
Task 7: minor (deferred): 409/422 detail discarded; CaFingerprintMismatch for no-CA case; redaction pattern-based note; fragile test imports
Task 8: dispatched (base d097eb0)
Task 8: local PyInstaller build OK on Windows (127 MB, --version ok); release.yml untested until a tag; frozen plugin run only unit-tested
Task 8: review → Important: py launcher spawned via CWD search; frozen SDK staging silent CWD fallback + untested
Task 8: Ruling: same round: zip -y/ditto + xattr -dr + arm64 note; remove dead echo; probe only for python runtime; probe generation counter; runner guard frozen python != sys.executable; macOS spec comment fix (no BUNDLE)
Task 8: minor (deferred): pin actions by SHA (repo-wide follow-up); setup-uv cache off for release; workflow tests are substring checks
Task 8: fix round 1/5 (3 addressed; commits 2e36628..de7acfd); controller full suite 1106 passed
Task 8: complete (commits d097eb0..de7acfd, review clean after 1 fix round)
Task 8: minor (deferred): SDK import test doesn't prove staged copy used
Task 9: dispatched (base de7acfd)
Task 9: complete (commits de7acfd..950e229, review clean)
Task 9: minor (deferred → final fix wave): guide button labels (Escolher…, Executar…), server.json missing in file table, CHANGELOG Windows qualifier
Final review: With fixes — Important: py -3.12 only; docs mismatch (no Escolher… picker); release smoke never starts Qt; Linux portability
Final review: Ruling: ONE fix wave = final-fix-findings.md incl. TOFU enrollment improvement (verify POST against confirmed CA in insecure mode) and flaky CA lock PermissionError fix
Final fix wave: implementer done (950e229..3b98a1c), 1133 passed, coverage 93.83%, local frozen --self-test ok
Final fix wave re-review: 15/15 addressed; NEW Important: win32 PermissionError on CA dir → unbounded hot loop (ca.py lock)
Ruling: narrow follow-up fix (enforce deadline + sleep before every retry; PermissionError only treated as busy when lock file exists) + test — server-side regression, cheap
Follow-up lock fix: ADDRESSED (3b98a1c..1359410); final review complete
