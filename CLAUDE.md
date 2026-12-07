# SOC AudiDashboard

Student, open source (Apache-2.0) portfolio project: security audit scripts run as plugins from the
analyst's machine, and sanitized findings go to a central dashboard over mTLS.

## Layout

| Path | What it is |
|---|---|
| `packages/audidash-core` | Runner, sanitizer, catalog, CLI, remote execution, client |
| `packages/audidash-sdk` | Plugin SDK. Standard library only: it is copied into the isolated runner |
| `packages/audidash-server` | FastAPI + HTMX dashboard and API, SQLAlchemy, internal CA |
| `packages/audidash-desktop` | PySide6 app |
| `plugins/` | Audit plugins, `index.json` and its signature |
| `deploy/`, `lab/` | Docker Compose stack and intentionally vulnerable targets (loopback only) |
| `docs/archive/` | History of plans 1 to 4. Not instructions |

## Commands

```bash
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run mypy packages tools
uv run pytest --cov --cov-fail-under=85 -q
uv run bandit -q -r packages plugins tools -x "*/tests/*"
uv run pip-audit
uv run audidash plugins validate plugins
```

While working, run only the tests of the module you touch. Run the full gate once, before the PR.

## Workflow (ECC plugin)

One milestone at a time, one branch and one PR per milestone.

1. **Requirements:** `/ecc:plan-prd` keeps the PRD in `.claude/prds/` (local, not versioned).
2. **Research:** look for existing code, libraries and vendor docs before writing anything new.
3. **Plan:** `/ecc:plan <prd>` plans the next pending milestone only. **Gate 1: the maintainer
   approves the plan before any code.**
4. **Implement:** the `ecc:tdd-workflow` skill. Commit the failing test (RED), then the fix (GREEN),
   then an optional refactor. Never commit to `main`.
5. **Verify:** `ecc:verification-loop`, using the commands above.
6. **Review:** `ecc:python-reviewer` once per milestone. Add `ecc:security-reviewer` when the change
   touches auth, input, files, network, crypto or credentials, and `ecc:fastapi-reviewer` for the
   server. Fix CRITICAL and HIGH before the PR; list what is left in the PR.
7. **PR:** `/ecc:pr`, with the RED/GREEN evidence in the body. **Gate 2: the maintainer approves the
   merge.** Tags and releases always need a separate approval.

Smaller work uses the matching skill: `ecc:orch-fix-defect`, `ecc:orch-change-feature`,
`ecc:orch-refine-code`. The two gates above replace the commit gate of the `orch-*` skills.

Work inline by default. Use agents for the reviews, not to write whole phases, and never let two
writers share a checkout.

## Rules that must not break

- Never read, print, copy or look for the catalog signing key. Only the maintainer signs
  (`tools/sign_catalog.py`). Never edit `plugins/index.json` or `plugins/index.sig` by hand.
- Secrets never go into argv, environment variables, logs, findings or the server.
- A plugin's trust tier comes from the signed catalog, never from its manifest.
- Plugins only read their targets. After changing a plugin file, update its sha256 in `plugin.yaml`.
- Server- or plugin-supplied text in Qt is always plain text.
- Tests never touch the user's real config, keyring, `~/.ssh` or cloud credentials.
- Commits use the repository's noreply identity. No personal data in the repo.

## Style

- Code, commits and docstrings in English; user-facing text in PT-BR; docs in PT-BR and EN.
- mypy strict. Functions under 50 lines; new source files under 400.
- Conventional Commits.
- LF line endings. `plugins/**` is stored byte for byte because its hashes are signed.
