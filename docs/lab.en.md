# Test script

[Português](lab.md), with every step, what should appear and what to do otherwise. In short:

1. **Server and people:** install with [the guide](install.en.md), sign in twice (the second time shows
   the last access), create an analyst, check that they cannot open `/users`, reset their access (it asks
   for your code again) and see their session end.
2. **App and first plugin:** install the app, enroll it with an invite, run `http-security-headers`
   against `https://example.com/` and find the results in the dashboard.
3. **Audit log, backup and key:** check the log's integrity, back up, restore and replace the server key
   with [the guide](backup.en.md).
4. **Lab:** `uv run python -m lab up`, `windows` (optional), `check`, then sign in as `ana` through
   Keycloak, see `davi` refused, send a test alert, and `down`.

`check` writes `lab/.state/relatorio.md`, without passwords, to attach to a report. Security problems do
not go in a public issue: see [SECURITY.md](../SECURITY.md). The script does not prove real cloud
accounts, Entra ID or Okta, a Windows Server or a mail server on the internet.
