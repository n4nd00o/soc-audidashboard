# Screenshots / Capturas de tela

Maintainer tools that generate the images in [`docs/img`](../../docs/img/README.md) from
**fictitious data** only. Nothing here talks to a real server, asset or cloud account, and the
analyst's own settings are never read. / Ferramentas do mantenedor que geram as imagens a partir
de dados fictícios, sem tocar em servidor, ativo ou configuração reais.

```bash
uv run python tools/screenshots/capture_dashboard.py --out docs/img   # needs Edge or Chrome
uv run python tools/screenshots/capture_desktop.py --out docs/img
uv run python tools/screenshots/seed_server.py --port 8765           # browse the data yourself
```

- `seed_server.py`: a throwaway SQLite database with seven fictitious assets and a month of runs,
  served on loopback only (a non-loopback `--host` is refused). It asks for the admin password
  (hidden) and prints no secret: the dashboard sets up the TOTP on the first login.
- `capture_dashboard.py`: the same data served inside the process, a headless Edge or Chrome with
  a throwaway profile, and one PNG for each of the five pages in `PAGES` (1440 x 900). `--browser`
  picks the browser when it is not found automatically. The temporary folder, with the session
  cookie, is removed at the end.
- `capture_desktop.py`: the desktop app built on a temporary settings file and config folder, with
  the same fictitious data; on Windows it renders natively without ever showing the window.

Review every image before committing it: it must show no real name, host, path or account.
/ Revise cada imagem antes do commit: nenhuma pode mostrar nome, host, caminho ou conta reais.
