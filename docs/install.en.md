# Install in 10 minutes

> [Português](install.md)

Two parts: the **server** (the dashboard, installed once by whoever administers it) and the
**desktop app** (installed by each analyst). No repository clone, no build and no password to
generate by hand.

## 1. Server

**You need:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or
macOS) or Docker Engine with Compose v2 (Linux), open and running.

1. Create a folder, for example `audidash`.
2. From the [latest release](../../../releases) page, download **`docker-compose.yml`** into it.
3. Open a terminal **in that folder** and run:

   ```bash
   docker compose up -d
   ```

   The first time, Docker downloads the images (a few minutes). The internal passwords are
   created automatically and kept in a private Docker volume.
4. Open <https://localhost:8443>. The browser warns that the certificate is unknown: it is the
   AudiDashboard internal CA. Before accepting, check that it really is your server: run

   ```bash
   docker compose exec server audidash-server show-ca-fingerprint
   ```

   and compare it with the root CA SHA-256 fingerprint the browser shows ("Advanced" › view
   certificate). If they match, accept and continue (once per browser).
5. Click **crie o administrador** (create the administrator). The page asks for an
   **installation code**, which proves you are the one who installed it. To see it, run in the
   same folder:

   ```bash
   docker compose exec server audidash-server setup-code
   ```

6. Type the code, choose a username and a password (12 characters or more) and, on the next
   screen, scan the QR code with an authenticator app on your phone. Done.

The installation code stops working as soon as the first administrator exists.

### Useful commands

| To | Run in the server folder |
|---|---|
| Stop | `docker compose stop` |
| Start again | `docker compose up -d` |
| Watch the logs | `docker compose logs -f server` |
| Update to a new release | see [Update](#update) (your data stays) |
| Back up and restore | see [Backup and restore](backup.en.md) |
| Delete everything (data included) | `docker compose down -v` |

Do not delete the `secrets` volume alone: the database password would be recreated and no
longer match the existing database. To start over, `docker compose down -v` removes both.

### Update

1. **Make a backup** ([steps](backup.en.md)). It is what lets you go back to the old version.
2. **Coming from `0.7.0-alpha.1`**, check these points. The options go in an `.env` file, in the
   folder of `docker-compose.yml`:
   - **Old data.** `0.8.0-rc.1` deletes runs and findings older than 365 days by itself, about an
     hour after it starts. To keep them, write `AUDIDASH_RETENTION_AUTO=0`.
   - **Corporate sign-in (SSO).** The provider has to say that a second factor was used, or the
     sign-in is refused. Set it up first ([how to](../deploy/README.md)).
     `AUDIDASH_OIDC_REQUIRE_MFA=0` keeps the old, weaker behaviour.
   - **Internet.** The server can now open connections, to send alerts and use SSO. If you use
     neither, `AUDIDASH_OFFLINE=true` closes that way out.
3. Replace `docker-compose.yml` with the one of the new release and run `docker compose up -d`.
4. Update the app on every computer too: the key that signs the plugins changed, and the old app
   shows them as "community".

### Reach it from other machines

By default the dashboard only listens on `localhost`. **Create the administrator first**: while
no account exists, `/setup` is visible to anyone who reaches the port (the installation code is
still required). Then create an `.env` file in the same folder with the machine's address
(example `192.168.0.10`):

```dotenv
AUDIDASH_BIND_ADDRESS=0.0.0.0
AUDIDASH_DASHBOARD_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_API_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_PUBLIC_DASHBOARD_URL=https://192.168.0.10:8443
AUDIDASH_PUBLIC_API_URL=https://192.168.0.10:9443
```

and run `docker compose up -d` again. That file holds no secret. Do not expose ports 8443 and
9443 to the internet without a firewall; on Linux, ports published by Docker bypass
`ufw`/`firewalld`. E-mail alerts and corporate
sign-in (SSO) use the variables described in [deploy/README.md](../deploy/README.md).

### E-mail alerts and corporate sign-in (optional)

Webhooks (Slack, Teams, Discord) need nothing here: add them in **Alertas**. For e-mail, create or
edit the `.env` file in the same folder:

```dotenv
AUDIDASH_SMTP_HOST=smtp.example.com
AUDIDASH_SMTP_FROM=audidash@example.com
AUDIDASH_SMTP_USERNAME=audidash@example.com
```

The password does not go in that file. This command asks for it without showing it and keeps it in the
private volume:

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --set smtp_password
```

```bash
docker compose up -d
```

```bash
docker compose restart server
```

For corporate sign-in, keep this order. First store the client secret the provider showed when you
registered the app:

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --set oidc_client_secret
```

Then fill in `.env` the `AUDIDASH_OIDC_*` variables of the [SSO guide](../deploy/README.md), except
`AUDIDASH_OIDC_CLIENT_SECRET`, which this install ignores. Finally apply:

```bash
docker compose up -d
```

```bash
docker compose restart server
```

If the dashboard does not come back, a value is missing: `docker compose logs server` says which.

The server needs a way out to the internet only for these three uses. To close it, put
`AUDIDASH_OFFLINE=true` in `.env` and run `docker compose down` and `docker compose up -d`.

## 2. Desktop app

See [Download the app](../README.en.md#download-the-app): download your system's file from the
same release page, check its hash and open it. To connect the computer to the server:

1. In the dashboard, under **Dispositivos**, type the computer's name and click **Gerar token**.
   Copy the **invite** shown (treat it like a password; valid for 24 hours, once).
2. In the app, under **Conta › Cadastrar dispositivo**, paste the invite, click **Usar
   convite**, then **Verificar servidor**, **Avançar** and **Cadastrar**. From the command line:
   `audidash enroll --invite`.
3. Log in under **Conta › Entrar** ([app guide](desktop.en.md)).

## Common problems

- **`docker: command not found` or "Cannot connect to the Docker daemon"**: Docker is not
  installed or not running. Open Docker Desktop and wait until it is ready.
- **The page does not open**: wait a minute after `up -d` (the first start creates the database
  and the CA) and check `docker compose logs server`.
- **Port 8443 or 9443 in use**: another program uses it; close it or change `ports:` in
  `docker-compose.yml`.
- **"o servidor já tem contas"** when asking for the code: the administrator already exists;
  sign in at <https://localhost:8443/login>.
- **Someone forgot the password or lost the phone**: an administrator clicks **Usuários › Repor
  acesso** and ticks "também o autenticador" if the phone was lost. A temporary password appears; it
  is valid for 24 hours.
- **The only administrator is locked out**: in the server folder, run
  `docker compose exec server audidash-server reset-admin --username NAME`. It asks for a new
  password (not shown on screen) and you enrol the authenticator again at the next sign-in.
