# Install in 10 minutes

> [Português](install.md)

Two parts: the **server** (the dashboard, installed once by whoever administers it) and the
**desktop app** (installed by each analyst). No repository clone, no build and no password to
generate by hand.

## 1. Server

**You need:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows or
macOS) or Docker Engine with Compose v2.23+ (Linux), open and running.

1. Create a folder, for example `audidash`.
2. From the [latest release](../../../releases) page, download **`docker-compose.yml`** into it.
3. Open a terminal **in that folder** and run:

   ```bash
   docker compose up -d
   ```

   The first time, Docker downloads the images (a few minutes). The internal passwords are
   created automatically and kept in a private Docker volume.
4. Open <https://localhost:8443>. The browser warns that the certificate is unknown: it is the
   AudiDashboard internal CA. Accept and continue (once per browser).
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
| Update to a new release | download the new `docker-compose.yml` and run `docker compose up -d` |
| Delete everything (data included) | `docker compose down -v` |

### Reach it from other machines

By default the dashboard only listens on `localhost`. To let the team reach it over the network,
create an `.env` file in the same folder with the machine's address (example `192.168.0.10`):

```dotenv
AUDIDASH_BIND_ADDRESS=0.0.0.0
AUDIDASH_DASHBOARD_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_API_HOSTS=localhost,127.0.0.1,192.168.0.10
AUDIDASH_PUBLIC_DASHBOARD_URL=https://192.168.0.10:8443
AUDIDASH_PUBLIC_API_URL=https://192.168.0.10:9443
```

and run `docker compose up -d` again. That file holds no secret. E-mail alerts and corporate
sign-in (SSO) use the variables described in [deploy/README.md](../deploy/README.md).

## 2. Desktop app

See [Download the app](../README.en.md#download-the-app): download your system's file from the
same release page, check its hash and open it. Then, under **Conta**, enrol the computer and log
in ([app guide](desktop.en.md)).

## Common problems

- **`docker: command not found` or "Cannot connect to the Docker daemon"**: Docker is not
  installed or not running. Open Docker Desktop and wait until it is ready.
- **The page does not open**: wait a minute after `up -d` (the first start creates the database
  and the CA) and check `docker compose logs server`.
- **Port 8443 or 9443 in use**: another program uses it; close it or change `ports:` in
  `docker-compose.yml`.
- **"o servidor já tem contas"** when asking for the code: the administrator already exists;
  sign in at <https://localhost:8443/login>.
