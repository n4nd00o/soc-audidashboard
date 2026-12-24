# Backup and restore

[Português](backup.md)

For an install made with [Install in 10 minutes](install.en.md). Run the commands in the folder of
`docker-compose.yml`, in PowerShell or in a Linux or macOS terminal.

## Back up

The server stops for a few seconds, so the database and the files come from the same moment.

```bash
docker compose stop
```

```bash
docker run --rm --user 0 --network none --entrypoint sh -v audidash_db_data:/v/db_data:ro -v audidash_server_data:/v/server_data:ro -v audidash_secrets:/v/secrets:ro -v "${PWD}:/backup" $(docker compose images -q db) -c "umask 077 && tar -czf /backup/audidash-backup.tmp -C /v . && tar -tzf /backup/audidash-backup.tmp > /dev/null && mv /backup/audidash-backup.tmp /backup/audidash-backup.tar.gz"
```

```bash
docker compose up -d
```

On Linux the file belongs to root. To be able to copy it:

```bash
sudo chown "$USER" audidash-backup.tar.gz
```

Keep `audidash-backup.tar.gz` (and `.env`, if you made one) somewhere else, **encrypted**: it holds
the whole database and the server's keys. Whoever has that file has the whole system.

**Delete old backups.** They keep findings the dashboard has already deleted and accounts that were
removed, and restoring one brings it all back. Without a rule of your organisation, 90 days is a good
start. After restoring, remove again the accounts removed since the date of the backup.

## Restore

On a new machine, put the `docker-compose.yml` of the **same version** and the backup in one folder.

On the old machine, the current install has to go first. **Keep a second copy of it:** rename the backup
you will restore to `audidash-backup-good.tar.gz`, make another backup now and rename that one to
`audidash-backup-2.tar.gz`. Give the first its name `audidash-backup.tar.gz` back and only then run
`docker compose down -v`, which deletes the data. If the restore fails, the second one takes you back.

```bash
docker compose create
```

```bash
docker run --rm --user 0 --network none --entrypoint sh -v audidash_db_data:/v/db_data -v audidash_server_data:/v/server_data -v audidash_secrets:/v/secrets -v "${PWD}:/backup" $(docker compose images -q db) -c "if [ -e /v/db_data/PG_VERSION ]; then echo 'there is a database here already: nothing was restored'; exit 1; fi; tar -xzf /backup/audidash-backup.tar.gz -C /v"
```

```bash
docker compose up -d
```

Then check the audit log:

```bash
docker compose exec server audidash-server audit verify
```

## If only the database was restored

The server keeps, outside the database, a mark of the last audit entry it checked. If you take only
the database back in time, the check says that entries were removed from the end, because they were.
If you did the restore, follow the steps below.

First move the data to the server's current key, with the server stopped. If the key was never
replaced, the command only says there is nothing to do:

```bash
docker compose stop server
```

```bash
docker compose run --rm migrate rotate-secret-key --after-restore
```

```bash
docker compose up -d
```

Then accept the restored audit log:

```bash
docker compose exec server audidash-server audit accept-restore
```

`accept-restore` refuses an altered log and records the acceptance in it. If you did **not** restore
anything, do not accept it: treat it as a possible attack.

## Replace the server key

The key encrypts authenticators and alert channels and seals the audit log. **Back up first** and run
the three commands one after the other, with nothing in between. Passwords, sessions and devices do not
change.

```bash
docker compose run --rm --no-deps --entrypoint audidash-server init init-secrets --new-secret-key
```

```bash
docker compose stop server
```

```bash
docker compose up -d
```

Before the server starts, the `migrate` step moves everything to the new key at once: all of it or none
of it. If it fails, the server does not start and `docker compose logs migrate` says why. To check,
run `docker compose exec server audidash-server audit verify`. The old keys stay in the private
volume only to open old backups: the running server no longer accepts them.

**If somebody saw the server's files, replacing the key is not enough.** They may already have copied
the authenticator secrets, the webhook addresses, the certificate authority key and the database
password. Replace the key and then:

1. reset everyone's access in **Usuários › Repor acesso**, including the authenticator;
2. create new webhooks in Slack, Teams or Discord and add the alert channels again;
3. make a new install and enroll the computers again: it is the only way to replace the certificate
   authority and the database password.

For the install from source, with `deploy/.env`: copy the current value to
`AUDIDASH_SECRET_KEY_PREVIOUS`, put a new value in `AUDIDASH_SECRET_KEY`, run `docker compose up -d`
and, after the check, delete the `AUDIDASH_SECRET_KEY_PREVIOUS` line.

## Take the audit log out

```bash
docker compose exec -T server audidash-server audit export
```

One JSON entry per line. With `--after-seq N`, only the entries after number `N`.
