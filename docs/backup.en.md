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

## Restore

On a new machine, put the `docker-compose.yml` of the **same version** and the backup in one folder.
On the old machine, first remove the current install with `docker compose down -v` (this deletes its
data, so check that you have the backup).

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
If you did the restore, accept the restored database:

```bash
docker compose exec server audidash-server audit accept-restore
```

The command refuses an altered log and records the acceptance in it. If you did **not** restore
anything, do not accept it: treat it as a possible attack.

The server key (`AUDIDASH_SECRET_KEY`) also seals the audit log. If it is replaced by hand, the check
fails from the first sealed entry on.

## Take the audit log out

```bash
docker compose exec -T server audidash-server audit export
```

One JSON entry per line. With `--after-seq N`, only the entries after number `N`.
