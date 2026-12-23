"""Static checks of the single-file install (deploy/install/docker-compose.yml)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

DEPLOY = Path(__file__).resolve().parents[1]
INSTALL = DEPLOY / "install" / "docker-compose.yml"
CADDYFILE = DEPLOY / "Caddyfile"
DOCKERFILE = DEPLOY / "Dockerfile.server"


def _compose() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(INSTALL.read_text(encoding="utf-8"))
    return data


def test_one_file_needs_no_build_and_no_env_file() -> None:
    text = INSTALL.read_text(encoding="utf-8")
    services = _compose()["services"]
    assert set(services) == {"init", "db-files", "db", "migrate", "server", "proxy"}
    for service in services.values():
        assert "build" not in service and "env_file" not in service
    assert ":?" not in text  # nothing is required from the user
    assert "CHANGE_ME" not in text


def test_secrets_live_only_in_the_private_volume() -> None:
    services = _compose()["services"]
    assert services["init"]["network_mode"] == "none"
    env = services["server"]["environment"]
    assert env["AUDIDASH_SECRETS_DIR"] == "/secrets"
    assert (
        "@" in env["AUDIDASH_DATABASE_URL"]
        and ":" not in env["AUDIDASH_DATABASE_URL"].split("//", 1)[1].split("@", 1)[0]
    )  # user only: the password comes from the file
    for name, service in services.items():
        for key in service.get("environment", {}):
            assert not key.endswith(("_SECRET", "_PASSPHRASE", "_PASSWORD", "_KEY")), (name, key)
    assert services["db"]["environment"]["POSTGRES_PASSWORD_FILE"] == (
        "/run/secrets/database_password"  # noqa: S105 - a file path, not a secret
    )
    mounts = {name: service.get("volumes", []) for name, service in services.items()}
    assert "secrets:/secrets" in mounts["init"]
    assert "secrets:/secrets:ro" in mounts["migrate"]
    assert "server_secret:/secrets:ro" in mounts["server"]


def test_services_start_in_order_and_are_hardened() -> None:
    services = _compose()["services"]
    assert services["db"]["depends_on"]["init"]["condition"] == "service_completed_successfully"
    assert services["migrate"]["depends_on"]["db"]["condition"] == "service_healthy"
    assert (
        services["server"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    )
    assert services["proxy"]["depends_on"]["server"]["condition"] == "service_healthy"
    for name, service in services.items():
        assert service["read_only"] is True, name
        assert service["cap_drop"] == ["ALL"], name
        assert "no-new-privileges:true" in service["security_opt"], name


def test_only_the_proxy_publishes_ports_and_on_loopback_by_default() -> None:
    services = _compose()["services"]
    assert [n for n, s in services.items() if s.get("ports")] == ["proxy"]
    for port in services["proxy"]["ports"]:
        assert port.startswith("${AUDIDASH_BIND_ADDRESS:-127.0.0.1}:")


def test_the_proxy_reads_the_demo_caddyfile_from_its_private_volume() -> None:
    """Compose cannot inject configs into a read-only service: init copies it from the image."""
    data = _compose()
    assert "configs" not in data and "configs" not in data["services"]["proxy"]
    assert "deploy/Caddyfile /app/Caddyfile" in DOCKERFILE.read_text(encoding="utf-8")
    init = " ".join(data["services"]["init"]["entrypoint"])
    assert "cp /app/Caddyfile /proxy-secret/" in init
    assert "--config /proxy-secret/Caddyfile" in " ".join(data["services"]["proxy"]["entrypoint"])
    assert data["services"]["proxy"]["read_only"] is True


def test_the_image_has_a_private_secrets_directory() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert (
        "/secrets" in text
        and "chmod 0700 /data /data/proxy /secrets /proxy-secret /db-secret" in text
    )


def test_the_proxy_sees_only_its_own_secret() -> None:
    services = _compose()["services"]
    proxy_mounts = services["proxy"]["volumes"]
    assert not any(m.startswith("secrets:") for m in proxy_mounts)
    assert "proxy_secret:/proxy-secret:ro" in proxy_mounts
    assert "/proxy-secret/proxy_secret" in " ".join(services["proxy"]["entrypoint"])
    init = " ".join(services["init"]["entrypoint"])
    assert "audidash-server init-secrets --dir /secrets --proxy-dir /proxy-secret" in init
    assert "proxy_secret:/proxy-secret" in services["init"]["volumes"]
    assert "/proxy-secret" in DOCKERFILE.read_text(encoding="utf-8")


def test_the_database_runs_our_patched_postgres_image() -> None:
    db = _compose()["services"]["db"]
    assert db["image"] == "${AUDIDASH_DB_IMAGE:-@AUDIDASH_DB_IMAGE@}"
    assert db["user"] == "10001:10001" and "cap_add" not in db  # no root, no capability
    text = (DEPLOY / "Dockerfile.postgres").read_text(encoding="utf-8")
    assert re.search(r"^FROM postgres:16\.\d+-alpine@sha256:[0-9a-f]{64} AS patched$", text, re.M)
    assert "apk upgrade --no-cache" in text and "rm -f /usr/local/bin/gosu" in text
    # One flattened layer: the removed gosu must not survive in a lower layer for scanners.
    assert "FROM scratch" in text and "COPY --from=patched / /" in text
    for keep in ("ENV PGDATA=/var/lib/postgresql/data", 'ENTRYPOINT ["docker-entrypoint.sh"]',
                 'CMD ["postgres"]', "STOPSIGNAL SIGINT", "USER 10001:10001"):  # fmt: skip
        assert keep in text, keep


def test_the_database_sees_only_its_own_password() -> None:
    services = _compose()["services"]
    db_mounts = services["db"]["volumes"]
    assert not any(m.startswith("secrets:") for m in db_mounts)
    assert "db_secret:/run/secrets:ro" in db_mounts
    init = " ".join(services["init"]["entrypoint"])
    assert "--db-dir /db-secret" in init
    assert "db_secret:/db-secret" in services["init"]["volumes"]
    assert "/db-secret" in DOCKERFILE.read_text(encoding="utf-8")


def test_the_proxy_runs_our_rebuilt_caddy_image() -> None:
    proxy = _compose()["services"]["proxy"]
    assert proxy["image"] == "${AUDIDASH_PROXY_IMAGE:-@AUDIDASH_PROXY_IMAGE@}"
    assert proxy["user"] == "10001:10001" and "cap_add" not in proxy
    text = (DEPLOY / "Dockerfile.proxy").read_text(encoding="utf-8")
    assert re.search(r"^FROM golang:1\.\d+\.\d+-alpine@sha256:[0-9a-f]{64} AS build$", text, re.M)
    assert re.search(r"xcaddy@v\d+\.\d+\.\d+", text)
    assert re.search(r"xcaddy build v2\.\d+\.\d+", text)
    # Dependency upgrades use --replace (--with would import the module as a plugin).
    assert re.search(r"--replace golang\.org/x/net=golang\.org/x/net@v\d", text)
    assert "--with " not in text
    assert re.search(r"^FROM alpine:3\.\d+\.\d+@sha256:[0-9a-f]{64}$", text, re.M)
    assert "apk upgrade --no-cache" in text and "USER 10001:10001" in text


def test_only_the_file_owner_step_is_root_and_it_can_do_nothing_else() -> None:
    services = _compose()["services"]
    step = services["db-files"]
    assert services["db"]["depends_on"]["db-files"]["condition"] == "service_completed_successfully"
    assert step["user"] == "0:0" and step["network_mode"] == "none" and step["restart"] == "no"
    assert step["cap_drop"] == ["ALL"] and step["cap_add"] == ["CHOWN", "DAC_READ_SEARCH"]
    assert step["volumes"] == ["db_data:/var/lib/postgresql/data"]
    script = step["entrypoint"][-1]
    assert "chown -hR 10001:10001 ." in script  # -h: never through a link
    assert step["working_dir"] == "/var/lib/postgresql/data"
    # Changing the files of a running database could bring it down halfway through a write.
    assert script.index("postmaster.pid") < script.index("chown")
    for name, service in services.items():
        if name != "db-files":
            assert "cap_add" not in service, name
            assert not str(service.get("user", "10001")).startswith("0"), name


def test_the_server_never_sees_the_database_owner() -> None:
    services = _compose()["services"]
    server, migrate = services["server"], services["migrate"]
    assert not any(m.startswith("secrets:") for m in server["volumes"])
    assert "//audidash_app@db" in server["environment"]["AUDIDASH_DATABASE_URL"]
    assert "//audidash@db" in migrate["environment"]["AUDIDASH_DATABASE_URL"]
    assert server["environment"]["AUDIDASH_DATABASE_PREPARED"] == "1"
    assert migrate["entrypoint"] == ["audidash-server"]
    assert migrate["command"] == ["prepare-database", "--server-dir", "/server-secret"]
    # Only after the data moved to a new key may the server receive it.
    assert "server_secret:/server-secret" in migrate["volumes"]
    assert not any("server_secret" in m for m in services["init"]["volumes"])
    assert "ports" not in migrate and migrate["restart"] == "no"
    assert "/server-secret" in DOCKERFILE.read_text(encoding="utf-8")


def test_the_server_can_reach_the_services_it_talks_to() -> None:
    """Alerts and SSO need a way out; an internal network has none."""
    for path in (INSTALL, DEPLOY / "docker-compose.yml"):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        services, networks = data["services"], data["networks"]
        assert set(services["server"]["networks"]) == {"backend", "outbound"}, path
        assert networks["outbound"] == {"internal": "${AUDIDASH_OFFLINE:-false}"}, path
        assert networks["backend"]["internal"] is True, path
        for name in ("db", "migrate"):
            if name in services:
                assert services[name]["networks"] == ["backend"], (path, name)
        assert "outbound" not in services["proxy"]["networks"], path


def test_both_installs_offer_the_same_alert_and_sso_settings() -> None:
    full = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text(encoding="utf-8"))
    wanted = {
        key
        for key in full["services"]["server"]["environment"]
        if key.startswith(("AUDIDASH_OIDC_", "AUDIDASH_SMTP_", "AUDIDASH_ALERTS_", "AUDIDASH_SSO_"))
    }
    env = _compose()["services"]["server"]["environment"]
    secret = {"AUDIDASH_OIDC_CLIENT_SECRET", "AUDIDASH_SMTP_PASSWORD"}
    assert wanted - set(env) == secret  # those two live in the private volume
    assert "AUDIDASH_SSO_SESSION_HOURS" in wanted  # documented, so it must reach the server
