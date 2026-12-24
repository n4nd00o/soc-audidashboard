"""`audidash-server` administrative command line."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from typing import IO

import segno
from cryptography import x509
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session as DbSession

from audidash_server import audit, audit_guard, clock, secrets_files
from audidash_server.auth import first_admin, recovery
from audidash_server.auth.passwords import (
    USERNAME_RE,
    WeakPasswordError,
    hash_password,
    validate_password,
)
from audidash_server.auth.totp import encrypt_totp_secret, provisioning_uri, totp_secret_new
from audidash_server.ca import (
    CA,
    SERVER_CERT_DEFAULT_DAYS,
    load_existing_ca,
    load_or_create_ca,
    replace_ca,
    server_cert_problem,
)
from audidash_server.db import init_db, open_engine, run_migrations
from audidash_server.models import Role, User
from audidash_server.services import audit_export, db_access, key_rotation, maintenance, retention
from audidash_server.services.enrollment import create_enrollment_token
from audidash_server.settings import Settings
from audidash_server.web import device_queries as dq


def _err(msg: str, code: int = 1) -> int:
    print(f"erro: {msg}", file=sys.stderr)
    return code


def _load_settings() -> Settings:
    settings = Settings()
    if settings.dev_mode:
        # A random per-process secret key would make the stored TOTP secret undecryptable.
        if not os.environ.get("AUDIDASH_SECRET_KEY"):
            raise ValueError("AUDIDASH_SECRET_KEY must be set to create accounts")
        if not settings.database_url:
            raise ValueError("AUDIDASH_DATABASE_URL is missing")
    else:
        settings.validate_for_production()
    return key_rotation.in_use(settings)


def _read_passwords(username: str, *, from_stdin: bool) -> str | int:
    """The new password (prompted twice, or one line of stdin) or an exit code on failure."""
    try:
        if from_stdin:
            line = sys.stdin.readline()
            if not line:
                return _err("entrada encerrada: nenhuma senha recebida em stdin.", 2)
            password = line.rstrip("\r\n")
        else:
            password = getpass.getpass("Senha: ")
            if getpass.getpass("Confirme a senha: ") != password:
                return _err("as senhas não conferem.")
    except (EOFError, KeyboardInterrupt):
        return _err("entrada interrompida; nada foi alterado.", 2)
    try:
        validate_password(password, username)
    except WeakPasswordError as exc:
        return _err(f"senha rejeitada: {exc}")
    return password


def _open_secret_file(path: Path) -> int:
    """Create the TOTP secret file (0600, never overwriting) BEFORE the account exists."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.open(path, flags, 0o600)


def _show_totp_enrolment(uri: str) -> None:
    """Interactive enrolment only: show the provisioning URI (and QR) on the terminal.

    This is the one intentional place the TOTP secret is displayed; the admin has to load it
    into an authenticator app. Nothing else in create_admin may print or log it.
    """
    print("Cadastre o segundo fator (TOTP) no aplicativo autenticador:")
    print(uri)
    try:
        segno.make(uri, error="m").terminal(out=sys.stdout, compact=True)
    except (UnicodeEncodeError, OSError):  # e.g. a legacy code page on a redirected stdout
        print("(QR code indisponível neste terminal: use a URI acima.)")
    print("Guarde a chave com segurança: ela não será exibida novamente.")


def create_admin(
    username: str, *, password_stdin: bool = False, totp_key_file: Path | None = None
) -> int:
    if not USERNAME_RE.match(username):
        return _err("nome de usuário inválido (3-64 caracteres: letras, números, _ . -).")
    try:
        settings = _load_settings()
    except ValueError as exc:
        return _err(str(exc))

    password = _read_passwords(username, from_stdin=password_stdin)
    if not isinstance(password, str):
        return password

    secret_fd: int | None = None
    if totp_key_file is not None:
        try:
            secret_fd = _open_secret_file(totp_key_file)
        except OSError as exc:
            return _err(f"não foi possível criar {totp_key_file}: {exc.strerror or exc}")
    created = False
    try:
        secret = totp_secret_new()
        engine = open_engine(settings)
        try:
            if settings.dev_mode and settings.database_url.startswith("sqlite"):
                init_db(engine)  # same dev convenience as the app; production uses Alembic
            with DbSession(engine) as db:
                if db.scalars(select(User).where(User.username == username)).first() is not None:
                    return _err(f"o usuário '{username}' já existe; nada foi alterado.")
                user = User(
                    id=uuid.uuid4(),
                    username=username,
                    password_hash=hash_password(password),
                    totp_secret_enc=encrypt_totp_secret(
                        secret, settings.secret_key.get_secret_value()
                    ),
                    role=Role.admin,
                    failed_logins=0,
                    created_at=clock.now(),
                )
                db.add(user)
                audit.record(
                    db,
                    action="user.create",
                    actor_user_id=None,
                    actor_device_id=None,
                    target=username,
                    details={"role": Role.admin.value, "via": "cli"},
                )
                if secret_fd is not None:
                    with os.fdopen(secret_fd, "w", encoding="ascii") as fh:
                        secret_fd = None
                        fh.write(secret + "\n")
                db.commit()
                created = True
        finally:
            engine.dispose()
    finally:
        if secret_fd is not None:
            os.close(secret_fd)
        if totp_key_file is not None and not created:
            totp_key_file.unlink(missing_ok=True)

    print(f"Administrador '{username}' criado.")
    if totp_key_file is not None:
        print(f"Chave TOTP gravada em {totp_key_file} (não exibida).")
        return 0
    _show_totp_enrolment(provisioning_uri(secret, username))
    return 0


def reset_admin(username: str, *, password_stdin: bool = False) -> int:
    """Last resort: whoever runs the server lets a local administrator back in."""
    try:
        settings = _load_settings()
    except ValueError as exc:
        return _err(str(exc))
    password = _read_passwords(username, from_stdin=password_stdin)
    if not isinstance(password, str):
        return password
    engine = open_engine(settings)
    try:
        with DbSession(engine) as db:
            user = db.scalars(select(User).where(User.username == username)).first()
            if user is None or user.role is not Role.admin or user.auth_source != "local":
                return _err(f"'{username}' não é um administrador local; nada foi alterado.")
            recovery.reset_access(db, user, second_factor=True)
            recovery.set_own_password(user, password)  # typed here, so not a temporary one
            user.disabled = False
            audit.record(
                db,
                action="user.access_reset",
                actor_user_id=None,
                actor_device_id=None,
                target=username,
                details={"second_factor_reset": True, "via": "cli"},
            )
            db.commit()
    finally:
        engine.dispose()
    print(f"Acesso de '{username}' reposto. Entre no dashboard e cadastre o autenticador de novo.")
    return 0


def audit_verify() -> int:
    try:
        settings = _ops_settings()  # without the server key every seal would look wrong
        with _db(settings) as db:
            verdict = audit_guard.check(db, settings)
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    if verdict.anchor_problem:
        print("audit chain UNKNOWN: the anchor file is damaged")
    elif verdict.bad_seq is not None:
        print(f"audit chain BROKEN at seq {verdict.bad_seq}")
    elif verdict.cut:
        print("audit chain BROKEN: entries were removed from the end")
    elif not verdict.anchored:
        print("audit chain UNCONFIRMED: the hashes are right, but no anchor file was found")
    else:
        old = f", {verdict.unprotected} from before the seal" if verdict.unprotected else ""
        print(f"audit chain OK ({verdict.total} entries{old})")
    return 0 if verdict.ok and verdict.anchored else 1


def audit_accept_restore() -> int:
    """After restoring a backup: take the restored log as the new reference, on the record."""
    try:
        settings = _ops_settings()
        with _db(settings) as db:
            accepted = audit_guard.accept_restore(db, settings)
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    if not accepted:
        return _err("the restored audit log has a wrong hash or seal; nothing was accepted")
    print("restored audit log accepted")
    return 0


def _write_export(db: DbSession, out: IO[str], after_seq: int) -> int:
    count = 0
    for line in audit_export.lines(db, after_seq):
        out.write(line + "\n")
        count += 1
    return count


def _export_file(db: DbSession, output: Path, after_seq: int) -> int:
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            return _write_export(db, handle, after_seq)
    except BaseException:
        output.unlink(missing_ok=True)  # half an export must not pass for a whole one
        raise


def audit_export_lines(*, output: Path | None, after_seq: int) -> int:
    """Write the audit log as JSON Lines to a new owner-only file, or to stdout."""
    try:
        settings = _ops_settings()
        with _db(settings) as db:
            if output is None:
                count = _write_export(db, sys.stdout, after_seq)
            else:
                count = _export_file(db, output, after_seq)
            audit.record(
                db,
                action="audit.export",
                actor_user_id=None,
                actor_device_id=None,
                target="audit",
                details={"entries": count, "after_seq": after_seq},
            )
            db.commit()
    except FileExistsError:
        return _fail("o arquivo de saída já existe; escolha outro nome")
    except OSError as exc:
        return _fail(f"não foi possível gravar o arquivo ({type(exc).__name__})")
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    print(f"{count} registros exportados", file=sys.stderr)
    return 0


def _fail(msg: str, code: int = 2) -> int:
    print(f"erro: {msg}", file=sys.stderr)
    return code


def _production_settings(*, need_db: bool = True) -> Settings:
    """Settings for operations commands: production-validated unless in dev mode."""
    settings = Settings()
    if not settings.dev_mode:
        settings.validate_for_production()
    elif not os.environ.get("AUDIDASH_CA_PASSPHRASE"):
        raise ValueError("AUDIDASH_CA_PASSPHRASE must be set (dev mode randomises it per process)")
    if need_db and not settings.database_url:
        raise ValueError("AUDIDASH_DATABASE_URL is missing")
    return settings


def _ops_settings(*, need_db: bool = True) -> Settings:
    """The same, with the key the data is under while a new one waits for the restart."""
    return key_rotation.in_use(_production_settings(need_db=need_db))


@contextmanager
def _db(settings: Settings) -> Iterator[DbSession]:
    engine = open_engine(settings)
    try:
        with DbSession(engine) as db:
            yield db
    finally:
        engine.dispose()


def purge(*, dry_run: bool) -> int:
    try:
        settings = _ops_settings()
        with _db(settings) as db:
            if dry_run:
                result = retention.purge(db, settings.retention_days, dry_run=True)
            else:
                maintenance.drop_expired_sign_ins(db, settings)
                result = retention.purge_and_record(db, settings.retention_days, automatic=False)
                db.commit()
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    prefix = "[dry-run] seriam removidos" if dry_run else "removidos"
    print(
        f"{prefix}: {result.runs} execuções, {result.findings} achados, "
        f"{result.events} eventos, {result.alert_deliveries} alertas "
        f"(anteriores a {result.cutoff.isoformat()})"
    )
    return 0


def init_ca(*, force: bool = False) -> int:
    try:
        settings = _ops_settings(need_db=False)
        if force:
            ca, moved = replace_ca(settings.data_dir, settings.ca_passphrase)
            for path in moved:
                print(f"AVISO: arquivo anterior preservado em {path}", file=sys.stderr)
            print(
                "AVISO: uma NOVA CA foi criada; todos os dispositivos inscritos precisam "
                "se reinscrever e o certificado TLS do servidor deve ser reemitido.",
                file=sys.stderr,
            )
            print("CA criada.")
        else:
            existed = load_existing_ca(settings.data_dir, settings.ca_passphrase) is not None
            ca = load_or_create_ca(settings.data_dir, settings.ca_passphrase)
            print("CA já existente." if existed else "CA criada.")
    except (ValueError, OSError) as exc:  # CAError is a ValueError
        return _fail(str(exc))
    print(f"SHA-256: {ca.fingerprint_sha256()}")
    return 0


def _existing_ca(settings: Settings) -> CA | None:
    return load_existing_ca(settings.data_dir, settings.ca_passphrase)


def show_ca_fingerprint() -> int:
    try:
        ca = _existing_ca(_ops_settings(need_db=False))
    except (ValueError, OSError) as exc:
        return _fail(str(exc))
    if ca is None:
        return _fail("CA not initialised — run init-ca", 1)
    print(ca.fingerprint_sha256())
    return 0


def create_token(*, hours: int, created_by: str | None) -> int:
    if not 1 <= hours <= 24 * 30:
        return _fail("--hours deve estar entre 1 e 720", 1)
    try:
        settings = _ops_settings()
        ca = _existing_ca(settings)
        if ca is None:
            return _fail("CA not initialised — run init-ca", 1)
        with _db(settings) as db:
            if created_by is not None:
                owner = db.scalars(
                    select(User).where(
                        User.username == created_by,
                        User.disabled.is_(False),
                        User.role == Role.admin,
                    )
                ).first()
            else:
                admins = db.scalars(
                    select(User).where(User.role == Role.admin, User.disabled.is_(False))
                ).all()
                if len(admins) > 1:
                    return _fail("vários administradores ativos: informe --created-by USUARIO", 1)
                owner = admins[0] if admins else None
            if owner is None:
                return _fail("administrador não encontrado (use --created-by USUARIO)", 1)
            token = create_enrollment_token(db, owner.id, ttl=timedelta(hours=hours))
            audit.record(
                db,
                action="enrollment_token.create",
                actor_user_id=None,
                actor_device_id=None,
                target="<nome-do-dispositivo>",
                details={"created_by": owner.username, "hours": hours, "via": "cli"},
            )
            db.commit()
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    command = dq.enroll_command(
        dashboard_url=settings.public_dashboard_url or dq.PLACEHOLDER_DASHBOARD,
        api_url=settings.public_api_url or dq.PLACEHOLDER_API,
        token=token,
        name="<NOME>",
        ca_fingerprint=ca.fingerprint_sha256(),
    )
    print(f"Token (exibido uma única vez, válido por {hours} h, uso único): {token}")
    print(command)
    return 0


def _write_key(path: Path, data: bytes, *, force: bool) -> None:
    if force:
        path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def issue_server_cert(
    *, hosts: list[str], out_cert: Path, out_key: Path, days: int, force: bool
) -> int:
    try:
        ca = _existing_ca(_ops_settings(need_db=False))
        if ca is None:
            return _fail("CA not initialised — run init-ca", 1)
        if not force and (out_cert.exists() or out_key.exists()):
            return _fail("arquivo de saída já existe (use --force para sobrescrever)", 1)
        cert_pem, key_pem = ca.issue_server_cert(hosts, days)
        out_key.parent.mkdir(parents=True, exist_ok=True)
        out_cert.parent.mkdir(parents=True, exist_ok=True)
        _write_key(out_key, key_pem, force=force)
        out_cert.write_bytes(cert_pem)
    except (ValueError, OSError) as exc:
        return _fail(str(exc))
    print(f"Certificado: {out_cert}")
    print(f"Chave privada (0600): {out_key}")
    return 0


def check_server_cert(*, cert_path: Path, hosts: list[str], min_days: int) -> int:
    """0 = keep the proxy certificate; 1 = reissue it (reason on stderr); 2 = setup error."""
    ca_cert_path = Settings().data_dir / "ca" / "ca.crt"
    try:
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    except (OSError, ValueError):
        return _fail("CA not initialised — run init-ca")
    try:
        cert_pem = cert_path.read_bytes()
    except OSError:
        return _fail(f"{cert_path}: certificado ausente", 1)
    try:
        problem = server_cert_problem(cert_pem, ca_cert, hosts, min_days)
    except ValueError as exc:
        return _fail(str(exc))
    if problem:
        return _fail(f"{cert_path}: {problem}", 1)
    print(f"{cert_path}: OK")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="audidash-server", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="create an admin account (interactive)")
    admin.add_argument("--username", required=True)
    admin.add_argument(
        "--password-stdin",
        action="store_true",
        help="for automation: read the password as one line of stdin instead of prompting",
    )
    admin.add_argument(
        "--totp-secret-out",
        dest="totp_key_file",
        type=Path,
        metavar="FILE",
        help="for automation: write the TOTP secret to FILE (new, mode 0600, never overwritten) "
        "instead of printing it",
    )
    reset_cmd = sub.add_parser(
        "reset-admin",
        help="set a new password for a locked-out local administrator and clear the TOTP",
    )
    reset_cmd.add_argument("--username", required=True)
    reset_cmd.add_argument(
        "--password-stdin",
        action="store_true",
        help="for automation: read the password as one line of stdin instead of prompting",
    )
    audit_cmd = sub.add_parser("audit", help="audit log tools")
    audit_sub = audit_cmd.add_subparsers(dest="audit_command", required=True)
    audit_sub.add_parser("verify", help="verify the audit hash chain")
    audit_sub.add_parser("accept-restore", help="accept the audit log of a restored backup")
    export_cmd = audit_sub.add_parser("export", help="write the audit log as JSON Lines")
    export_cmd.add_argument("--output", type=Path, help="new file (default: standard output)")
    export_cmd.add_argument("--after-seq", type=int, default=0, help="only entries after this one")
    purge_cmd = sub.add_parser("purge", help="delete runs and findings past the retention window")
    purge_cmd.add_argument("--dry-run", action="store_true", help="only report the counts")
    init_cmd = sub.add_parser("init-ca", help="create the internal CA if it does not exist")
    init_cmd.add_argument(
        "--force", action="store_true", help="start a NEW CA, keeping the old files renamed"
    )
    sub.add_parser("show-ca-fingerprint", help="print the CA certificate SHA-256")
    sub.add_parser("setup-code", help="print the installation code for the first administrator")
    secrets_cmd = sub.add_parser(
        "init-secrets", help="create the missing secret files (single-file install, first start)"
    )
    secrets_cmd.add_argument(
        "--dir", type=Path, default=Path("/secrets"), help="private secrets directory"
    )
    secrets_cmd.add_argument(
        "--proxy-dir", type=Path, help="also copy proxy_secret alone here (the proxy's volume)"
    )
    secrets_cmd.add_argument(
        "--db-dir", type=Path, help="also copy database_password alone here (the database's volume)"
    )
    prepare_cmd = sub.add_parser(
        "prepare-database", help="migrate, move to a new key, set the server's account"
    )
    prepare_cmd.add_argument(
        "--server-dir", type=Path, required=True, help="then copy the server's own secrets here"
    )
    secrets_cmd.add_argument(
        "--set", choices=secrets_files.OPTIONAL_SECRETS, help="only type this secret (not echoed)"
    )
    secrets_cmd.add_argument(
        "--stdin", action="store_true", help="with --set: read it from a pipe, for scripts"
    )
    secrets_cmd.add_argument(
        "--new-secret-key", action="store_true", help="only create the next server key"
    )
    rotate_cmd = sub.add_parser("rotate-secret-key", help="move stored data to the current key")
    rotate_cmd.add_argument(
        "--after-restore", action="store_true", help="the database was restored to an older state"
    )
    token_cmd = sub.add_parser("create-enrollment-token", help="issue a single-use enrolment token")
    token_cmd.add_argument("--hours", type=int, default=24)
    token_cmd.add_argument("--created-by", metavar="USERNAME")
    cert_cmd = sub.add_parser("issue-server-cert", help="issue the TLS certificate for the proxy")
    cert_cmd.add_argument("--host", action="append", required=True, dest="hosts")
    cert_cmd.add_argument("--out-cert", type=Path, required=True)
    cert_cmd.add_argument("--out-key", type=Path, required=True)
    cert_cmd.add_argument("--days", type=int, default=SERVER_CERT_DEFAULT_DAYS)
    cert_cmd.add_argument("--force", action="store_true", help="overwrite existing outputs")
    check_cmd = sub.add_parser(
        "check-server-cert", help="exit 0 if the proxy certificate is still good, 1 to reissue"
    )
    check_cmd.add_argument("--cert", type=Path, required=True)
    check_cmd.add_argument("--host", action="append", required=True, dest="hosts")
    check_cmd.add_argument("--min-days", type=int, default=30)
    return parser


def setup_code() -> int:
    """Print the code that /setup asks for, while the server has no account yet."""
    settings = Settings()  # no secret is needed: the code is only read or created
    if not settings.database_url:
        return _err("AUDIDASH_DATABASE_URL is missing")
    engine = open_engine(settings)
    try:
        if settings.dev_mode and settings.database_url.startswith("sqlite"):
            init_db(engine)
        with DbSession(engine) as db:
            if not first_admin.needs_setup(db):
                return _err("o servidor já tem contas; o código de instalação não é mais usado.")
    except SQLAlchemyError:
        return _err("o banco ainda não está pronto; espere o servidor iniciar e tente de novo.")
    finally:
        engine.dispose()
    code = first_admin.ensure_code(settings.data_dir)
    print(f"Código de instalação: {code}")
    print("Digite-o na página /setup do dashboard; ele vale até o primeiro administrador.")
    return 0


def init_secrets(directory: Path, proxy_dir: Path | None = None, db_dir: Path | None = None) -> int:
    """Create each missing secret file; names only are printed, never values."""
    copies = [(d, n, who) for d, n, who in ((proxy_dir, "proxy_secret", "proxy"),
              (db_dir, "database_password", "database")) if d is not None]  # fmt: skip
    try:
        created = secrets_files.init_secrets(directory)
        shared = [(n, who, secrets_files.share_secret(directory, n, d)) for d, n, who in copies]
    except (OSError, secrets_files.SecretFileError) as exc:
        print(f"init-secrets: {exc}", file=sys.stderr)
        return 1
    for name in secrets_files.SECRET_FILES:  # fixed file names only, never a value
        print(f"init-secrets: {'created' if name in created else 'kept'} {name}")
    for name, who, written in shared:
        print(f"init-secrets: {'copied' if written else 'kept'} {name} for the {who}")
    return 0


def set_optional_secret(directory: Path, name: str, *, from_stdin: bool) -> int:
    """Ask for a secret without showing it and keep it in the private volume."""
    if from_stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    elif sys.stdin.isatty():
        value = getpass.getpass(f"{name} (vazio para remover): ")
    else:  # getpass would read it anyway, and this kind of terminal shows what is typed
        return _err("este terminal mostraria a senha digitada: use o PowerShell, ou --stdin")
    try:
        secrets_files.set_optional(directory, name, value)
    except (OSError, secrets_files.SecretFileError) as exc:
        print(f"init-secrets: {exc}", file=sys.stderr)
        return 1
    print("init-secrets: saved" if value else "init-secrets: removed")
    return 0


def new_secret_key(directory: Path) -> int:
    """Create the next server key file; the data moves to it when the server starts."""
    try:
        secrets_files.add_secret_key(directory)
    except (OSError, secrets_files.SecretFileError) as exc:
        print(f"init-secrets: {exc}", file=sys.stderr)
        return 1
    print("init-secrets: created the next server key; restart the server to use it")
    return 0


def rotate_secret_key(*, after_restore: bool = False) -> int:
    """Move stored data from the previous server key to the current one."""
    try:
        settings = _production_settings()
        with _db(settings) as db:
            key_rotation.require_stopped_server(db, settings)
            result = key_rotation.rotate(db, settings, after_restore=after_restore)
            db.commit()
        key_rotation.finish(settings)
    except OSError as exc:
        return _fail(f"não foi possível gravar na pasta de dados ({type(exc).__name__})")
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"banco de dados inacessível ({type(exc).__name__})")
    if result.changed:
        print(
            f"chave do servidor trocada: {result.authenticators} autenticadores, "
            f"{result.channels} canais de alerta e {result.entries} registros de auditoria"
        )
    else:
        print("chave do servidor: nada a fazer")
    if result.unreadable or result.unproven:
        print(
            f"aviso: {result.unreadable} autenticadores ou canais e {result.unproven} registros de "
            "auditoria não são da chave em uso. Se um backup antigo do banco foi restaurado, veja "
            "o guia de backup",
            file=sys.stderr,
        )
    return 0


def prepare_database(server_dir: Path) -> int:
    """Everything that needs the database owner, before the server starts with its own account."""
    try:
        settings = _production_settings()
        if settings.secrets_dir is None:
            raise ValueError("AUDIDASH_SECRETS_DIR is missing")
        password = secrets_files.read_secret(settings.secrets_dir, "database_app_password")
        if password is None:
            raise ValueError("secret file database_app_password is missing")
        run_migrations(settings.database_url)
        moved = rotate_secret_key()
        if moved != 0:
            return moved
        with _db(settings) as db:
            db_access.grant(db, password)
            db.commit()
        # Last: a server that restarts meanwhile must not find a key its data is not under yet.
        secrets_files.share_server(settings.secrets_dir, server_dir)
    except OSError as exc:
        return _fail(f"não foi possível gravar os segredos do servidor ({type(exc).__name__})")
    except ValueError as exc:
        return _fail(str(exc))
    except SQLAlchemyError as exc:
        return _fail(f"não foi possível preparar o banco ({type(exc).__name__})")
    print("banco preparado")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "create-admin":
        return create_admin(
            args.username,
            password_stdin=args.password_stdin,
            totp_key_file=args.totp_key_file,
        )
    if args.command == "reset-admin":
        return reset_admin(args.username, password_stdin=args.password_stdin)
    if args.command == "audit" and args.audit_command == "verify":
        return audit_verify()
    if args.command == "audit" and args.audit_command == "accept-restore":
        return audit_accept_restore()
    if args.command == "audit" and args.audit_command == "export":
        return audit_export_lines(output=args.output, after_seq=args.after_seq)
    if args.command == "purge":
        return purge(dry_run=args.dry_run)
    if args.command == "init-ca":
        return init_ca(force=args.force)
    if args.command == "show-ca-fingerprint":
        return show_ca_fingerprint()
    if args.command == "setup-code":
        return setup_code()
    if args.command == "init-secrets":
        if args.set:
            return set_optional_secret(args.dir, args.set, from_stdin=args.stdin)
        if args.new_secret_key:
            return new_secret_key(args.dir)
        return init_secrets(args.dir, args.proxy_dir, args.db_dir)
    if args.command == "prepare-database":
        return prepare_database(args.server_dir)
    if args.command == "rotate-secret-key":
        return rotate_secret_key(after_restore=args.after_restore)
    if args.command == "create-enrollment-token":
        return create_token(hours=args.hours, created_by=args.created_by)
    if args.command == "issue-server-cert":
        return issue_server_cert(
            hosts=args.hosts,
            out_cert=args.out_cert,
            out_key=args.out_key,
            days=args.days,
            force=args.force,
        )
    if args.command == "check-server-cert":
        return check_server_cert(cert_path=args.cert, hosts=args.hosts, min_days=args.min_days)
    return 2  # pragma: no cover - argparse enforces the choices


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
