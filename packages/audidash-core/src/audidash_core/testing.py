"""Test doubles shared by the core, CLI and desktop test suites (never used at runtime)."""

from __future__ import annotations

from keyring.backend import KeyringBackend
from keyring.errors import PasswordDeleteError


class InMemoryKeyring(KeyringBackend):
    """A keyring backend that keeps secrets in a dict; set ``fail_with`` to simulate errors."""

    priority = 1

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self.store: dict[tuple[str, str], str] = {}
        self.fail_with: Exception | None = None

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with

    def set_password(self, service: str, username: str, password: str) -> None:
        self._maybe_fail()
        self.store[(service, username)] = password

    def get_password(self, service: str, username: str) -> str | None:
        self._maybe_fail()
        return self.store.get((service, username))

    def delete_password(self, service: str, username: str) -> None:
        self._maybe_fail()
        try:
            del self.store[(service, username)]
        except KeyError:
            raise PasswordDeleteError("not found") from None
