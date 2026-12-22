"""Shared page context for authenticated dashboard pages (navigation, CSRF, current user)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from audidash_server.auth.stepup import RETURN_PAGES, confirm_url, is_recent
from audidash_server.models import Role, Session, User


@dataclass(frozen=True)
class NavItem:
    key: str
    label: str
    href: str
    admin_only: bool = False


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("overview", "Visão geral", "/"),
    NavItem("assets", "Ativos", "/assets"),
    NavItem("findings", "Achados", "/findings"),
    NavItem("runs", "Execuções", "/runs"),
    NavItem("plugins", "Plugins", "/plugins"),
    NavItem("devices", "Dispositivos", "/devices"),
    NavItem("cli_access", "Acesso pela CLI", "/cli-access"),
    NavItem("account", "Minha conta", "/account"),
    NavItem("users", "Usuários", "/users", admin_only=True),
    NavItem("alerts", "Alertas", "/alerts", admin_only=True),
    NavItem("audit", "Auditoria", "/audit", admin_only=True),
)


def nav_for(user: User) -> list[NavItem]:
    return [i for i in NAV_ITEMS if not i.admin_only or user.role is Role.admin]


def _confirm_link(sess: Session, current: str) -> str | None:
    """Where to confirm before filling a form, on the pages with critical actions."""
    page = next((i.href for i in NAV_ITEMS if i.key == current), "/")
    return confirm_url(page) if page in RETURN_PAGES and not is_recent(sess) else None


def page_context(user: User, sess: Session, current: str, **extra: Any) -> dict[str, Any]:
    return {
        "user": user,
        "csrf_token": sess.csrf_token,
        "nav_items": [] if user.must_change_password else nav_for(user),
        "current_nav": current,
        "confirm_link": _confirm_link(sess, current),
        **extra,
    }
