"""The cloud plugins against the simulated clouds, through the real CLI and up to the dashboard."""

from __future__ import annotations

import html
import json
import re
import secrets
from collections.abc import Callable
from typing import Any

import httpx

from lab import checks, web
from lab.state import Lab

AZURE = ("azure-defender-plans", "azure-nsg-open", "azure-storage-public",
         "azure-users-without-mfa")  # fmt: skip
GCP = ("gcp-buckets-public", "gcp-firewall-open", "gcp-service-account-keys")
AWS = ("aws-cloudtrail", "aws-ebs-rds-encryption", "aws-iam-mfa-and-keys", "aws-root-account",
       "aws-s3-public-buckets", "aws-security-groups-open")  # fmt: skip
# moto cannot give an account a root with MFA nor a proper trail: these two only have a weak case.
# Its credential report has no line for the root user, and the plugin rightly says so.
SIMULATOR_GAPS = ("ROOT-PARTIAL-CHECK",)
AWS_CAREFUL = tuple(p for p in AWS if p not in ("aws-cloudtrail", "aws-root-account"))
Order = Callable[[dict[str, Any]], str]


def _critical(http: httpx.Client, lab: Lab, path: str, data: dict[str, str], page: str) -> str:
    """Send a form that may ask for the administrator's code again, as a person would answer."""
    for _ in range(3):
        answer = web.post(http, path, data, page)
        if not answer.headers.get("location", "").startswith("/confirm"):
            checks._expect(answer.status_code == 200, f"{path} respondeu {answer.status_code}")
            return answer.text
        code = {"totp": web.code(lab.admin_totp_secret), "next": page}
        web.post(http, "/confirm", code, f"/confirm?next={page}")
    raise checks.Failed(f"o painel não aceitou a confirmação para {path}")


def _aws_jobs(account: dict[str, str]) -> list[dict[str, Any]]:
    """The careful account is reached as companies do it: by assuming a role in it."""
    keys = {"aws_access_key_id": account["id"], "aws_secret_access_key": account["key"]}
    role = {**keys, "aws_role_arn": account["role"]}
    return [
        {"asset": "lab-aws-weak", "type": "aws", "plugins": AWS, "address": account["weak"],
         "credentials": keys},
        {"asset": "lab-aws-hardened", "type": "aws", "plugins": AWS_CAREFUL,
         "address": account["hardened"], "credentials": role},
    ]  # fmt: skip


def _jobs(lab: Lab) -> list[dict[str, Any]]:
    jobs = []
    for name, customer in lab.clouds["azure"].items():
        given = {f"azure_{k}": customer[v] for k, v in
                 (("tenant_id", "tenant"), ("client_id", "client_id"),
                  ("client_secret", "client_secret"))}  # fmt: skip
        jobs.append({"asset": f"lab-azure-{name}", "type": "azure", "plugins": AZURE,
                     "address": customer["subscription"], "credentials": given})  # fmt: skip
    for name, customer in lab.clouds["gcp"].items():
        key = {
            "type": "service_account",
            "client_email": customer["client_email"],
            "private_key_id": "lab",
            "private_key": customer["private_key"],
            "token_uri": "https://oauth2.googleapis.com/token",  # nosec B105
        }
        jobs.append({"asset": f"lab-gcp-{name}", "type": "gcp", "plugins": GCP,
                     "address": customer["project"],
                     "credentials": {"gcp_service_account_key": json.dumps(key)}})  # fmt: skip
    return jobs


def _order(lab: Lab, jobs: list[dict[str, Any]]) -> dict[str, Any]:
    http = checks.local_admin(lab)
    known = http.get(f"{web.PANEL}/assets").text
    for job in jobs:
        if job["asset"] not in known:
            data = {"name": job["asset"], "address": job["address"], "asset_type": job["type"],
                    "criticality": "medium", "tags": "lab"}  # fmt: skip
            made = web.post(http, "/assets", data, "/assets")
            checks._expect(made.status_code == 303, f"o ativo {job['asset']} não foi criado")
    device = f"analista-{secrets.token_hex(3)}"
    page = _critical(http, lab, "/devices/tokens", {"name": device}, "/devices")
    invite = re.search(r'id="enroll-invite">([^<]+)<', page)
    page = _critical(http, lab, "/cli-access/code", {}, "/cli-access")
    code = re.search(r'data-login-code="([^"]+)"', page)
    if invite is None or code is None:
        raise checks.Failed("o painel não mostrou o convite ou o código da CLI")
    return {"device": device, "invite": html.unescape(invite.group(1)).strip(),
            "code": code.group(1), "jobs": jobs}  # fmt: skip


def check_clouds(
    lab: Lab, analyst: Order, writes: Callable[[], str], aws: Callable[[], str]
) -> None:
    jobs = [*_jobs(lab), *_aws_jobs(json.loads(aws()))]
    lines = [
        json.loads(line) for line in analyst(_order(lab, jobs)).splitlines() if line.startswith("{")
    ]
    # bubblewrap where the host allows it in a container, Landlock where not (Ubuntu's AppArmor).
    sandbox = lines[0].get("sandbox", "") if lines else ""
    checks._expect("isolamento: ativo" in sandbox, f"os plugins rodaram sem isolamento: {sandbox}")
    print(f"         ({sandbox})")
    runs = {(r["asset"], r["plugin"]): r for r in lines[1:]}
    checks._expect(
        len(runs) == sum(len(job["plugins"]) for job in jobs), f"só {len(runs)} execuções"
    )
    problems = []
    for (asset, plugin), run in sorted(runs.items()):
        found, weak = [i for i, _item in run["found"]], asset.endswith("-weak")
        if run["code"] != 0 or any("PARTIAL" in f for f in found if f not in SIMULATOR_GAPS):
            problems.append(f"{plugin} em {asset}: {run['status']} {run['error'] or found}")
        elif bool(found) is not weak:
            problems.append(f"{plugin} em {asset}: achados {found}")
    checks._expect(not problems, "; ".join(problems)[:600])
    checks._expect(json.loads(writes()) == [], "um plugin tentou escrever na Azure ou no Google")
    for job in jobs:
        weak, rows = job["asset"].endswith("-weak"), findings_on_the_dashboard(lab, job["asset"])
        checks._expect(bool(rows) is weak, f"o painel mostra {rows} achados de {job['asset']}")


def findings_on_the_dashboard(lab: Lab, asset: str) -> int:
    """How many findings of this asset a person sees: its name alone proves nothing."""
    http = checks.local_admin(lab)
    listed = http.get(f"{web.PANEL}/findings").text
    option = re.search(rf'<option value="([0-9a-f-]{{36}})"[^>]*>\s*{re.escape(asset)}\s*<', listed)
    if option is None:
        raise checks.Failed(f"o ativo {asset} não está no filtro do painel")
    page = http.get(f"{web.PANEL}/findings", params={"asset": option.group(1)}).text
    return len(set(re.findall(r"/findings/([0-9a-f-]{36})", page)))
