"""The four Azure and three GCP plugins against recorded JSON served over the TLS fixture."""

import pytest
from cloud_harness import (
    PROJECT,
    SUBSCRIPTION,
    CloudStub,
    FakeServer,
    PluginRun,
    Reply,
    azure_payload,
    fixture,
    gcp_payload,
    ok,
    run_cloud_plugin,
)

ARM = "management.azure.com"
GRAPH = "graph.microsoft.com"
SECRET = "test-bearer-token"  # noqa: S105 - the fake token the harness sends


def forbidden(provider: str) -> Reply:
    return Reply(403, fixture(f"{provider}/forbidden.json"), {"Content-Type": "application/json"})


def execute(plugin: str, server: FakeServer, payload: dict) -> PluginRun:
    result = run_cloud_plugin(plugin, server, payload)
    assert result.returncode == 0, result.stderr
    assert result.output is not None
    assert SECRET not in result.stdout + result.stderr
    return result


def findings(result: PluginRun) -> list:
    assert result.output is not None
    return list(result.output.findings)


def assert_get_only(stub: CloudStub) -> None:
    assert {seen.method for seen in stub.requests} == {"GET"}
    assert all(seen.headers["authorization"].startswith("Bearer ") for seen in stub.requests)


# ---- azure-users-without-mfa --------------------------------------------------------------

MFA_PATH = "/v1.0/reports/authenticationMethods/userRegistrationDetails"


def test_users_without_mfa_follows_pages_and_skips_guests(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(
        [ok("azure/graph_mfa_weak_page1.json"), ok("azure/graph_mfa_weak_page2.json")],
        host=GRAPH,
        path=MFA_PATH,
    )
    result = execute("azure-users-without-mfa", fixture_mode, azure_payload(graph=True))
    by_user = {f.item_key: f for f in findings(result)}
    assert set(by_user) == {"u1", "u3"}
    assert by_user["u1"].id == "ENTRA-ADMIN-NO-MFA"
    assert by_user["u1"].severity == "high"
    assert by_user["u3"].id == "ENTRA-USER-NO-MFA"
    assert "guest_ext" not in result.stdout
    assert len(stub.requests) == 2
    assert_get_only(stub)


def test_users_without_mfa_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("azure/graph_mfa_hardened.json"), host=GRAPH, path=MFA_PATH)
    assert execute("azure-users-without-mfa", fixture_mode, azure_payload(graph=True)).ids == []


def test_users_without_mfa_partial_when_graph_denies(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("azure"), host=GRAPH)
    result = execute("azure-users-without-mfa", fixture_mode, azure_payload(graph=True))
    assert result.ids == ["MFA-PARTIAL-CHECK"]
    assert "permissão negada: AuditLog.Read.All" in findings(result)[0].title


def test_users_without_mfa_needs_the_graph_token(fixture_mode: FakeServer) -> None:
    result = run_cloud_plugin("azure-users-without-mfa", fixture_mode, azure_payload(graph=False))
    assert result.returncode == 1
    assert "azure_graph_token" in result.stderr


# ---- azure-storage-public -----------------------------------------------------------------

STORAGE_PATH = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Storage/storageAccounts"


def test_storage_public_flags_the_weak_account_only(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("azure/storage_weak.json"), host=ARM, path=STORAGE_PATH)
    result = execute("azure-storage-public", fixture_mode, azure_payload())
    assert set(result.ids) == {
        "STORAGE-PUBLIC-BLOB-ACCESS",
        "STORAGE-HTTP-ALLOWED",
        "STORAGE-WEAK-TLS",
    }
    assert all("stweak" in f.evidence for f in findings(result))
    assert "api-version=2023-01-01" in stub.requests[0].path
    assert_get_only(stub)


def test_storage_public_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("azure/storage_hardened.json"), host=ARM, path=STORAGE_PATH)
    assert execute("azure-storage-public", fixture_mode, azure_payload()).ids == []


def test_storage_public_partial_when_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("azure"), host=ARM)
    result = execute("azure-storage-public", fixture_mode, azure_payload())
    assert result.ids == ["STORAGE-PARTIAL-CHECK"]
    assert "Microsoft.Storage/storageAccounts/read" in findings(result)[0].title


# ---- azure-nsg-open -----------------------------------------------------------------------

NSG_PATH = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Network/networkSecurityGroups"


def test_nsg_open_follows_next_link_and_flags_internet_sources(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(
        [ok("azure/nsg_weak_page1.json"), ok("azure/nsg_weak_page2.json")], host=ARM, path=NSG_PATH
    )
    result = execute("azure-nsg-open", fixture_mode, azure_payload())
    assert set(result.ids) == {"NSG-OPEN-PORT-22", "NSG-OPEN-PORT-3389", "NSG-OPEN-ALL-PORTS"}
    assert {f.item_key.rsplit("/", 1)[-1] for f in findings(result)} == {"nsg-ssh", "nsg-rdp"}
    assert len(stub.requests) == 2
    assert_get_only(stub)


def test_nsg_open_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("azure/nsg_hardened.json"), host=ARM, path=NSG_PATH)
    assert execute("azure-nsg-open", fixture_mode, azure_payload()).ids == []


def test_nsg_open_partial_when_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("azure"), host=ARM)
    assert execute("azure-nsg-open", fixture_mode, azure_payload()).ids == ["NSG-PARTIAL-CHECK"]


# ---- azure-defender-plans -----------------------------------------------------------------

PRICINGS_PATH = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Security/pricings"


def test_defender_plans_flags_free_tier_plans(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("azure/defender_weak.json"), host=ARM, path=PRICINGS_PATH)
    result = execute("azure-defender-plans", fixture_mode, azure_payload())
    severities = {f.item_key: f.severity for f in findings(result)}
    assert severities == {"VirtualMachines": "medium", "Dns": "low"}
    assert_get_only(stub)


def test_defender_plans_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("azure/defender_hardened.json"), host=ARM, path=PRICINGS_PATH)
    assert execute("azure-defender-plans", fixture_mode, azure_payload()).ids == []


def test_defender_plans_partial_when_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("azure"), host=ARM)
    assert execute("azure-defender-plans", fixture_mode, azure_payload()).ids == [
        "DEFENDER-PARTIAL-CHECK"
    ]


# ---- gcp-buckets-public -------------------------------------------------------------------

GCS = "storage.googleapis.com"


def gcs_stub(fixture_mode: FakeServer, listing: list[str], weak_iam: str) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(
        [ok(name) for name in listing], host=GCS, path="/storage/v1/b", query={"project": PROJECT}
    )
    stub.on(ok(weak_iam), host=GCS, path="/storage/v1/b/weak-bucket/iam")
    stub.on(ok("gcp/bucket_iam_private.json"), host=GCS, path="/storage/v1/b/good-bucket/iam")
    return stub


def test_gcs_public_flags_the_open_bucket_across_pages(fixture_mode: FakeServer) -> None:
    stub = gcs_stub(
        fixture_mode,
        ["gcp/buckets_page1.json", "gcp/buckets_page2.json"],
        "gcp/bucket_iam_public.json",
    )
    result = execute("gcp-buckets-public", fixture_mode, gcp_payload())
    assert set(result.ids) == {"GCS-BUCKET-PUBLIC", "GCS-NO-UNIFORM-ACCESS"}
    assert {f.evidence.split(";")[0] for f in findings(result)} == {"bucket=weak-bucket"}
    assert "pageToken=b2" in stub.requests[1].path
    assert_get_only(stub)


def test_gcs_public_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    gcs_stub(fixture_mode, ["gcp/buckets_hardened.json"], "gcp/bucket_iam_private.json")
    assert execute("gcp-buckets-public", fixture_mode, gcp_payload()).ids == []


def test_gcs_public_partial_when_listing_is_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("gcp"), host=GCS)
    result = execute("gcp-buckets-public", fixture_mode, gcp_payload())
    assert result.ids == ["GCS-PARTIAL-CHECK"]
    assert "storage.buckets.list" in findings(result)[0].title


def test_gcs_public_partial_when_one_bucket_policy_is_denied(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(ok("gcp/buckets_hardened.json"), host=GCS, path="/storage/v1/b")
    stub.on(forbidden("gcp"), host=GCS, path="/storage/v1/b/good-bucket/iam")
    result = execute("gcp-buckets-public", fixture_mode, gcp_payload())
    assert result.ids == ["GCS-PARTIAL-CHECK"]


# ---- gcp-service-account-keys -------------------------------------------------------------

IAM_HOST = "iam.googleapis.com"
CRM_HOST = "cloudresourcemanager.googleapis.com"
SA_BASE = f"/v1/projects/{PROJECT}/serviceAccounts"
DEPLOY = "deploy@audit-project.iam.gserviceaccount.com"
CLEAN = "clean@audit-project.iam.gserviceaccount.com"


def sa_stub(fixture_mode: FakeServer, deploy_keys: str, policy: str) -> CloudStub:
    stub = CloudStub(fixture_mode)
    stub.on(ok("gcp/service_accounts.json"), host=IAM_HOST, path=SA_BASE)
    stub.on(
        ok(deploy_keys),
        host=IAM_HOST,
        path=f"{SA_BASE}/{DEPLOY}/keys",
        query={"keyTypes": "USER_MANAGED"},
    )
    stub.on(ok("gcp/sa_keys_none.json"), host=IAM_HOST, path=f"{SA_BASE}/{CLEAN}/keys")
    stub.on(ok(policy), host=CRM_HOST, method="POST", path=f"/v1/projects/{PROJECT}:getIamPolicy")
    return stub


def test_service_account_keys_flags_old_keys_and_admin_roles(fixture_mode: FakeServer) -> None:
    stub = sa_stub(fixture_mode, "gcp/sa_keys_old.json", "gcp/project_policy_weak.json")
    result = execute("gcp-service-account-keys", fixture_mode, gcp_payload())
    assert sorted(result.ids) == ["SA-ADMIN-ROLE"] * 3 + ["SA-KEY-OLD", "SA-USER-MANAGED-KEY"]
    old = result.by_id("SA-KEY-OLD")
    assert [f.item_key for f in old] == [f"{DEPLOY}:oldkey1"]
    members = {f.item_key.split(":")[0] for f in result.by_id("SA-ADMIN-ROLE")}
    assert members == {DEPLOY, "123-compute@developer.gserviceaccount.com", CLEAN}
    assert "cloudservices" not in result.stdout
    assert {(s.method, s.path.split("?")[0]) for s in stub.requests if s.method != "GET"} == {
        ("POST", f"/v1/projects/{PROJECT}:getIamPolicy")
    }


def test_service_account_keys_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    sa_stub(fixture_mode, "gcp/sa_keys_none.json", "gcp/project_policy_hardened.json")
    assert execute("gcp-service-account-keys", fixture_mode, gcp_payload()).ids == []


def test_service_account_keys_partial_when_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("gcp"))
    result = execute("gcp-service-account-keys", fixture_mode, gcp_payload())
    assert result.ids == ["SA-PARTIAL-CHECK", "SA-PARTIAL-CHECK"]
    titles = " ".join(f.title for f in findings(result))
    assert "iam.serviceAccountKeys.list" in titles
    assert "resourcemanager.projects.getIamPolicy" in titles


# ---- gcp-firewall-open --------------------------------------------------------------------

FIREWALLS_PATH = f"/compute/v1/projects/{PROJECT}/global/firewalls"


def test_firewall_open_follows_pages_and_flags_ssh_rdp_and_all(fixture_mode: FakeServer) -> None:
    stub = CloudStub(fixture_mode)
    stub.on(
        [ok("gcp/firewalls_weak_page1.json"), ok("gcp/firewalls_weak_page2.json")],
        host="compute.googleapis.com",
        path=FIREWALLS_PATH,
    )
    result = execute("gcp-firewall-open", fixture_mode, gcp_payload())
    assert {f.item_key: f.id for f in findings(result)} == {
        "allow-ssh": "GCP-FW-OPEN-PORT-22",
        "allow-rdp": "GCP-FW-OPEN-PORT-3389",
        "allow-everything": "GCP-FW-OPEN-ALL-PORTS",
        "allow-tcp-any": "GCP-FW-OPEN-ALL-PORTS",
    }
    assert_get_only(stub)


def test_firewall_open_is_clean_on_hardened_data(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(ok("gcp/firewalls_hardened.json"), path=FIREWALLS_PATH)
    assert execute("gcp-firewall-open", fixture_mode, gcp_payload()).ids == []


def test_firewall_open_partial_when_denied(fixture_mode: FakeServer) -> None:
    CloudStub(fixture_mode).on(forbidden("gcp"))
    assert execute("gcp-firewall-open", fixture_mode, gcp_payload()).ids == ["GCP-FW-PARTIAL-CHECK"]


# ---- shared -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plugin", "payload"),
    [
        ("azure-storage-public", azure_payload()),
        ("azure-nsg-open", azure_payload()),
        ("azure-defender-plans", azure_payload()),
        ("gcp-buckets-public", gcp_payload()),
        ("gcp-service-account-keys", gcp_payload()),
        ("gcp-firewall-open", gcp_payload()),
    ],
)
def test_bearer_plugins_fail_without_their_token(
    plugin: str, payload: dict, fixture_mode: FakeServer
) -> None:
    result = run_cloud_plugin(plugin, fixture_mode, {**payload, "credentials": {}})
    assert result.returncode == 1
    assert "Traceback" not in result.stderr
    assert SECRET not in result.stderr
