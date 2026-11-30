import json
import urllib.parse

import pytest
from audidash_sdk._bearer import BearerClient
from audidash_sdk._credentials import CloudToken, token_from_input
from audidash_sdk.azure import (
    AzureClient,
    azure_arm_token_from_input,
    azure_graph_token_from_input,
)
from audidash_sdk.errors import (
    CloudAccessDenied,
    CredentialError,
    HostNotAllowed,
    HttpError,
    PaginationLimit,
)
from audidash_sdk.gcp import GcpClient, gcp_token_from_input
from audidash_sdk.http import AZURE_HOSTS, GCP_HOSTS
from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401

FUTURE = 4102444800  # year 2100
ARM = CloudToken("ARMSECRETTOKEN", 1900000000, "https://management.azure.com/.default", "sub-1")
GRAPH = CloudToken(
    "GRAPHSECRETTOKEN", "2030-01-01T00:00:00Z", "https://graph.microsoft.com/.default"
)
GCP = CloudToken("GCPSECRETTOKEN", 1900000000, "cloud-platform.read-only", "proj-1")
MGMT = "https://management.azure.com"
GRAPH_URL = "https://graph.microsoft.com"
GOOGLE = "https://cloudresourcemanager.googleapis.com"


class Sleeper:
    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)


def js(value: object, status: int = 200, headers: dict[str, str] | None = None) -> Reply:
    return Reply(status, json.dumps(value).encode(), headers or {})


def query_of(seen: Seen) -> dict[str, str]:
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(seen.path).query))


# ---- token parsing --------------------------------------------------------------------------


def test_token_repr_and_str_mask_the_access_token() -> None:
    text = repr(ARM) + str(ARM)
    assert "ARMSECRETTOKEN" not in text
    assert "sub-1" in text


def test_azure_and_gcp_tokens_parse_from_dicts_and_json_strings() -> None:
    arm = {
        "access_token": "T1",
        "expires_at": 1900000000,
        "scope": "https://management.azure.com/.default",
        "subscription_id": "sub-1",
    }
    graph = {"access_token": "T2", "expires_at": "2030-01-01T00:00:00Z", "scope": "g"}
    gcp = {"access_token": "T3", "expires_at": FUTURE + 0.5, "scope": "s", "project_id": "p"}
    data = {
        "credentials": {
            "azure_arm_token": json.dumps(arm),
            "azure_graph_token": graph,
            "gcp_token": gcp,
        }
    }
    assert azure_arm_token_from_input(data) == CloudToken(
        "T1", 1900000000, "https://management.azure.com/.default", "sub-1"
    )
    assert azure_graph_token_from_input(data) == CloudToken("T2", graph["expires_at"], "g", None)
    assert gcp_token_from_input(data) == CloudToken("T3", FUTURE + 0.5, "s", "p")


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "not json SECRETJUNK",
        [],
        {},
        {"access_token": "T", "scope": "s", "subscription_id": "x"},
        {"access_token": "T", "expires_at": True, "scope": "s", "subscription_id": "x"},
        {"access_token": "T", "expires_at": [1], "scope": "s", "subscription_id": "x"},
        {"access_token": "", "expires_at": FUTURE, "scope": "s", "subscription_id": "x"},
        {"access_token": "T", "expires_at": FUTURE, "subscription_id": "x"},
        {"access_token": "T", "expires_at": FUTURE, "scope": "s"},
    ],
)
def test_arm_token_rejects_missing_or_malformed_fields(value: object) -> None:
    with pytest.raises(CredentialError) as caught:
        azure_arm_token_from_input({"credentials": {"azure_arm_token": value}})
    assert "azure_arm_token" in str(caught.value)
    assert "SECRETJUNK" not in str(caught.value)


def test_gcp_token_requires_the_project_id() -> None:
    value = {"access_token": "T", "expires_at": FUTURE, "scope": "s"}
    with pytest.raises(CredentialError, match="project_id"):
        gcp_token_from_input({"credentials": {"gcp_token": value}})


def test_token_from_input_without_id_key_ignores_extra_fields() -> None:
    value = {"access_token": "T", "expires_at": FUTURE, "scope": "s", "subscription_id": "ignored"}
    assert token_from_input({"credentials": {"t": value}}, "t").scope_id is None


# ---- bearer client: auth, errors, retry -----------------------------------------------------


def test_get_json_sends_the_bearer_token(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/subscriptions/s", js({"ok": True}))
    client = BearerClient(AZURE_HOSTS)
    assert client.get_json(f"{MGMT}/subscriptions/s", ARM) == {"ok": True}
    seen = fixture_mode.seen[0]
    assert seen.headers["authorization"] == "Bearer ARMSECRETTOKEN"
    assert seen.headers["accept"] == "application/json"


@pytest.mark.parametrize("status", [401, 403])
def test_401_and_403_become_cloud_access_denied(fixture_mode: FakeServer, status: int) -> None:
    body = {"error": {"code": "AuthorizationFailed", "message": "Bearer ARMSECRETTOKEN denied"}}
    fixture_mode.route("/x", js(body, status))
    with pytest.raises(CloudAccessDenied) as caught:
        BearerClient(AZURE_HOSTS).get_json(f"{MGMT}/x?sig=SECRETSIG", ARM)
    text = f"{caught.value} {caught.value!r}"
    assert caught.value.status == status
    assert "AuthorizationFailed" in text
    assert "ARMSECRETTOKEN" not in text
    assert "SECRETSIG" not in text
    assert len(fixture_mode.seen) == 1  # denial is final, never retried


def test_other_client_errors_are_plain_http_errors_without_retry(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", js({"error": {"status": "NOT_FOUND"}}, 404))
    sleeper = Sleeper()
    with pytest.raises(HttpError) as caught:
        BearerClient(GCP_HOSTS, sleep=sleeper).get_json(f"{GOOGLE}/x", GCP)
    assert not isinstance(caught.value, CloudAccessDenied)
    assert (caught.value.status, len(fixture_mode.seen), sleeper.calls) == (404, 1, [])
    assert "NOT_FOUND" in str(caught.value)


def test_unsafe_provider_error_codes_are_not_echoed(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", js({"error": {"code": "bad code\nwith spaces " + "x" * 200}}, 400))
    with pytest.raises(HttpError) as caught:
        BearerClient(AZURE_HOSTS).get_json(f"{MGMT}/x", ARM)
    assert str(caught.value) == "HTTP 400"


def test_429_then_success_retries_with_backoff(fixture_mode: FakeServer) -> None:
    replies = iter([js({}, 429), js({}, 503), js({"done": 1})])
    fixture_mode.route("/x", lambda _s: next(replies))
    sleeper = Sleeper()
    out = BearerClient(AZURE_HOSTS, sleep=sleeper).get_json(f"{MGMT}/x", ARM)
    assert out == {"done": 1}
    assert len(fixture_mode.seen) == 3
    assert len(sleeper.calls) == 2
    assert all(0 < d <= 3 for d in sleeper.calls)


def test_persistent_server_errors_stop_after_three_tries(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", js({}, 500))
    sleeper = Sleeper()
    with pytest.raises(HttpError) as caught:
        BearerClient(AZURE_HOSTS, sleep=sleeper).get_json(f"{MGMT}/x", ARM)
    assert caught.value.status == 500
    assert len(fixture_mode.seen) == 3
    assert sum(sleeper.calls) < 10


def test_retry_after_is_honoured_but_capped(fixture_mode: FakeServer) -> None:
    replies = iter(
        [js({}, 429, {"Retry-After": "1"}), js({}, 429, {"Retry-After": "3600"}), js({})]
    )
    fixture_mode.route("/x", lambda _s: next(replies))
    sleeper = Sleeper()
    BearerClient(AZURE_HOSTS, sleep=sleeper).get_json(f"{MGMT}/x", ARM)
    assert sleeper.calls[0] == 1
    assert 0 < sleeper.calls[1] <= 3
    assert sum(sleeper.calls) < 10


def test_retry_stops_when_the_time_budget_is_spent(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", js({}, 503))
    now = iter([0.0, 1.0, 9.9, 30.0])
    client = BearerClient(AZURE_HOSTS, sleep=Sleeper(), clock=lambda: next(now))
    with pytest.raises(HttpError):
        client.get_json(f"{MGMT}/x", ARM)
    assert len(fixture_mode.seen) == 2


def test_non_object_json_is_an_http_error(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", Reply(200, b"[1]"))
    with pytest.raises(HttpError):
        BearerClient(AZURE_HOSTS).get_json(f"{MGMT}/x", ARM)


# ---- Azure ----------------------------------------------------------------------------------


def test_arm_get_adds_the_api_version_and_follows_next_link(fixture_mode: FakeServer) -> None:
    path = "/subscriptions/sub-1/providers/Microsoft.Storage/storageAccounts"

    def route(seen: Seen) -> Reply:
        if query_of(seen).get("page") == "2":
            return js({"value": [{"n": 3}]})
        link = f"{MGMT}{path}?api-version=2023-01-01&page=2"
        return js({"value": [{"n": 1}, {"n": 2}], "nextLink": link})

    fixture_mode.route(path, route)
    out = AzureClient(arm=ARM).arm_get(path, "2023-01-01")
    assert out == {"value": [{"n": 1}, {"n": 2}, {"n": 3}]}
    assert query_of(fixture_mode.seen[0]) == {"api-version": "2023-01-01"}
    assert fixture_mode.seen[1].headers["authorization"] == "Bearer ARMSECRETTOKEN"


def test_arm_get_returns_single_objects_untouched(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/subscriptions/sub-1", js({"id": "x", "tags": ["a"]}))
    out = AzureClient(arm=ARM).arm_get("/subscriptions/sub-1", "2022-12-01", {"foo": "bar"})
    assert out == {"id": "x", "tags": ["a"]}
    assert query_of(fixture_mode.seen[0]) == {"foo": "bar", "api-version": "2022-12-01"}


def test_graph_get_follows_odata_next_link(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        if "skip" in query_of(seen):
            return js({"value": [{"id": "u2"}]})
        return js({"value": [{"id": "u1"}], "@odata.nextLink": f"{GRAPH_URL}/v1.0/users?skip=1"})

    fixture_mode.route("/v1.0/users", route)
    out = AzureClient(graph=GRAPH).graph_get("/v1.0/users", {"$top": "1"})
    assert out == {"value": [{"id": "u1"}, {"id": "u2"}]}
    assert fixture_mode.seen[0].headers["authorization"] == "Bearer GRAPHSECRETTOKEN"
    assert query_of(fixture_mode.seen[0]) == {"$top": "1"}


def test_next_link_to_another_host_is_refused_and_never_gets_the_token(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route(
        "/x",
        js({"value": [], "nextLink": f"{GRAPH_URL}/v1.0/me"}),  # allowed host, other audience
    )
    with pytest.raises(HostNotAllowed):
        AzureClient(arm=ARM).arm_get("/x", "v")
    assert len(fixture_mode.seen) == 1
    fixture_mode.route("/y", js({"value": [], "nextLink": "https://evil.example.com/steal"}))
    with pytest.raises(HostNotAllowed):
        AzureClient(arm=ARM).arm_get("/y", "v")


def test_next_link_loops_are_bounded(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/loop", js({"value": [1], "nextLink": f"{MGMT}/loop?api-version=v"}))
    with pytest.raises(PaginationLimit, match="loop"):
        AzureClient(arm=ARM, max_pages=4).arm_get("/loop", "v")


@pytest.mark.parametrize("path", ["", "no-slash", "//evil.com/x", "@evil.com/x", "/a\r\nb"])
def test_arm_and_graph_reject_malformed_paths(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        AzureClient(arm=ARM, graph=GRAPH).arm_get(path, "v")
    with pytest.raises(ValueError, match="path"):
        AzureClient(arm=ARM, graph=GRAPH).graph_get(path)


def test_missing_token_is_a_credential_error() -> None:
    with pytest.raises(CredentialError, match="azure_arm_token"):
        AzureClient(graph=GRAPH).arm_get("/x", "v")
    with pytest.raises(CredentialError, match="azure_graph_token"):
        AzureClient(arm=ARM).graph_get("/x")


def test_azure_client_from_input_loads_only_the_tokens_present(fixture_mode: FakeServer) -> None:
    arm = {"access_token": "T", "expires_at": FUTURE, "scope": "s", "subscription_id": "sub-9"}
    client = AzureClient.from_input({"credentials": {"azure_arm_token": arm}})
    assert client.subscription_id == "sub-9"
    fixture_mode.route("/x", js({}))
    client.arm_get("/x", "v")
    with pytest.raises(CredentialError):
        client.graph_get("/x")
    with pytest.raises(CredentialError):
        AzureClient.from_input({"credentials": {}})


# ---- GCP ------------------------------------------------------------------------------------


def test_gcp_get_follows_next_page_token_and_merges_lists(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        cursor = query_of(seen).get("pageToken")
        if cursor is None:
            return js({"items": [1, 2], "nextPageToken": "p2", "kind": "k"})
        if cursor == "p2":
            return js({"items": [3], "nextPageToken": "p3"})
        return js({"items": [4]})

    fixture_mode.route("/v1/projects", route)
    out = GcpClient(GCP).gcp_get(f"{GOOGLE}/v1/projects?filter=a")
    assert out == {"items": [1, 2, 3, 4], "kind": "k"}
    assert [query_of(s).get("pageToken") for s in fixture_mode.seen] == [None, "p2", "p3"]
    assert query_of(fixture_mode.seen[1])["filter"] == "a"
    assert fixture_mode.seen[0].headers["authorization"] == "Bearer GCPSECRETTOKEN"


def test_gcp_get_params_and_single_page(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/v1/projects/p", js({"projectId": "p"}))
    out = GcpClient(GCP).gcp_get(f"{GOOGLE}/v1/projects/p", {"view": "FULL"})
    assert out == {"projectId": "p"}
    assert query_of(fixture_mode.seen[0]) == {"view": "FULL"}


def test_gcp_get_refuses_non_google_hosts_before_sending(fixture_mode: FakeServer) -> None:
    with pytest.raises(HostNotAllowed):
        GcpClient(GCP).gcp_get("https://evil.example.com/v1/projects")
    assert fixture_mode.seen == []


def test_gcp_page_loops_are_bounded_and_errors_map(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/loop", js({"items": [1], "nextPageToken": "again"}))
    with pytest.raises(PaginationLimit):
        GcpClient(GCP, max_pages=3).gcp_get(f"{GOOGLE}/loop")
    fixture_mode.route("/denied", js({"error": {"status": "PERMISSION_DENIED"}}, 403))
    with pytest.raises(CloudAccessDenied, match="PERMISSION_DENIED"):
        GcpClient(GCP).gcp_get(f"{GOOGLE}/denied")


def test_gcp_client_from_input_exposes_the_project(fixture_mode: FakeServer) -> None:
    value = {"access_token": "T", "expires_at": FUTURE, "scope": "s", "project_id": "proj-7"}
    client = GcpClient.from_input({"credentials": {"gcp_token": value}})
    assert client.project_id == "proj-7"
