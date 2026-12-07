import json
import random
from typing import Any

import pytest
from audidash_sdk._bearer import BearerClient, merge_pages
from audidash_sdk._credentials import CloudToken, check_not_expired, token_from_input
from audidash_sdk._retry import is_retryable_status, retry_delay
from audidash_sdk.aws import aws_session_from_input
from audidash_sdk.azure import AzureClient
from audidash_sdk.errors import CredentialError, HttpError, PaginationLimit, TransportError
from audidash_sdk.gcp import GcpClient
from audidash_sdk.http import AZURE_HOSTS, GCP_HOSTS, Response
from tls_fixture import FakeServer, Reply, Seen, fixture_mode, tls_server  # noqa: F401

FUTURE = 4102444800
ARM = CloudToken("ARMSECRETTOKEN", FUTURE, "scope", "sub-1")
GCP = CloudToken("GCPSECRETTOKEN", FUTURE, "scope", "proj-1")
MGMT = "https://management.azure.com"
GRAPH_URL = "https://graph.microsoft.com"
GOOGLE = "https://cloudresourcemanager.googleapis.com"


def js(value: object, status: int = 200, headers: dict[str, str] | None = None) -> Reply:
    return Reply(status, json.dumps(value).encode(), headers or {})


class NoSleep:
    def __call__(self, seconds: float) -> None:
        return


class Flaky:
    """Stands in for HttpClient: fails with TransportError, then answers."""

    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = outcomes
        self.calls = 0

    def request(self, *_args: Any, **_kwargs: Any) -> Response:
        outcome = self.outcomes[min(self.calls, len(self.outcomes) - 1)]
        self.calls += 1
        if isinstance(outcome, Exception):
            raise outcome
        return Response(outcome, {}, b"{}")


# ---- merge of dict values -------------------------------------------------------------------


def test_merge_pages_merges_aggregated_list_items_by_key_and_extends_inner_lists() -> None:
    first = {
        "kind": "k",
        "items": {"zones/a": {"instances": [1]}, "zones/b": {"warning": {"code": "NO_RESULTS"}}},
        "nextPageToken": "t",
    }
    second = {
        "items": {"zones/a": {"instances": [2, 3]}, "zones/c": {"instances": [9]}},
        "unreachables": ["x"],
    }
    assert merge_pages([first, second]) == {
        "kind": "k",
        "items": {
            "zones/a": {"instances": [1, 2, 3]},
            "zones/b": {"warning": {"code": "NO_RESULTS"}},
            "zones/c": {"instances": [9]},
        },
        "unreachables": ["x"],
    }


def test_merge_pages_keeps_scalars_of_the_first_page_and_does_not_mutate_inputs() -> None:
    first = {"a": 1, "l": [1], "d": {"x": [1]}}
    merge_pages([first, {"a": 2, "l": [2], "d": {"x": [2]}}])
    assert first == {"a": 1, "l": [1], "d": {"x": [1]}}


def test_gcp_aggregated_list_pages_are_merged_end_to_end(fixture_mode: FakeServer) -> None:
    def route(seen: Seen) -> Reply:
        if "pageToken=p2" in seen.path:
            return js({"items": {"zones/a": {"instances": [2]}}})
        return js({"items": {"zones/a": {"instances": [1]}}, "nextPageToken": "p2"})

    fixture_mode.route("/agg", route)
    out = GcpClient(GCP).gcp_get(f"{GOOGLE}/agg")
    assert out == {"items": {"zones/a": {"instances": [1, 2]}}}


# ---- pagination never returns a partial inventory -----------------------------------------


def test_exceeding_the_page_cap_raises_instead_of_returning_partial_data(
    fixture_mode: FakeServer,
) -> None:
    counter = iter(range(1000))
    fixture_mode.route(
        "/p", lambda _s: js({"value": [1], "nextLink": f"{MGMT}/p?api-version=v&n={next(counter)}"})
    )
    with pytest.raises(PaginationLimit, match="more than 3 pages"):
        AzureClient(arm=ARM, max_pages=3).arm_get("/p", "v")
    assert len(fixture_mode.seen) == 3


def test_a_repeated_next_link_raises(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/p", js({"value": [1], "nextLink": f"{MGMT}/p?api-version=v&x=1"}))
    with pytest.raises(PaginationLimit, match="loop"):
        AzureClient(arm=ARM).arm_get("/p", "v")


def test_a_repeated_page_token_raises(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/p", js({"items": [1], "nextPageToken": "same"}))
    with pytest.raises(PaginationLimit, match="loop"):
        GcpClient(GCP).gcp_get(f"{GOOGLE}/p")


def test_aggregate_bytes_across_pages_are_capped(fixture_mode: FakeServer) -> None:
    counter = iter(range(1000))
    big = "x" * 400
    fixture_mode.route(
        "/b",
        lambda _s: js({"value": [big], "nextLink": f"{MGMT}/b?api-version=v&n={next(counter)}"}),
    )
    client = AzureClient(arm=ARM)
    client._arm_client = BearerClient(AZURE_HOSTS, max_total_bytes=1000)  # noqa: SLF001
    with pytest.raises(PaginationLimit, match="bytes"):
        client.arm_get("/b", "v")


def test_a_single_page_under_every_cap_still_works(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/one", js({"value": [1, 2]}))
    assert AzureClient(arm=ARM, max_pages=1).arm_get("/one", "v") == {"value": [1, 2]}


# ---- retry policy ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "expected"),
    [(429, True), (500, True), (502, True), (503, True), (504, True), (501, False),
     (505, False), (404, False), (400, False), (200, False)],
)  # fmt: skip
def test_retryable_statuses(status: int, expected: bool) -> None:
    assert is_retryable_status(status) is expected


def test_retry_delay_is_bounded_jittered_and_parses_retry_after_safely() -> None:
    rng = random.Random(1)  # noqa: S311
    assert retry_delay("2", 0, rng) == 2
    assert retry_delay("3600", 0, rng) == 3
    for hostile in ("²", "٣", "-1", "1.5", "abc", "", " 2", "2 "):
        delay = retry_delay(hostile, 1, rng)
        assert 0 < delay <= 3
    first = [retry_delay(None, 0, random.Random(seed)) for seed in range(20)]  # noqa: S311
    assert all(0.5 <= value <= 0.5 * 1.25 for value in first)
    assert len(set(first)) > 1


def test_transport_errors_are_retried_then_succeed() -> None:
    http = Flaky([TransportError("reset"), TransportError("timeout"), 200])
    client = BearerClient(AZURE_HOSTS, http=http, sleep=NoSleep())  # type: ignore[arg-type]
    assert client.get_json(f"{MGMT}/x", ARM) == {}
    assert http.calls == 3


def test_persistent_transport_errors_raise_after_three_tries() -> None:
    http = Flaky([TransportError("reset")])
    client = BearerClient(AZURE_HOSTS, http=http, sleep=NoSleep())  # type: ignore[arg-type]
    with pytest.raises(TransportError):
        client.get_json(f"{MGMT}/x", ARM)
    assert http.calls == 3


@pytest.mark.parametrize("status", [501, 505])
def test_501_and_505_are_not_retried(status: int) -> None:
    http = Flaky([status])
    client = BearerClient(AZURE_HOSTS, http=http, sleep=NoSleep())  # type: ignore[arg-type]
    with pytest.raises(HttpError) as caught:
        client.get_json(f"{MGMT}/x", ARM)
    assert (caught.value.status, http.calls) == (status, 1)


def test_hostile_retry_after_header_does_not_crash(fixture_mode: FakeServer) -> None:
    replies = iter([js({}, 429, {"Retry-After": "²"}), js({"ok": 1})])
    fixture_mode.route("/x", lambda _s: next(replies))
    client = BearerClient(AZURE_HOSTS, sleep=NoSleep())
    assert client.get_json(f"{MGMT}/x", ARM) == {"ok": 1}


def test_gcp_error_code_prefers_the_status_string_when_code_is_an_int(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route("/x", js({"error": {"code": 403, "status": "PERMISSION_DENIED"}}, 403))
    with pytest.raises(HttpError, match="PERMISSION_DENIED"):
        GcpClient(GCP).gcp_get(f"{GOOGLE}/x")


# ---- credentials: control characters and expiry ---------------------------------------------


@pytest.mark.parametrize("bad", ["tok\r\nX-Evil: 1", "tok\x00", "tok\x7f", "a\nb"])
def test_control_characters_in_any_credential_field_are_rejected(bad: str) -> None:
    value = {"access_token": bad, "expires_at": FUTURE, "scope": "s", "project_id": "p"}
    with pytest.raises(CredentialError, match="control characters") as caught:
        token_from_input({"credentials": {"gcp_token": value}}, "gcp_token", "project_id")
    assert "Evil" not in str(caught.value)
    session = {"access_key_id": "A", "secret_access_key": bad}
    with pytest.raises(CredentialError, match="control characters"):
        aws_session_from_input({"credentials": {"aws_session": session}})
    scope = {"access_token": "T", "expires_at": FUTURE, "scope": bad, "project_id": "p"}
    with pytest.raises(CredentialError, match="control characters"):
        token_from_input({"credentials": {"gcp_token": scope}}, "gcp_token", "project_id")


@pytest.mark.parametrize(
    "expires", [1, 1.5, 0, "1000", "2020-01-01T00:00:00Z", "2020-01-01T00:00:00"]
)
def test_expired_tokens_raise_before_any_request(expires: object) -> None:
    value = {"access_token": "T", "expires_at": expires, "scope": "s"}
    with pytest.raises(CredentialError, match="token expired"):
        token_from_input({"credentials": {"azure_graph_token": value}}, "azure_graph_token")


def test_not_yet_expired_tokens_pass_and_clock_is_injectable() -> None:
    value = {"access_token": "T", "expires_at": "2030-01-01T00:00:00Z", "scope": "s"}
    token_from_input({"credentials": {"t": value}}, "t", now=lambda: 1_800_000_000.0)
    with pytest.raises(CredentialError, match="token expired"):
        token_from_input({"credentials": {"t": value}}, "t", now=lambda: 1_900_000_000.0)
    with pytest.raises(CredentialError, match="not a date"):
        check_not_expired("yesterday-ish", "t")


def test_aws_session_expiry_is_checked_when_present() -> None:
    base = {"access_key_id": "A", "secret_access_key": "S"}
    aws_session_from_input({"credentials": {"aws_session": {**base, "expires_at": FUTURE}}})
    with pytest.raises(CredentialError, match="token expired"):
        aws_session_from_input({"credentials": {"aws_session": {**base, "expires_at": 5}}})
    with pytest.raises(CredentialError, match="expires_at"):
        aws_session_from_input({"credentials": {"aws_session": {**base, "expires_at": True}}})


# ---- extra headers and read-only POSTs ------------------------------------------------------


def test_graph_get_sends_extra_headers_but_never_overrides_authorization(
    fixture_mode: FakeServer,
) -> None:
    graph = CloudToken("GRAPHSECRETTOKEN", FUTURE, "scope")
    fixture_mode.route("/v1.0/users", js({"value": []}))
    AzureClient(graph=graph).graph_get(
        "/v1.0/users", {"$count": "true"}, {"ConsistencyLevel": "eventual"}
    )
    assert fixture_mode.seen[0].headers["consistencylevel"] == "eventual"
    with pytest.raises(ValueError, match="Authorization"):
        AzureClient(graph=graph).graph_get("/v1.0/users", None, {"authorization": "Bearer evil"})
    assert len(fixture_mode.seen) == 1


def test_extra_headers_are_sent_on_every_page(fixture_mode: FakeServer) -> None:
    graph = CloudToken("G", FUTURE, "scope")

    def route(seen: Seen) -> Reply:
        if "skip" in seen.path:
            return js({"value": [2]})
        return js({"value": [1], "@odata.nextLink": f"{GRAPH_URL}/v1.0/users?skip=1"})

    fixture_mode.route("/v1.0/users", route)
    AzureClient(graph=graph).graph_get("/v1.0/users", None, {"ConsistencyLevel": "eventual"})
    assert [s.headers.get("consistencylevel") for s in fixture_mode.seen] == ["eventual"] * 2


def test_arm_post_json_allows_only_resource_graph(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/providers/Microsoft.ResourceGraph/resources", js({"data": [1]}))
    out = AzureClient(arm=ARM).arm_post_json(
        "/providers/Microsoft.ResourceGraph/resources", "2022-10-01", {"query": "Resources"}
    )
    assert out == {"data": [1]}
    seen = fixture_mode.seen[0]
    assert seen.method == "POST"
    assert json.loads(seen.body) == {"query": "Resources"}
    assert seen.headers["content-type"] == "application/json"
    assert seen.headers["authorization"] == "Bearer ARMSECRETTOKEN"
    assert "api-version=2022-10-01" in seen.path
    for path in (
        "/subscriptions/s/resourceGroups/g/providers/Microsoft.Compute/virtualMachines/v/delete",
        "/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/x",
        "/providers/Microsoft.ResourceGraph/resources/../x",
    ):
        with pytest.raises(ValueError):
            AzureClient(arm=ARM).arm_post_json(path, "v", {})
    assert len(fixture_mode.seen) == 1


@pytest.mark.parametrize(
    "path",
    ["/v1/projects/p:getIamPolicy", "/v1/projects/p/serviceAccounts/a@b.iam:getIamPolicy"],
)
def test_gcp_post_json_allows_read_only_methods(fixture_mode: FakeServer, path: str) -> None:
    fixture_mode.route(path, js({"bindings": []}))
    out = GcpClient(GCP).gcp_post_json(
        f"{GOOGLE}{path}", {"options": {"requestedPolicyVersion": 3}}
    )
    assert out == {"bindings": []}
    assert fixture_mode.seen[0].method == "POST"
    assert json.loads(fixture_mode.seen[0].body)["options"] == {"requestedPolicyVersion": 3}


@pytest.mark.parametrize(
    "path",
    [
        "/v1/projects/p:setIamPolicy",
        "/v1/projects/p:delete",
        "/v1/projects/p/instances/i:stop",
        "/v1/projects/p",
        "/v1/projects/../x:getIamPolicy",
        "/v1/projects/p:getIamPolicy/extra",
    ],
)
def test_gcp_post_json_refuses_anything_else(fixture_mode: FakeServer, path: str) -> None:
    with pytest.raises(ValueError, match="allowlist"):
        GcpClient(GCP).gcp_post_json(f"{GOOGLE}{path}", {})
    assert fixture_mode.seen == []


def test_gcp_post_json_still_enforces_the_host_allowlist() -> None:
    from audidash_sdk.errors import HostNotAllowed

    with pytest.raises(HostNotAllowed):
        GcpClient(GCP, http=None).gcp_post_json("https://evil.example.com/v1/p:getIamPolicy", {})
    assert GCP_HOSTS  # allowlist is the googleapis one


# ---- azure path hygiene ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/a?x=1", "/a#frag", "/a/../b", "/a/./b", "/a/%2e%2e/b", "/a/%2E/b", "/a\\b"]
)
def test_azure_paths_reject_query_fragment_and_dot_segments(path: str) -> None:
    with pytest.raises(ValueError, match="path"):
        AzureClient(arm=ARM, graph=CloudToken("G", FUTURE, "s")).arm_get(path, "v")
    with pytest.raises(ValueError, match="path"):
        AzureClient(arm=ARM, graph=CloudToken("G", FUTURE, "s")).graph_get(path)
