import json
import ssl
from pathlib import Path

import pytest
from audidash_sdk import http
from audidash_sdk.http import (
    AWS_HOSTS,
    AZURE_HOSTS,
    GCP_HOSTS,
    HostNotAllowed,
    HttpClient,
    HttpError,
    RedirectRefused,
    ResponseTooLarge,
    host_allowed,
    safe_parse_xml,
)
from tls_fixture import FakeServer, Reply, fixture_mode, tls_server  # noqa: F401

LOGICAL = "https://iam.amazonaws.com"


def client(**kwargs: float) -> HttpClient:
    return HttpClient(AWS_HOSTS, **kwargs)  # type: ignore[arg-type]


# ---- allowlist ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("host", "patterns", "expected"),
    [
        ("iam.amazonaws.com", AWS_HOSTS, True),
        ("a.b.eu-west-1.amazonaws.com", AWS_HOSTS, True),
        ("amazonaws.com", AWS_HOSTS, False),
        ("evilamazonaws.com", AWS_HOSTS, False),
        ("amazonaws.com.evil.io", AWS_HOSTS, False),
        ("IAM.AmazonAWS.com", AWS_HOSTS, True),
        ("management.azure.com", AZURE_HOSTS, True),
        ("graph.microsoft.com", AZURE_HOSTS, True),
        ("login.microsoftonline.com", AZURE_HOSTS, False),
        ("storage.googleapis.com", GCP_HOSTS, True),
        ("googleapis.com", GCP_HOSTS, False),
    ],
)
def test_host_allowed_matches_exact_hosts_and_suffix_patterns(
    host: str, patterns: tuple[str, ...], expected: bool
) -> None:
    assert host_allowed(host, patterns) is expected


@pytest.mark.parametrize(
    "url",
    [
        "http://iam.amazonaws.com/",
        "ftp://iam.amazonaws.com/",
        "https://evil.example.com/",
        "https://iam.amazonaws.com.evil.example.com/",
        "https://user:pw@iam.amazonaws.com/",
        "https://user@iam.amazonaws.com/",
        "https://iam.amazonaws.com:8443/",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.169.254/latest/meta-data/",
        "https:///nohost",
        "not a url",
    ],
)
def test_request_refuses_unsafe_urls_before_any_network_use(
    url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AUDIDASH_FIXTURE_MODE", raising=False)
    with pytest.raises(HostNotAllowed):
        client().request("GET", url)


def test_per_call_allowlist_overrides_client_allowlist(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/", Reply(200, b"ok"))
    with pytest.raises(HostNotAllowed):
        client().request("GET", "https://management.azure.com/")
    response = client().request("GET", "https://management.azure.com/", allowed_hosts=AZURE_HOSTS)
    assert response.status == 200


def test_error_messages_never_carry_query_or_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIDASH_FIXTURE_MODE", raising=False)
    url = "https://evil.example.com/p?X-Amz-Signature=SECRETSIG&token=SECRETTOK"
    with pytest.raises(HostNotAllowed) as caught:
        client().request("POST", url, {"Authorization": "SECRETAUTH"}, b"SECRETBODY")
    text = f"{caught.value} {caught.value!r}"
    for secret in ("SECRETSIG", "SECRETTOK", "SECRETAUTH", "SECRETBODY"):
        assert secret not in text


# ---- happy path through the local HTTPS server ----------------------------------------------


def test_request_returns_status_headers_and_body(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", Reply(201, b"hello", {"X-Thing": "a"}))
    response = client().request("GET", f"{LOGICAL}/x?q=1")
    assert (response.status, response.body) == (201, b"hello")
    assert response.headers["x-thing"] == "a"
    assert fixture_mode.seen[0].path == "/x?q=1"
    assert fixture_mode.seen[0].headers["host"] == "iam.amazonaws.com"


def test_response_repr_hides_the_body(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", Reply(200, b"SECRETBODY"))
    assert "SECRETBODY" not in repr(client().request("GET", f"{LOGICAL}/x"))


def test_get_json_parses_and_post_form_encodes(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/j", Reply(200, json.dumps({"a": 1}).encode()))
    fixture_mode.route("/f", Reply(200, b"ok"))
    assert client().get_json(f"{LOGICAL}/j") == {"a": 1}
    assert client().post_form(f"{LOGICAL}/f", {"A": "b c", "D": "é"}).body == b"ok"
    seen = fixture_mode.seen[-1]
    assert seen.headers["content-type"] == "application/x-www-form-urlencoded"
    assert seen.body == b"A=b+c&D=%C3%A9"


def test_get_json_rejects_non_object_and_bad_json(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/bad", Reply(200, b"{nope"))
    fixture_mode.route("/list", Reply(200, b"[1]"))
    with pytest.raises(HttpError):
        client().get_json(f"{LOGICAL}/bad")
    with pytest.raises(HttpError):
        client().get_json(f"{LOGICAL}/list")


def test_non_2xx_raises_http_error_with_status_only(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/e", Reply(503, b"SECRETBODY"))
    with pytest.raises(HttpError) as caught:
        client().get_json(f"{LOGICAL}/e?sig=SECRETSIG")
    assert caught.value.status == 503
    assert "SECRETSIG" not in str(caught.value) and "SECRETBODY" not in str(caught.value)
    # the low-level call returns the response so callers can read provider error bodies
    assert client().request("GET", f"{LOGICAL}/e").status == 503


def test_get_xml_strips_namespaces(fixture_mode: FakeServer) -> None:
    xml = b'<R xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><A><B>1</B></A></R>'
    fixture_mode.route("/xml", Reply(200, xml))
    root = client().get_xml(f"{LOGICAL}/xml")
    assert root.tag == "R"
    assert root.findtext("A/B") == "1"


# ---- redirects ------------------------------------------------------------------------------


def test_same_host_redirect_is_followed(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/a", Reply(302, b"", {"Location": "/b"}))
    fixture_mode.route("/b", Reply(200, b"done"))
    assert client().request("GET", f"{LOGICAL}/a").body == b"done"


def test_redirect_to_another_host_is_refused_even_if_allowed(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/a", Reply(302, b"", {"Location": "https://sts.amazonaws.com/"}))
    with pytest.raises(RedirectRefused):
        client().request("GET", f"{LOGICAL}/a")


def test_redirect_to_plain_http_is_refused(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/a", Reply(302, b"", {"Location": "http://iam.amazonaws.com/b"}))
    with pytest.raises(RedirectRefused):
        client().request("GET", f"{LOGICAL}/a")


def test_more_than_three_redirects_are_refused(fixture_mode: FakeServer) -> None:
    for number in range(6):
        fixture_mode.route(f"/r{number}", Reply(302, b"", {"Location": f"/r{number + 1}"}))
    with pytest.raises(RedirectRefused):
        client().request("GET", f"{LOGICAL}/r0")
    assert len(fixture_mode.seen) == 4


def test_exactly_three_redirects_are_followed(fixture_mode: FakeServer) -> None:
    for number in range(3):
        fixture_mode.route(f"/r{number}", Reply(301, b"", {"Location": f"/r{number + 1}"}))
    fixture_mode.route("/r3", Reply(200, b"end"))
    assert client().request("GET", f"{LOGICAL}/r0").body == b"end"


def test_307_keeps_method_and_body_but_302_becomes_get(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/p307", Reply(307, b"", {"Location": "/t"}))
    fixture_mode.route("/p302", Reply(302, b"", {"Location": "/t"}))
    fixture_mode.route("/t", Reply(200, b"ok"))
    client().request("POST", f"{LOGICAL}/p307", body=b"data")
    assert (fixture_mode.seen[-1].method, fixture_mode.seen[-1].body) == ("POST", b"data")
    client().request("POST", f"{LOGICAL}/p302", body=b"data")
    assert (fixture_mode.seen[-1].method, fixture_mode.seen[-1].body) == ("GET", b"")


def test_redirect_without_location_is_returned_as_is(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/a", Reply(304, b""))
    assert client().request("GET", f"{LOGICAL}/a").status == 304


# ---- limits ---------------------------------------------------------------------------------


def test_response_over_the_cap_raises_response_too_large(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/big", Reply(200, b"x" * 5000))
    with pytest.raises(ResponseTooLarge):
        client(max_bytes=1000).request("GET", f"{LOGICAL}/big")


def test_response_exactly_at_the_cap_is_accepted(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/ok", Reply(200, b"x" * 1000))
    assert len(client(max_bytes=1000).request("GET", f"{LOGICAL}/ok").body) == 1000


def test_default_limits_are_the_documented_values() -> None:
    default = client()
    assert default.timeout == 20.0
    assert default.max_bytes == 8 * 1024 * 1024


def test_unreachable_server_raises_transport_error_without_url_details(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", "https://127.0.0.1:1")
    monkeypatch.delenv("AUDIDASH_FIXTURE_CA", raising=False)
    with pytest.raises(http.TransportError) as caught:
        client(timeout=2).request("GET", f"{LOGICAL}/p?sig=SECRETSIG")
    assert "SECRETSIG" not in str(caught.value)


# ---- TLS verification and fixture mode ------------------------------------------------------


def test_untrusted_certificate_is_rejected(
    tls_server: FakeServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", tls_server.base_url)
    monkeypatch.delenv("AUDIDASH_FIXTURE_CA", raising=False)
    tls_server.route("/", Reply(200, b"x"))
    with pytest.raises(http.TransportError):
        client().request("GET", f"{LOGICAL}/")


def test_fixture_variables_are_ignored_without_fixture_mode(
    tls_server: FakeServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AUDIDASH_FIXTURE_MODE", raising=False)
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", tls_server.base_url)
    monkeypatch.setenv("AUDIDASH_FIXTURE_CA", str(tls_server.ca_file))
    assert http.fixture_target() is None
    assert http.tls_context() is http.tls_context()
    assert len(http.tls_context().get_ca_certs()) == len(
        ssl.create_default_context().get_ca_certs()
    )
    # IP literals stay refused too: the loopback is not reachable without the mode
    with pytest.raises(HostNotAllowed):
        HttpClient(("127.0.0.1",)).request("GET", f"{tls_server.base_url}/")


def test_fixture_mode_value_must_be_exactly_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", "https://127.0.0.1:9")
    for value in ("0", "true", "", "2"):
        monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", value)
        assert http.fixture_target() is None
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    assert http.fixture_target() == ("127.0.0.1", 9)


@pytest.mark.parametrize(
    "base",
    [
        "http://127.0.0.1:9",
        "https://localhost:9",
        "https://10.0.0.1:9",
        "https://127.0.0.1",
        "https://127.0.0.1:9/path",
        "https://user@127.0.0.1:9",
        "https://iam.amazonaws.com:9",
        "garbage",
    ],
)
def test_fixture_base_must_be_https_loopback_with_port(
    base: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    monkeypatch.setenv("AUDIDASH_FIXTURE_BASE_URL", base)
    with pytest.raises(HostNotAllowed):
        http.fixture_target()


def test_fixture_mode_without_base_url_changes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    monkeypatch.delenv("AUDIDASH_FIXTURE_BASE_URL", raising=False)
    assert http.fixture_target() is None


def test_fixture_ca_is_trusted_only_in_fixture_mode(
    tls_server: FakeServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AUDIDASH_FIXTURE_MODE", raising=False)
    plain = len(http.tls_context().get_ca_certs())
    monkeypatch.setenv("AUDIDASH_FIXTURE_CA", str(tls_server.ca_file))
    assert len(http.tls_context().get_ca_certs()) == plain
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    assert len(http.tls_context().get_ca_certs()) == plain + 1


def test_missing_fixture_ca_file_raises_transport_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AUDIDASH_FIXTURE_MODE", "1")
    monkeypatch.setenv("AUDIDASH_FIXTURE_CA", str(tmp_path / "absent.pem"))
    with pytest.raises(http.TransportError):
        http.tls_context()


def test_ip_literals_and_ports_are_allowed_in_fixture_mode_only(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route("/", Reply(200, b"ok"))
    direct = HttpClient(("127.0.0.1",))
    assert direct.request("GET", f"{fixture_mode.base_url}/").body == b"ok"


# ---- XML safety -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x">]><r>&a;</r>',
        b"<!DOCTYPE r><r/>",
        b"<!doctype r><r/>",
        b'<r><!ENTITY a "x"></r>',
        '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE r><r/>'.encode("utf-16"),
        b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><lolz>&lol2;</lolz>',
    ],
)
def test_safe_parse_xml_rejects_doctype_and_entities(payload: bytes) -> None:
    with pytest.raises(HttpError):
        safe_parse_xml(payload)


def test_safe_parse_xml_rejects_malformed_xml() -> None:
    with pytest.raises(HttpError):
        safe_parse_xml(b"<a><b></a>")


def test_safe_parse_xml_handles_namespaces_and_prefixes() -> None:
    root = safe_parse_xml(b'<a:R xmlns:a="urn:x"><a:K>v</a:K><P xmlns="urn:y">w</P></a:R>')
    assert root.tag == "R"
    assert root.findtext("K") == "v"
    assert root.findtext("P") == "w"
    assert safe_parse_xml("<R><N>é</N></R>".encode()).findtext("N") == "é"
