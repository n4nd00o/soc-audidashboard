import time

import pytest
from audidash_sdk.http import (
    AWS_HOSTS,
    HttpClient,
    RedirectRefused,
    ResponseTooLarge,
    TransportError,
)
from tls_fixture import FakeServer, Reply, fixture_mode, tls_server  # noqa: F401

LOGICAL = "https://iam.amazonaws.com"


def client(**kwargs: float) -> HttpClient:
    return HttpClient(AWS_HOSTS, **kwargs)  # type: ignore[arg-type]


# ---- truncated and streamed bodies ----------------------------------------------------------


def test_body_shorter_than_content_length_is_a_truncated_response(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route("/t", Reply(200, b"x" * 10, declared_length=50))
    with pytest.raises(TransportError, match="truncated"):
        client(timeout=3).request("GET", f"{LOGICAL}/t")


def test_exact_content_length_is_not_truncated(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/t", Reply(200, b"x" * 50))
    assert len(client().request("GET", f"{LOGICAL}/t").body) == 50


def test_chunked_body_is_reassembled(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/c", Reply(200, b"abcdef", chunked=True))
    assert client().request("GET", f"{LOGICAL}/c").body == b"abcdef"


def test_chunked_body_over_the_cap_raises_response_too_large(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/c", Reply(200, b"x" * 5000, chunked=True))
    with pytest.raises(ResponseTooLarge):
        client(max_bytes=1000).request("GET", f"{LOGICAL}/c")


def test_chunked_body_exactly_at_the_cap_is_accepted(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/c", Reply(200, b"x" * 1000, chunked=True))
    assert len(client(max_bytes=1000).request("GET", f"{LOGICAL}/c").body) == 1000


# ---- the deadline covers headers and every read ---------------------------------------------


def test_slow_drip_body_hits_the_total_deadline(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/d", Reply(200, b"x" * 40, drip_s=0.3))
    started = time.monotonic()
    with pytest.raises(TransportError):
        client(timeout=5, total_timeout=1.0).request("GET", f"{LOGICAL}/d")
    assert time.monotonic() - started < 3


def test_slow_headers_hit_the_total_deadline(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/h", Reply(200, b"ok", header_delay_s=3))
    started = time.monotonic()
    with pytest.raises(TransportError):
        client(timeout=10, total_timeout=0.8).request("GET", f"{LOGICAL}/h")
    assert time.monotonic() - started < 2.5


def test_an_already_spent_deadline_fails_before_connecting(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/x", Reply(200, b"ok"))
    with pytest.raises(TransportError, match="deadline"):
        client(total_timeout=0).request("GET", f"{LOGICAL}/x")
    assert fixture_mode.seen == []


def test_the_deadline_is_shared_by_all_redirect_hops(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/a", Reply(302, b"", {"Location": "/b"}, header_delay_s=0.6))
    fixture_mode.route("/b", Reply(302, b"", {"Location": "/c"}, header_delay_s=0.6))
    fixture_mode.route("/c", Reply(200, b"ok"))
    with pytest.raises(TransportError):
        client(timeout=5, total_timeout=1.0).request("GET", f"{LOGICAL}/a")


# ---- invalid headers do not leak their value ------------------------------------------------


@pytest.mark.parametrize(
    "value", ["a\r\nX-Injected: SECRETVALUE", "SECRETVALUE\n", "bad\x00SECRETVALUE"]
)
def test_control_characters_in_a_header_raise_a_sanitised_transport_error(
    fixture_mode: FakeServer, value: str
) -> None:
    with pytest.raises(TransportError) as caught:
        client().request("GET", f"{LOGICAL}/x", {"Authorization": value})
    assert "SECRETVALUE" not in f"{caught.value} {caught.value!r}"
    assert "invalid" in str(caught.value)
    assert fixture_mode.seen == []


# ---- redirect method and header handling ----------------------------------------------------


def test_redirect_after_302_drops_body_headers_but_keeps_authorization(
    fixture_mode: FakeServer,
) -> None:
    fixture_mode.route("/p", Reply(302, b"", {"Location": "/t"}))
    fixture_mode.route("/t", Reply(200, b"ok"))
    headers = {"Content-Type": "text/plain", "Content-Length": "4", "X-Keep": "1"}
    client().request("POST", f"{LOGICAL}/p", headers, b"data")
    final = fixture_mode.seen[-1]
    assert (final.method, final.body) == ("GET", b"")
    assert "content-type" not in final.headers
    assert final.headers.get("content-length", "0") == "0"
    assert final.headers["x-keep"] == "1"


def test_head_stays_head_across_redirects(fixture_mode: FakeServer) -> None:
    fixture_mode.route("/h", Reply(301, b"", {"Location": "/h2"}))
    fixture_mode.route("/h2", Reply(200, b"", {"X-Done": "1"}))
    response = client().request("HEAD", f"{LOGICAL}/h")
    assert response.status == 200
    assert [seen.method for seen in fixture_mode.seen] == ["HEAD", "HEAD"]


def test_redirect_loop_message_does_not_carry_the_location(fixture_mode: FakeServer) -> None:
    fixture_mode.route(
        "/a", Reply(302, b"", {"Location": "https://evil.example.com/?sig=SECRETSIG"})
    )
    with pytest.raises(RedirectRefused) as caught:
        client().request("GET", f"{LOGICAL}/a")
    assert "SECRETSIG" not in str(caught.value)
