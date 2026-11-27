import pytest
from audidash_core.client.api import ApiError
from audidash_core.client.config import ClientError, SessionExpiredError
from audidash_core.client.service import CaFingerprintMismatch, NotEnrolledError, ServiceError
from audidash_desktop.messages import client_error_text


def test_known_service_errors_are_translated() -> None:
    assert "possível interceptação" in client_error_text(CaFingerprintMismatch("fingerprint x"))
    assert "Conta" in client_error_text(NotEnrolledError("not enrolled"))
    assert "login" in client_error_text(SessionExpiredError()).lower()


@pytest.mark.parametrize(
    ("status", "needle"),
    [
        (401, "Credenciais"),
        (403, "negado"),
        (409, "Conflito"),
        (410, "expirou"),
        (422, "rejeit"),
        (429, "Muitas"),
    ],
)
def test_api_status_codes_are_translated(status: int, needle: str) -> None:
    text = client_error_text(ApiError("raw english detail", status))
    assert needle in text
    assert "raw english" not in text


def test_tls_errors_are_translated() -> None:
    wrong_ca = ApiError("TLS verification failed for h: not signed by the pinned CA")
    assert "TLS" in client_error_text(wrong_ca)
    assert "not signed" not in client_error_text(wrong_ca)
    hostname = ApiError("TLS verification failed for h: certificate not valid for this host")
    assert "nome do servidor" in client_error_text(hostname)
    handshake = ApiError("TLS error talking to h: handshake failed")
    assert "TLS" in client_error_text(handshake)


def test_unreachable_server_is_translated() -> None:
    assert "conectar" in client_error_text(ApiError("cannot reach h: ConnectError"))


def test_unknown_errors_fall_back_to_cleaned_original() -> None:
    assert client_error_text(ServiceError("credenciais inválidas")) == "credenciais inválidas"
    assert client_error_text(ClientError("a\x1b[31mred\nline")) == "a\\x1b[31mred\\x0aline"
    assert client_error_text(ApiError("odd", 418)) == "odd"
