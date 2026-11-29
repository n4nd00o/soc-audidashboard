import pytest
from audidash_core.remote.target import RemoteTarget
from cert_helper import make_ca_pem
from pydantic import ValidationError

PEM = make_ca_pem()


def test_ssh_target_defaults_to_port_22_and_canonical_host() -> None:
    target = RemoteTarget(host="Server.Example.COM.", user="audit", connection="ssh")

    assert (target.host, target.port) == ("server.example.com", 22)
    assert target.ssh_agent is False
    assert target.winrm_ca_pem is None


def test_winrm_target_defaults_to_https_port_5986() -> None:
    target = RemoteTarget(host="win01", user="DOM\\audit", connection="winrm", winrm_ca_pem=PEM)

    assert target.port == 5986
    assert target.winrm_ca_pem == PEM


def test_ipv6_host_is_compressed() -> None:
    target = RemoteTarget(host="2001:0DB8:0:0:0:0:0:1", user="u", connection="ssh", port=2222)

    assert (target.host, target.port) == ("2001:db8::1", 2222)


@pytest.mark.parametrize("host", ["", "bad host", "a;b", "fe80::1%eth0", "-x", "x" * 300])
def test_invalid_host_is_rejected(host: str) -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host=host, user="u", connection="ssh")


@pytest.mark.parametrize("port", [0, -1, 65536, True, "22"])
def test_invalid_port_is_rejected(port: int) -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="ssh", port=port)


@pytest.mark.parametrize("user", ["", " ", "a\nb", "a\x00b", "x" * 300, "a\tb"])
def test_invalid_user_is_rejected(user: str) -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user=user, connection="ssh")


def test_unknown_connection_and_extra_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="telnet")
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="ssh", password="x")  # type: ignore[call-arg]  # noqa: S106


def test_ca_pem_must_be_a_certificate_and_only_for_winrm() -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="winrm", winrm_ca_pem="not a pem")
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="ssh", winrm_ca_pem=PEM)


def test_agent_flag_is_ssh_only() -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="winrm", ssh_agent=True)


def test_target_is_frozen() -> None:
    target = RemoteTarget(host="h", user="u", connection="ssh")
    with pytest.raises(ValidationError):
        target.host = "other"  # type: ignore[misc]


def test_marker_only_pem_is_rejected() -> None:
    fake = (
        "-----BEGIN CERTIFICATE-----"
        + chr(10)
        + "MIIB"
        + chr(10)
        + "-----END CERTIFICATE-----"
        + chr(10)
    )
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="winrm", winrm_ca_pem=fake)


def test_winrm_auth_defaults_to_negotiate_and_accepts_kerberos_for_winrm_only() -> None:
    assert RemoteTarget(host="h", user="u", connection="winrm").winrm_auth == "negotiate"
    assert RemoteTarget(host="h", user="u", connection="winrm", winrm_auth="kerberos").winrm_auth
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="ssh", winrm_auth="kerberos")
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="winrm", winrm_auth="basic")


def test_explicit_port_zero_is_rejected_not_defaulted() -> None:
    with pytest.raises(ValidationError):
        RemoteTarget(host="h", user="u", connection="ssh", port=0)
