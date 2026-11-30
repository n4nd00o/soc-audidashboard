"""The token broker: long-lived provider secrets in, short-lived tokens out.

``broker`` mints only the ephemeral credentials a manifest asked for (``needs``). The
long-term secrets are read from the keyring at mint time, used to obtain a token, checked
against the account pinned for the asset, and never returned, logged or put in an exception.
"""

from collections.abc import Collection, Sequence

from pydantic import SecretStr

from audidash_core.cloud import aws_broker, azure_broker, gcp_broker
from audidash_core.cloud.targets import Provider, normalize_pinned_id

PROVIDER_NEEDS: dict[str, frozenset[str]] = {
    "aws": frozenset({"aws_session"}),
    "azure": frozenset({"azure_arm_token", "azure_graph_token"}),
    "gcp": frozenset({"gcp_token"}),
}


def broker(
    provider: Provider,
    asset_id: str,
    pinned_id: str,
    regions: Sequence[str],
    needs: Collection[str],
) -> dict[str, SecretStr]:
    """Mint the ephemeral credentials in ``needs`` for ``provider``'s pinned account.

    ``{}`` (and no keyring access) when ``needs`` is empty. ValueError for an unknown provider,
    a name that provider does not mint or a malformed ``pinned_id``. ``BrokerError`` subclasses
    (fixed text only) for every provider-side failure, including an identity mismatch.
    """
    wanted = set(needs)
    if not wanted:
        return {}
    allowed = PROVIDER_NEEDS.get(provider)
    if allowed is None or not wanted <= allowed:
        raise ValueError("unsupported credential for the provider")
    pinned = normalize_pinned_id(provider, pinned_id)
    if provider == "aws":
        return aws_broker.mint_session(asset_id, pinned, regions)
    if provider == "azure":
        return azure_broker.mint_tokens(asset_id, pinned, wanted)
    return gcp_broker.mint_token(asset_id, pinned)
