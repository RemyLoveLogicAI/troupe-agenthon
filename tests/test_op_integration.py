"""Live 1Password check. Needs OP_SERVICE_ACCOUNT_TOKEN and TROUPE_OP_TEST_REF (op://<vault-id>/<item-id>/<field>)."""
from __future__ import annotations

import os

import pytest

from proxy.secrets_op import OnePasswordSecretProvider, SecretUnavailable


def test_sdk_validates_id_based_refs_offline() -> None:
    from onepassword.secrets import Secrets
    Secrets.validate_secret_reference("op://abcdefghijklmnopqrstuvwxyz/zyxwvutsrqponmlkjihgfedc/credential")
    with pytest.raises(Exception):  # noqa: B017 - SDK error type is internal
        Secrets.validate_secret_reference("not-a-ref")


async def test_missing_service_account_fails_closed() -> None:
    p = OnePasswordSecretProvider(env={})
    assert not p.configured("OP_SERVICE_ACCOUNT_TOKEN")
    with pytest.raises(SecretUnavailable, match="OP_SERVICE_ACCOUNT_TOKEN is not set"):
        await p.resolve("op://v/i/f", service_account_env="OP_SERVICE_ACCOUNT_TOKEN")


@pytest.mark.skipif(not os.environ.get("OP_SERVICE_ACCOUNT_TOKEN"),
                    reason="OP_SERVICE_ACCOUNT_TOKEN is unset; live 1Password test skipped")
async def test_live_resolve_through_service_account() -> None:
    ref = os.environ.get("TROUPE_OP_TEST_REF") or os.environ.get("TROUPE_GITHUB_SECRET_REF")
    if not ref or "<" in ref:
        pytest.skip("set TROUPE_OP_TEST_REF=op://<vault-id>/<item-id>/<field> for the live test")
    p = OnePasswordSecretProvider()
    p.validate(ref)
    value = await p.resolve(ref, service_account_env="OP_SERVICE_ACCOUNT_TOKEN")
    assert isinstance(value, str) and len(value) > 0
    # Same env name reuses one authenticated client.
    await p.resolve(ref, service_account_env="OP_SERVICE_ACCOUNT_TOKEN")
    assert list(p._clients) == ["OP_SERVICE_ACCOUNT_TOKEN"]
