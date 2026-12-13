"""An agent: its key and the chain that names that key, with what it can sign."""
from __future__ import annotations

from typing import Any

from .chain import Chain, delegate
from .invocation import Invocation, invoke
from .keys import Signer
from .scope import DEFAULT_MAX_LIFETIME


class Agent:
    """Holds a signer (an in-memory `AgentKey`, or a KMS or HSM adapter) and the chain whose leaf mandate names
    its key. A convenience over `invoke` and `delegate`, which do the checks."""

    def __init__(self, key: Signer, chain: Chain):
        jwk = key.public_jwk
        named = chain.leaf["agent"]["jwk"]
        if named.get("x") != jwk["x"] or named.get("y") != jwk["y"]:
            raise ValueError("the leaf mandate of the chain names another agent key")
        self.key = key
        self.chain = chain

    @property
    def mandate(self) -> dict:
        """The leaf mandate: the one this agent acts under."""
        return self.chain.leaf

    def invoke(
        self,
        *,
        aud: str,
        action: str,
        counterparty: str | None = None,
        amount: dict | None = None,
        args: Any = None,
        nonce: str | None = None,
        idempotency_key: str | None = None,
        confirmation: dict | None = None,
        now: int | None = None,
    ) -> Invocation:
        """Signs an invocation under the leaf mandate; see `plenipo.invoke`."""
        return invoke(self.key, self.chain, aud=aud, action=action, counterparty=counterparty, amount=amount,
                      args=args, nonce=nonce, idempotency_key=idempotency_key, confirmation=confirmation, now=now)

    def delegate(self, child: dict, *, now: int | None = None, max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME) -> Chain:
        """Signs a narrower mandate for another agent and returns that agent's chain; see `plenipo.delegate`."""
        return delegate(self.key, self.chain, child, now=now, max_lifetime_seconds=max_lifetime_seconds)
