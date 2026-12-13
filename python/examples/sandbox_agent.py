"""A Python agent against the Plenipo sandbox, over its PSD2-like REST API. From python/, after `pip install .`:

    python examples/sandbox_agent.py request   # new agent key, mandate request: prints the link to approve
    python examples/sandbox_agent.py run       # after approval: balance, then one bill payment, then a refused one

By default it talks to the public sandbox. For a local one (`cd sandbox && npm run sandbox`):

    export PLENIPO_PLATFORM=http://127.0.0.1:4403
    export PLENIPO_BANK=http://127.0.0.1:4404
    export PLENIPO_BANK_AUD=https://bank.sandbox.plenipo.test/psd2

The agent key and the request stay in .sandbox-agent*.json next to this script, one file per platform.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from plenipo import Agent, AgentKey, Chain, new_idempotency_key

PUBLIC_PLATFORM = "https://platform.sandbox.plenipo.net"
PLATFORM = os.environ.get("PLENIPO_PLATFORM", PUBLIC_PLATFORM)
BANK = os.environ.get("PLENIPO_BANK", "https://bank.sandbox.plenipo.net")
AUD = os.environ.get("PLENIPO_BANK_AUD", "https://bank.sandbox.plenipo.net/psd2")  # the bank's REST audience
STATE = Path(__file__).with_name(".sandbox-agent.json" if PLATFORM == PUBLIC_PLATFORM else ".sandbox-agent.local.json")


def http(method: str, url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={**({"content-type": "application/json"} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def request() -> None:
    key = AgentKey.generate()
    status, r = http("POST", f"{PLATFORM}/api/requests", {"preset": "utilities", "agent_name": "Python SDK agent", "agent_jwk": key.public_jwk})
    if status != 201:
        sys.exit(f"request refused: {status} {r}")
    STATE.write_text(json.dumps({"key": key.to_pem().decode(), "request_id": r["request_id"]}))
    print("Approve the mandate in the sandbox wallet:", r.get("wallet_url") or r["authorization_url"])
    print("or scan the QR code at", f"{PLATFORM}/requests/{r['request_id']}")


def run() -> None:
    st = json.loads(STATE.read_text())
    _, r = http("GET", f"{PLATFORM}/api/requests/{st['request_id']}")
    if r.get("state") not in ("approved", "active"):
        sys.exit(f"request is {r.get('state')}: approve it first")
    _, m = http("GET", f"{PLATFORM}/api/mandates/{r['mandate_id']}")
    agent = Agent(AgentKey.from_pem(st["key"].encode()), Chain.from_json(m["chain"]))
    print("mandate", agent.mandate["id"], "-", agent.mandate.get("purpose"))

    def call(method: str, path: str, *, action: str, counterparty=None, amount=None, args=None, idem=None):
        inv = agent.invoke(aud=AUD, action=action, counterparty=counterparty, amount=amount, args=args if args is not None else {}, idempotency_key=idem)
        return http(method, f"{BANK}/psd2/v1{path}", args if method == "POST" else None, inv.http_headers())

    print("balance:", *call("GET", "/accounts/balance", action="account.read"))
    bill = {"payee": "acquaviva.example", "amount_cents": 1234, "reference": f"water bill {int(time.time())}"}
    eur = lambda c: {"value": c, "currency": "EUR"}
    print("pay 12.34 to AcquaViva:", *call("POST", "/payments", action="payments.transfer", counterparty=bill["payee"], amount=eur(1234), args=bill, idem=new_idempotency_key()))
    big = {**bill, "amount_cents": 18000, "reference": f"too big {int(time.time())}"}
    print("pay 180.00 (limit 150):", *call("POST", "/payments", action="payments.transfer", counterparty=big["payee"], amount=eur(18000), args=big, idem=new_idempotency_key()))
    print("balance:", *call("GET", "/accounts/balance", action="account.read"))


if __name__ == "__main__":
    {"request": request, "run": run}[sys.argv[1] if len(sys.argv) > 1 else "request"]()
