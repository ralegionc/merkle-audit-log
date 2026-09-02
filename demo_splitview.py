"""Narrated demo: two auditors + a gossip hub catch a log SPLIT VIEW.

Run: ``python demo_splitview.py``

A split view is the one attack a lone auditor cannot detect: the log shows two
different, internally-consistent, validly-signed histories to two audiences.
Each victim's inclusion and consistency proofs check out. Only by *gossiping*
the signed tree heads do the auditors discover the log signed two contradictory
roots at the same size -- undeniable proof of equivocation.
"""

from __future__ import annotations

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import GossipHub, HttpGossipClient
from auditor.hub_api import create_hub_app
from fastapi.testclient import TestClient

from merkle_log import AuditLog, InMemoryStorage, InMemorySthStore, Signer
from merkle_log.api import create_app


def rule(title: str) -> None:
    print("\n" + "=" * 68 + f"\n{title}\n" + "=" * 68)


def main() -> None:
    signer = Signer.generate()  # ONE signing identity...
    pk = signer.public_key_bytes()

    rule("1. A log equivocates: two histories signed by the same key")
    fork_a = AuditLog(InMemoryStorage(), signer=signer)
    fork_b = AuditLog(InMemoryStorage(), signer=signer)
    for i in range(6):
        fork_a.append(f'{{"actor":"alice","action":"login","seq":{i}}}'.encode())
        fork_b.append(f'{{"actor":"alice","action":"role.grant","seq":{i}}}'.encode())
    print(f"  fork A root @6 = {fork_a.root().hex()[:24]}...")
    print(f"  fork B root @6 = {fork_b.root().hex()[:24]}...")
    print("  Both are validly signed. A victim of either fork sees a consistent log.")

    rule("2. Two auditors watch, each reaching a different fork")
    hub = TestClient(create_hub_app(GossipHub(pk)))  # shared gossip hub
    client_a = TestClient(create_app(fork_a))
    client_b = TestClient(create_app(fork_b))

    def monitor(log_client):
        fetch_sth, fetch_cons = http_fetchers(log_client)
        return Monitor(pk, fetch_sth, fetch_cons,
                       sth_store=InMemorySthStore(), gossip=HttpGossipClient(hub))

    mon_a, mon_b = monitor(client_a), monitor(client_b)

    sth_a = mon_a.poll()
    print(f"  auditor A: verified + gossiped head size={sth_a.tree_size} (no conflict yet)")

    rule("3. The second auditor's gossip exposes the split view")
    try:
        mon_b.poll()
        print("  (unexpected: no conflict)")
    except SplitViewAlert as exc:
        ev = exc.evidence
        print(f"  auditor B: {exc}")
        print(f"    evidence A: size={ev.a.tree_size} root={ev.a.root_hash.hex()[:24]}...")
        print(f"    evidence B: size={ev.b.tree_size} root={ev.b.root_hash.hex()[:24]}...")
        print("  Both roots are signed by the log's own key -> non-repudiable proof.")

    rule("4. The hub records the equivocation for anyone to audit")
    conflicts = hub.get("/conflicts").json()["conflicts"]
    print(f"  hub /conflicts reports {len(conflicts)} equivocation(s).")
    print("\nA lone auditor could not have caught this. Gossip did.\n")


if __name__ == "__main__":
    main()
