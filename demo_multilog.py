"""Narrated demo: one gossip hub federating MANY logs, detection scoped per log.

Run: ``python demo_multilog.py``

A single hub can watch any number of independent logs, each identified by its
public key. Two different logs holding different roots at the same size is
normal. Only a divergence *within one log's own signed heads* is a split view --
and the hub attributes it to exactly that log, leaving the others untouched.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from auditor.auditor import Monitor, SplitViewAlert, http_fetchers
from auditor.gossip import HttpGossipClient, MultiLogHub
from auditor.hub_api import create_multi_hub_app
from merkle_log import AuditLog, InMemoryStorage, Signer
from merkle_log.api import create_app


def rule(title: str) -> None:
    print("\n" + "=" * 68 + f"\n{title}\n" + "=" * 68)


def main() -> None:
    payments = Signer.generate()   # log #1 identity
    access = Signer.generate()     # log #2 identity

    pay_a = AuditLog(InMemoryStorage(), signer=payments)
    pay_b = AuditLog(InMemoryStorage(), signer=payments)  # a fork of the payments log
    access_log = AuditLog(InMemoryStorage(), signer=access)
    for i in range(6):
        pay_a.append(f'{{"txn":{i},"amount":100}}'.encode())
        pay_b.append(f'{{"txn":{i},"amount":999}}'.encode())
        access_log.append(f'{{"grant":{i}}}'.encode())

    hub = TestClient(create_multi_hub_app(MultiLogHub()))
    id_pay = payments.public_key_bytes().hex()
    id_acc = access.public_key_bytes().hex()

    rule("1. One hub federates two independent logs")
    hub.post("/logs", json={"public_key": id_pay})
    hub.post("/logs", json={"public_key": id_acc})
    print(f"  registered logs: payments={id_pay[:16]}..  access={id_acc[:16]}..")

    def monitor(log, signer):
        gossip = HttpGossipClient(
            hub, log_id=signer.public_key_bytes().hex(), public_key=signer.public_key_bytes()
        )
        return Monitor(signer.public_key_bytes(), *http_fetchers(TestClient(create_app(log))), gossip=gossip)

    rule("2. Honest heads arrive for both logs (no conflict)")
    monitor(pay_a, payments).poll()
    monitor(access_log, access).poll()
    print(f"  hub conflicts so far: {len(hub.get('/conflicts').json()['conflicts'])}")
    print("  (payments and access have different roots -- but they're different logs)")

    rule("3. The payments log equivocates -- caught and attributed to it alone")
    try:
        monitor(pay_b, payments).poll()
    except SplitViewAlert as exc:
        print(f"  {exc}")

    allc = hub.get("/conflicts").json()["conflicts"]
    print(f"  /conflicts: {len(allc)} -> log {allc[0]['log_id'][:16]}.. (payments)")
    print(f"  access log conflicts: {len(hub.get(f'/logs/{id_acc}/conflicts').json()['conflicts'])}")
    print("\nDetection is scoped per log: the access log is unaffected.\n")


if __name__ == "__main__":
    main()
