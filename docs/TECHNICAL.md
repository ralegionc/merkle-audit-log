# Merkle Audit Log: technical write-up

For a plain-language introduction, start with the [README](../README.md).

A tamper-evident, append-only audit log with cryptographic proofs, modeled on
[RFC 6962 (Certificate Transparency)](https://datatracker.ietf.org/doc/html/rfc6962).
Any attempt to modify, delete, or reorder a past entry is **cryptographically
detectable** — even by an attacker with full write access to the database.

Design, threat model, and trade-offs: see [ARCHITECTURE.md](../ARCHITECTURE.md).

![python](https://img.shields.io/badge/python-3.10%2B-blue)
![tests](https://img.shields.io/badge/tests-66%20passing-brightgreen)
![coverage](https://img.shields.io/badge/coverage-89%25-brightgreen)
![split-view](https://img.shields.io/badge/split--view-detected%20via%20gossip-blueviolet)
![lint](https://img.shields.io/badge/ruff-clean-brightgreen)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

---

## The problem

A normal audit log records events like *"alice granted billing-admin at 14:03"*.
But if someone with database access edits or deletes a past row, a plain log
cannot prove it was tampered with. Logs used for compliance, security forensics,
and financial records need a stronger guarantee: **that history has not been
rewritten.**

This service provides that guarantee. It gives every client two cheap proofs:

- **Inclusion proof** — "entry *N* is really in the log," in `O(log n)` hashes.
- **Consistency proof** — "the log at size 1,000 is a strict, append-only
  extension of the log you saw at size 900" — nothing earlier was altered.

A signed tree head (STH) anchors trust: given one signed root, nobody can forge,
reorder, or delete entries without detection.

## How it works

Every entry becomes a leaf in a Merkle tree. Leaves and internal nodes are
hashed with different prefixes (`0x00` for leaves, `0x01` for nodes) so an
attacker cannot pass one off as the other — the RFC 6962 defense against
second-preimage attacks. The single **root hash** commits to the entire log:

```
                      root = H(0x01 || H(a,b) || H(c,d))
                     /                                  \
              H(a,b)                                    H(c,d)
             /      \                                  /      \
   leaf0=H(0x00|e0)  leaf1=H(0x00|e1)   leaf2=H(0x00|e2)  leaf3=H(0x00|e3)
        event0            event1             event2            event3
```

Change any single byte of any past event and its leaf hash changes, which
changes its parent, and so on up to the root. The new root will not match the
one the log already signed — so the tampering is exposed.

Proof *generation* follows the recursive RFC 6962 definitions; proof
*verification* uses the iterative RFC 6962-bis algorithms that real clients run.
Generating one way and verifying another is deliberate — the two independent
implementations cross-check each other under property testing.

## Architecture

```
                        ┌───────────────────────┐
   clients ───────────▶│   FastAPI log service │
                        │  (merkle_log.api)     │
                        │  AuditLog + cached    │
                        │  Merkle tree          │
                        │  SQLite (append-only) │
                        │  Ed25519 STH signer   │
                        └───────▲──────▲────────┘
              GET /sth,         │      │
              /proofs/consistency│      │
                 ┌──────────────┘      └──────────────┐
        ┌────────┴────────┐                  ┌────────┴────────┐
        │   auditor #1    │                  │   auditor #2    │
        │ verify + persist│                  │ verify + persist│
        └───────┬─────────┘                  └────────┬────────┘
                │  POST/GET /sths (gossip)            │
                └───────────────┬─────────────────────┘
                        ┌───────┴────────────┐
                        │    Gossip hub      │  pools signed heads from all
                        │ (auditor.hub_api)  │  auditors; flags same-size /
                        │ SplitViewAlert     │  different-root equivocation
                        └────────────────────┘
```

Each auditor runs OUTSIDE the log: it polls, checks every signed tree head, and
verifies a consistency proof between observations — raising `TamperAlert` if the
log rewrites history. Auditors also **gossip** the heads they see to a shared
hub. A single auditor cannot detect a *split view* (the log showing different
histories to different audiences), but two auditors comparing signed heads can —
the hub raises `SplitViewAlert` on any equivocation.

## Scheduled STH publication

The log doesn't sign a fresh head on every request — a background **publisher**
(`publisher.py`) issues one on a fixed cadence (`MERKLE_STH_INTERVAL_MS`) and
`GET /sth` serves that same head until the next tick, alongside the `interval_ms`.
Two guarantees follow, both checked by auditors:

- **Strictly monotonic timestamps** — successive heads never move backwards in
  time, even if the server's wall clock does. A backdated head is a `TamperAlert`.
- **Freshness** — an auditor started with `--max-age-ms` knows how stale a head
  may legitimately be and raises `StaleHeadAlert` if the log stops publishing.

## Split-view detection (gossip)

The strongest attack on a transparency log is a **split view**: the log signs
two different, internally-consistent histories and shows one to each audience.
Every inclusion and consistency proof a victim requests checks out, so no lone
auditor can tell. The classic defense is **gossip** — auditors share the signed
tree heads (STHs) they observe.

Here, auditors persist every STH (`sth_store.py`) and submit it to a shared
**gossip hub** (`auditor.hub_api`). The hub knows the log's public key, so it
stores only authentic, signed heads. Two heads at the same `tree_size` with
different roots are then undeniable proof the log equivocated, and the hub
returns a `SplitViewAlert`. Auditors additionally cross-check heads at different
sizes with consistency proofs, so a fork is caught even between observations.

```
POST /sths          submit an observed STH; returns any detected conflict
GET  /sths          all pooled heads (for cross-checking)
GET  /conflicts     equivocations the hub has recorded
```

`python demo_splitview.py` stages the whole thing: one signing key, two forks,
two auditors — and the gossip hub catching what neither auditor could alone.

**Peer-to-peer, no central hub.** Auditors can also gossip directly to each
other. Each runs a peer node (the same hub app over its own store) and lists its
peers; `MeshGossip` pushes every observed head to peers and pulls theirs. A
split view is then caught even if the two victims never share a trusted
aggregator, and an unreachable peer never blocks local auditing:

```bash
# auditor A serves on :9001 and peers with B; auditor B mirrors it
python -m auditor.auditor --url http://localhost:8000 --serve 9001 \
       --peer http://localhost:9002 --max-age-ms 8000
```

**Federating many logs.** One hub can watch any number of logs, each identified
by its Ed25519 public key (`MultiLogHub`, served by `create_multi_hub_app`).
Detection is scoped per log — two *different* logs sharing a size but not a root
is normal; only divergence within one log's own signed heads is a split view,
and the hub attributes it to exactly that log:

```
POST /logs                       register a log (by public key) -> log_id
POST /logs/{log_id}/sths         submit a head for that log
GET  /logs/{log_id}/conflicts    equivocations for one log
GET  /conflicts                  all equivocations, tagged with log_id
```

Point an auditor at a federated hub with `--gossip <url> --multi-log`, or run
`python demo_multilog.py` to watch a hub catch a fork in one log while a second
log stays untouched.

**Self-organizing network (no fixed peer list).** A `GossipNode` (`node.py`,
served by `create_node_app`) needs neither a central hub nor a hardcoded roster.
It starts from a few *seeds* and, on every exchange, gossips membership as well
as heads — two mechanisms working together:

- **Peer discovery.** Each `POST /gossip` swaps peer lists, so a node
  transitively learns the whole network from its seeds. Nobody needs the full
  membership up front.
- **Anti-entropy.** Each round is push-pull: a node hands a peer the heads it has
  seen and pulls back the peer's, merging both. A head observed anywhere spreads
  epidemically, so a split view is caught even between two nodes that never peer
  directly — detection happens the moment two divergent heads meet at any node.

```bash
# three self-organizing nodes; each seeded with just one neighbour
python -m auditor.auditor --url http://localhost:8000 \
       --node-url http://localhost:9101 --node-port 9101 --seed http://localhost:9102
```

`python demo_gossip_network.py` runs a four-node chain A-B-C-D where A and D
observe divergent heads and every node ends up detecting the fork, despite the
ends never peering directly.

## Quickstart

```bash
pip install -r requirements-dev.txt

# See the whole guarantee in one narrated run (append, sign, prove, tamper):
python demo.py

# See two auditors + a gossip hub catch a log that forks its history:
python demo_splitview.py

# See one hub federate two logs and scope a fork to just one of them:
python demo_multilog.py

# See a self-organizing gossip network discover peers and catch a fork:
python demo_gossip_network.py

# Run the API:
uvicorn --factory merkle_log.api:build_default_app --reload
#   ... watch it independently, persisting heads and gossiping to a hub:
python -m auditor.auditor --url http://localhost:8000 \
       --gossip http://localhost:8001 --state auditor.db

# ...or bring up the whole topology (log + hub + two gossiping auditors):
docker compose up --build
```

### API by example

```bash
# Append an event
curl -sX POST localhost:8000/entries -H 'content-type: application/json' \
     -d '{"data":"actor=alice action=role.grant target=billing-admin"}'
# -> {"leaf_index":0,"leaf_hash":"...","tree_size":1,"root":"..."}

# Get the current signed tree head
curl -s localhost:8000/sth

# Prove entry 0 is included
curl -s 'localhost:8000/proofs/inclusion?leaf_index=0'

# Prove the log only appended since size 1
curl -s 'localhost:8000/proofs/consistency?first=1'
```

| Method & path                     | Purpose                                            |
|-----------------------------------|----------------------------------------------------|
| `POST /entries`                   | Append an event (`data` string or `data_base64`)   |
| `GET  /sth`                       | Current signed tree head (size, root, signature)   |
| `GET  /proofs/inclusion?leaf_index=` | Inclusion proof for one entry                   |
| `GET  /proofs/consistency?first=` | Append-only proof from `first` to current size     |
| `GET  /entries/{index}`           | Fetch a stored entry                               |
| `GET  /entries?start=&end=`       | List entries                                       |
| `GET  /public-key`                | Ed25519 public key for verifying STH signatures    |
| `GET  /health`                    | Liveness + current tree size                        |

## Testing philosophy

The verification logic is the product, so the test suite is the centerpiece.
It layers seven complementary strategies:

- **Known-answer vectors** (`test_vectors.py`) — pinned to RFC 6962's published
  size-8 root `5dc9da79…`. This is an *external* anchor: if the hashing or tree
  shape ever drifts from the standard, this test fails.
- **Property-based tests** (`test_properties.py`, Hypothesis) — assert the
  universal claims directly: *for any* sequence of appends and *any* index,
  inclusion and consistency proofs verify; and *any* corrupted proof or forged
  leaf is rejected.
- **Equivalence tests** (`test_cached_tree.py`) — assert the fast `O(log n)`
  cached tree is byte-for-byte identical to the pure, RFC-anchored
  implementation for every size, index, and consistency split.
- **Adversarial / tamper tests** (`test_tamper.py`) — rewrite entries in the
  database, flip bits in proofs, and assert detection fires. Proving the system
  catches attacks matters more than proving the happy path.
- **Concurrency tests** (`test_concurrency.py`) — hammer the log from 8 threads
  and assert indices stay contiguous and every proof still verifies.
- **Integration tests** (`test_api.py`, `test_auditor.py`) — drive the HTTP API
  and the independent monitor; every proof is verified client-side, never
  trusting the server to mark its own homework.
- **Split-view tests** (`test_gossip.py`, `test_splitview.py`) — stage a log
  that signs two forked histories and prove two gossiping auditors detect the
  equivocation, while auditors on the same history never false-alarm.
- **Publication & P2P tests** (`test_publisher.py`, `test_p2p.py`) — cadence and
  strictly-monotonic timestamps on an injected clock; backdated and stale heads
  are caught; and a peer-to-peer mesh detects a split view with no central hub.
- **Multi-log tests** (`test_multilog.py`) — a federated hub detects a fork in
  one log, attributes it to that log, and never confuses two independent logs
  that happen to share a size.
- **Gossip-network tests** (`test_gossip_node.py`) — transitive peer discovery
  from seeds, and anti-entropy that surfaces a split view between two nodes that
  never peer directly.

```bash
make test    # run everything
make cov     # with coverage report  (currently 90%)
make lint    # ruff, clean
```

## DevOps

```bash
docker compose up --build
```

brings up the **api** and an **auditor** container that watches it live. CI
(`.github/workflows/ci.yml`) lints with ruff and runs the suite with coverage
across Python 3.10 / 3.11 / 3.12, then builds the Docker image.

## Project layout

```
merkle_log/
  hashing.py     RFC 6962 leaf/node hashing primitives
  tree.py        Merkle root, inclusion & consistency proofs + verifiers (pure)
  cached_tree.py incremental O(log n) tree with a persistent node cache
  storage.py     append-only SQLite / in-memory backends
  crypto.py      Ed25519 signing of tree heads
  log.py         AuditLog: ties tree + storage + signing together
  api.py         FastAPI log service (serves the published head)
  publisher.py   scheduled STH publication (cadence + monotonic timestamps)
  sth_store.py   STH stores (single-log + multi-log, partitioned by log_id)
auditor/
  auditor.py     independent monitor; TamperAlert / SplitViewAlert / StaleHeadAlert
  gossip.py      split-view detection; GossipHub, MeshGossip (P2P), MultiLogHub
  node.py        self-organizing gossip: discovery + anti-entropy (GossipNode)
  hub_api.py     FastAPI gossip hub / peer-node / multi-log hub services
  node_api.py    FastAPI self-organizing node server (push-pull /gossip)
tests/           vectors, property, tamper, concurrency, api, auditor,
                 cached-tree equivalence, gossip, split-view, publisher, p2p,
                 multi-log, gossip-network
demo.py          narrated end-to-end walkthrough
demo_splitview.py  two auditors + hub catch a forked log
demo_multilog.py   one hub federating two logs, detection scoped per log
demo_gossip_network.py  self-organizing network discovers peers + catches a fork
```

## Design notes & limitations

- **Performance.** Root and proof queries run in `O(log n)` via `cached_tree.py`,
  which caches the hash of every complete subtree (permanent once formed) and
  recomputes only the `O(log n)` ephemeral nodes on the tree's right edge — the
  technique Google's [Trillian](https://github.com/google/trillian) uses. At
  20,000 entries this is ~2,000x faster per proof than recomputing from the leaf
  list, and the cached tree is cross-checked byte-for-byte against the pure
  implementation in the tests. A full `O(n)` recomputation still backs the
  on-demand integrity audit, where completeness matters more than speed.
- **Scheduled publication.** A background publisher issues signed heads on a
  fixed cadence with strictly monotonic timestamps (`publisher.py`); auditors
  verify cadence freshness and reject backdated heads.
- **Gossip & split-view.** Auditors persist and gossip signed heads — via a
  central hub (`auditor.hub_api`), a hub-less peer-to-peer mesh (`MeshGossip`),
  a federated multi-log hub (`MultiLogHub`), or a self-organizing network with
  peer discovery + anti-entropy (`GossipNode`) — detecting equivocation either
  way, scoped per log, without a fixed peer list. Remaining hardening for a real
  deployment: authenticated membership (resisting malicious peers flooding bogus
  URLs) and randomized peer sampling / fanout for very large networks.
- **Key management.** The Ed25519 signing key is generated on first run and
  stored on disk; a real deployment would keep it in a KMS/HSM.

## References

- RFC 6962 — Certificate Transparency
- RFC 6962-bis (draft) — verification algorithms used here
- Google Trillian — production Merkle-tree transparency store

## License

MIT — see [LICENSE](../LICENSE).
