# Architecture

This document explains how the Merkle Audit Log works, what it defends against,
and why it is built the way it is. It is written to be read on its own — you do
not need to have read the source first.

## 1. The problem

An audit log records events — *"alice granted billing-admin at 14:03"*. For
compliance, security forensics, and financial records, the log's value depends
on one property: **that history has not been rewritten.** A plain database can't
provide it. Anyone with write access can edit or delete a past row, and nothing
in the row proves it happened.

This system makes history **tamper-evident** and, across multiple observers,
**equivocation-evident**. Every entry is committed to a Merkle tree; the log
signs its root periodically; and independent auditors — talking to each other —
can prove the log never rewrote the past and never showed two different pasts to
two different audiences. The design follows RFC 6962 (Certificate Transparency).

## 2. Threat model

We assume a powerful adversary: someone who fully controls the log server and
its database, including the signing key's *use* (they can sign whatever the
running server signs). We do **not** assume they can forge signatures offline
without the key, or break SHA-256 / Ed25519.

| Attack | Defense | Who catches it |
|---|---|---|
| Edit / delete / reorder a past entry | Merkle root changes; a previously published root no longer matches | any client with an old signed root |
| Present a proof for an entry not in the log | Inclusion proof fails to recompute the root | the verifying client |
| Rewrite history, then continue appending | Consistency proof from the old size fails | any auditor holding the old root |
| Backdate a published head | Monotonic-timestamp check | auditors |
| Stop publishing (freeze the log) | Freshness / max-age check | auditors |
| **Split view**: sign two different, internally-consistent histories for two audiences | Two validly-signed heads at the same size with different roots | **only** auditors who *gossip* their observations |

The last row is the subtle one, and the reason the second half of the system
exists: a single auditor **cannot** detect a split view, because everything it
sees is internally consistent and correctly signed. Detection requires
comparing observations across auditors.

## 3. Design principles

- **Domain-separated hashing.** Leaves are hashed with a `0x00` prefix and
  internal nodes with `0x01` (RFC 6962). Without this, an attacker could present
  an internal node as a leaf and forge proofs. This one detail is load-bearing.
- **Generate one way, verify another.** Proofs are *generated* with the
  recursive RFC 6962 definitions and *verified* with the independent iterative
  RFC 6962-bis algorithms. Two implementations that must agree catch each other's
  bugs — and property tests exercise exactly that agreement.
- **Never trust the server to mark its own homework.** Every proof is verified
  client-side; the API is only a transport. Auditors run *outside* the log.
- **Self-authenticating identity.** A log is identified by its Ed25519 public
  key. A `log_id` *is* that key, so any party can verify a head's signature with
  no key-distribution step.
- **Append-only is enforced, not requested.** The write API can only append.
  Rewriting history requires going around the application — which is precisely
  the tampering the Merkle structure exposes.

## 4. Components

```
   ┌──────────────────────────── log service (FastAPI) ───────────────────────────┐
   │                                                                               │
   │   POST /entries ─▶ AuditLog ─▶ CachedMerkleTree (O(log n))                     │
   │                       │              │                                         │
   │                       ▼              ▼                                         │
   │                 SQLite (append-only)  Ed25519 signer                          │
   │                       │              │                                         │
   │                       ▼              ▼                                         │
   │                 Publisher ── signs a tree head on a fixed cadence ── GET /sth  │
   └───────────────────────────────────────────────────────────────────────────────┘
                                   ▲                     ▲
             GET /sth, /proofs/... │                     │ per-log heads / proofs
              ┌────────────────────┘                     └─────────────────────┐
        ┌─────┴──────┐   observe + verify           ┌───────────────────────────┴───┐
        │  auditors  │──────────────────────────────│  gossip layer (choose one):   │
        │ (Monitor)  │  gossip signed heads          │  • GossipHub (central)        │
        └────────────┘                               │  • MeshGossip (P2P, static)   │
                                                     │  • MultiLogHub (federated)    │
                                                     │  • GossipNode (self-organizing)│
                                                     └───────────────────────────────┘
```

**`merkle_log/`** — the log:
- `hashing.py` — RFC 6962 leaf/node hashing primitives.
- `tree.py` — pure functions: Merkle root, inclusion & consistency proofs, and
  their iterative verifiers. The reference of record.
- `cached_tree.py` — an incremental tree that caches every complete subtree so
  root and proofs are `O(log n)` instead of `O(n)`. Byte-for-byte equivalent to
  `tree.py` (enforced by tests).
- `storage.py` — append-only SQLite / in-memory backends.
- `crypto.py` — Ed25519 signing of tree heads and their canonical serialization.
- `log.py` — `AuditLog`, tying tree + storage + signing together.
- `publisher.py` — scheduled, monotonic STH publication.
- `api.py` — the HTTP service.
- `sth_store.py` — durable stores for observed heads (single- and multi-log).

**`auditor/`** — the watchers:
- `auditor.py` — `Monitor`: verifies signatures, consistency, monotonicity, and
  freshness; raises `TamperAlert`, `StaleHeadAlert`, or `SplitViewAlert`.
- `gossip.py` — split-view detection plus three gossip topologies:
  `GossipHub`, `MeshGossip`, `MultiLogHub`.
- `hub_api.py` — HTTP services for the hub and multi-log hub.
- `node.py` / `node_api.py` — `GossipNode`: self-organizing gossip with peer
  discovery and anti-entropy.

## 5. Key flows

**Append.** `hash_leaf(data)` → append to storage and to the cached tree
(`O(log n)`) → new root. Nothing can mutate a prior entry through this path.

**Publish.** A background `Publisher` signs the current `(size, root)` on a fixed
cadence with a strictly monotonic timestamp; `GET /sth` serves that head, stable
between ticks. This gives auditors a well-defined, non-backdatable commitment.

**Verify membership.** A client fetches an inclusion proof (`O(log n)` sibling
hashes) and recomputes the root. If it matches the signed root, the entry is in
the log — proven, not asserted.

**Verify append-only.** A client that trusted the root at size *m* fetches a
consistency proof to size *n* and confirms the first *m* entries are unchanged.

**Detect equivocation.** Auditors submit every signed head they see to a shared
view (hub, mesh, or self-organizing network). Two authentic heads at the same
size with different roots prove a split view — non-repudiably, because the log
signed both.

## 6. The Merkle tree, and why there are two of them

`tree.py` implements the RFC 6962 "left-full" tree directly from its recursive
definitions. It is obviously correct and anchored to the RFC's published size-8
test vector, but it recomputes everything from the leaf list — `O(n)` per proof.

`cached_tree.py` keeps the same tree shape but caches the hash of every
*complete* (perfect) subtree. A complete subtree's hash never changes once its
last leaf arrives, so it is cached permanently; only the `O(log n)` "ephemeral"
nodes on the tree's right edge are recomputed. Result: `O(log n)` appends,
roots, and proofs — ~2,000× faster than the pure version at 20,000 entries.

Correctness is not argued, it is **checked**: a test asserts the cached tree
produces byte-identical roots and proofs to the pure implementation for every
size, index, and consistency split. The fast path is trusted only because it is
provably equal to the simple one.

## 7. From tamper-evidence to equivocation-evidence

A single auditor detects *tampering* (rewrites, bad proofs, backdating,
freezes). It **cannot** detect a *split view* — by construction, each victim's
world is internally consistent. The fix is gossip, and the system offers a
spectrum, each strictly more decentralized than the last:

1. **`GossipHub`** — a central aggregator. Auditors submit heads; the hub flags
   same-size/different-root divergence. Simple, but a trusted party.
2. **`MeshGossip`** — peer-to-peer over an explicit peer list. No central party,
   but every node must be told its peers.
3. **`MultiLogHub`** — one hub federating many logs, keyed by public key.
   Detection is scoped per log: two different logs are never confused.
4. **`GossipNode`** — self-organizing. Nodes start from a few *seeds* and, on
   every exchange, gossip membership as well as heads. **Peer discovery** grows
   each node's view of the network transitively; **anti-entropy** (push-pull
   reconciliation) spreads every head epidemically. A split view is caught even
   between two nodes that never peer directly — the moment two divergent heads
   meet anywhere.

## 8. Concurrency & correctness

Appends are serialized under a lock so indices are contiguous and the tree stays
consistent under parallel writers (tested with 8 threads). Gossip stores and
peer directories are individually thread-safe. The publisher runs on its own
daemon thread with an injectable clock, so cadence and monotonicity are tested
deterministically rather than with sleeps.

## 9. Testing philosophy

The verification logic *is* the product, so the tests are the centerpiece —
seven complementary strategies:

- **Known-answer vectors** pin the implementation to RFC 6962's published root.
- **Property-based tests** (Hypothesis) assert the universal claims: for *any*
  history and *any* index, proofs verify — and *any* corruption is rejected.
- **Equivalence tests** prove the fast cached tree equals the pure one.
- **Adversarial tests** rewrite entries and flip proof bits, asserting detection.
- **Concurrency tests** hammer the log from many threads.
- **Integration tests** verify every proof client-side over the real HTTP API.
- **Gossip/network tests** stage forked logs and prove split-view detection via a
  hub, a P2P mesh, a federated multi-log hub, and a self-organizing network —
  including transitive discovery and anti-entropy between non-peers.

Every live claim in the README was validated by actually booting servers
(uvicorn) and, for gossip, real multi-process/multi-socket runs.

## 10. Trade-offs & limitations

- **Storage of tree nodes.** The cached tree lives in memory and is rehydrated
  from storage on startup. A very large production log (à la Google Trillian)
  would persist internal nodes to avoid an `O(n)` warm-up.
- **STH endpoint granularity.** Consistency proofs are served `first → current`.
  Proving between two arbitrary historical sizes would need a small API addition.
- **Gossip hardening.** The self-organizing network trusts peers to report
  membership honestly. Production would add authenticated membership (to resist
  peers flooding bogus URLs) and randomized peer sampling / fanout for scale.
- **Key management.** The Ed25519 key is generated on first run and stored on
  disk; a real deployment would keep it in a KMS/HSM and rotate it.
- **Single-writer log.** The log assumes one writer per instance; multi-writer
  or sharded logs are out of scope.

## 11. Technology choices

Python for readability and its first-class property-testing story (Hypothesis).
FastAPI for a small, typed HTTP surface. SQLite for zero-config durability.
`cryptography` for Ed25519. The whole system is dependency-light on purpose — the
interesting parts are the algorithms, not the framework.

## References

- RFC 6962 — Certificate Transparency (tree hashing, proofs, test vectors)
- RFC 6962-bis (draft) — the iterative proof-verification algorithms
- Google Trillian — a production Merkle-tree transparency store
- CONIKS / CT gossip literature — split-view (equivocation) detection
