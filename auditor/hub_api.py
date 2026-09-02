"""FastAPI gossip hub: auditors pool STHs here; the hub flags equivocation.

The hub is configured with a single log's public key and verifies every
submitted STH's signature, so anything it stores is an authentic, signed
commitment by that log. Two stored heads at the same size with different roots
are non-repudiable proof of a split view.
"""

from __future__ import annotations

import os

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from auditor.gossip import Equivocation, GossipHub
from merkle_log.crypto import sth_from_dict, sth_to_dict
from merkle_log.sth_store import SqliteSthStore


class SthIn(BaseModel):
    tree_size: int
    root: str
    timestamp_ms: int
    signature: str


def _ev_json(ev: Equivocation) -> dict:
    return {"a": sth_to_dict(ev.a), "b": sth_to_dict(ev.b), "reason": ev.reason}


def create_hub_app(hub: GossipHub) -> FastAPI:
    app = FastAPI(title="Merkle STH Gossip Hub", version="1.0.0")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "known": len(hub.known()), "conflicts": len(hub.conflicts())}

    @app.get("/public-key")
    def public_key() -> dict:
        return {"public_key": hub.public_key.hex()}

    @app.post("/sths")
    def submit(sth: SthIn) -> dict:
        try:
            conflict = hub.submit(sth_from_dict(sth.model_dump()))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"stored": True, "conflict": _ev_json(conflict) if conflict else None}

    @app.get("/sths")
    def known() -> dict:
        return {"sths": [sth_to_dict(s) for s in hub.known()]}

    @app.get("/conflicts")
    def conflicts() -> dict:
        return {"conflicts": [_ev_json(e) for e in hub.conflicts()]}

    return app


def build_default_hub() -> FastAPI:
    """Factory for `uvicorn --factory auditor.hub_api:build_default_hub`.

    Learns the log's public key from ``MERKLE_LOG_URL`` so it can verify STHs,
    and persists the pool at ``MERKLE_HUB_DB``.
    """
    import httpx

    db = os.environ.get("MERKLE_HUB_DB", "gossip.db")
    log_url = os.environ.get("MERKLE_LOG_URL", "http://localhost:8000")
    with httpx.Client(base_url=log_url, timeout=10.0, trust_env=False) as c:
        public_key = bytes.fromhex(c.get("/public-key").json()["public_key"])
    return create_hub_app(GossipHub(public_key, SqliteSthStore(db)))


class RegisterIn(BaseModel):
    public_key: str


def create_multi_hub_app(hub) -> FastAPI:
    """FastAPI service for a :class:`auditor.gossip.MultiLogHub`."""
    app = FastAPI(title="Merkle Multi-Log Gossip Hub", version="1.0.0")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "logs": len(hub.logs()), "conflicts": len(hub.conflicts())}

    @app.get("/logs")
    def list_logs() -> dict:
        return {"logs": hub.logs()}

    @app.post("/logs", status_code=201)
    def register(body: RegisterIn) -> dict:
        try:
            log_id = hub.register(bytes.fromhex(body.public_key))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"log_id": log_id}

    @app.post("/logs/{log_id}/sths")
    def submit(log_id: str, sth: SthIn) -> dict:
        try:
            conflict = hub.submit(log_id, sth_from_dict(sth.model_dump()))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"stored": True, "conflict": _ev_json(conflict) if conflict else None}

    @app.get("/logs/{log_id}/sths")
    def known(log_id: str) -> dict:
        return {"sths": [sth_to_dict(s) for s in hub.known(log_id)]}

    @app.get("/logs/{log_id}/conflicts")
    def log_conflicts(log_id: str) -> dict:
        return {"conflicts": [_ev_json(ev) for (_lid, ev) in hub.conflicts(log_id)]}

    @app.get("/conflicts")
    def all_conflicts() -> dict:
        return {
            "conflicts": [
                {"log_id": lid, **_ev_json(ev)} for (lid, ev) in hub.conflicts()
            ]
        }

    return app


def build_default_multi_hub() -> FastAPI:
    """Factory: `uvicorn --factory auditor.hub_api:build_default_multi_hub`.

    Persists at ``MERKLE_HUB_DB`` and pre-registers the logs listed (comma
    separated) in ``MERKLE_LOG_URLS`` by fetching each one's public key.
    """
    import httpx

    from auditor.gossip import MultiLogHub
    from merkle_log.sth_store import SqliteMultiLogSthStore

    db = os.environ.get("MERKLE_HUB_DB", "multihub.db")
    allow_unknown = os.environ.get("MERKLE_HUB_ALLOW_UNKNOWN", "").lower() in ("1", "true", "yes")
    hub = MultiLogHub(store=SqliteMultiLogSthStore(db), allow_unknown=allow_unknown)
    for url in filter(None, os.environ.get("MERKLE_LOG_URLS", "").split(",")):
        with httpx.Client(base_url=url.strip(), timeout=10.0, trust_env=False) as c:
            hub.register(bytes.fromhex(c.get("/public-key").json()["public_key"]))
    return create_multi_hub_app(hub)
