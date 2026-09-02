"""HTTP server for a self-organizing gossip :class:`~auditor.node.GossipNode`.

The one interesting endpoint is ``POST /gossip``: a push-pull anti-entropy
exchange. The caller pushes the heads it has seen and its own URL; the node
ingests them (running detection), registers the caller, and returns its own
peer list and heads for the caller to merge. Repeating this across the network
disseminates every head and every membership fact epidemically.
"""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from merkle_log.crypto import sth_from_dict, sth_to_dict

from .node import GossipNode


class GossipIn(BaseModel):
    from_url: str
    sths: list[dict] = []


def _ev_json(ev) -> dict:
    return {"a": sth_to_dict(ev.a), "b": sth_to_dict(ev.b), "reason": ev.reason}


def create_node_app(node: GossipNode) -> FastAPI:
    app = FastAPI(title="Merkle Gossip Node", version="1.0.0")

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "self": node.self_url,
            "peers": len(node.directory),
            "known": len(node.known()),
            "conflicts": len(node.conflicts()),
        }

    @app.get("/peers")
    def peers() -> dict:
        return {"peers": node.directory.all()}

    @app.get("/sths")
    def sths() -> dict:
        return {"sths": [sth_to_dict(s) for s in node.known()]}

    @app.get("/conflicts")
    def conflicts() -> dict:
        return {"conflicts": [_ev_json(e) for e in node.conflicts()]}

    @app.post("/gossip")
    def gossip(body: GossipIn) -> dict:
        incoming = [sth_from_dict(d) for d in body.sths]
        snap = node.handle_gossip(body.from_url, incoming)
        return {"peers": snap.peers, "sths": [sth_to_dict(s) for s in snap.sths]}

    return app
