"""FastAPI service exposing the audit log.

Endpoints let clients append entries, fetch the current signed tree head, and
request inclusion / consistency proofs they can verify themselves. All hashes
cross the wire as lowercase hex; entry payloads as base64 so binary is safe.
"""

from __future__ import annotations

import base64
import binascii
import os

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

from .crypto import Signer
from .log import AuditLog
from .publisher import Publisher
from .storage import SqliteStorage


class AppendRequest(BaseModel):
    data: str | None = None
    data_base64: str | None = None


def _entry_json(e) -> dict:
    return {
        "leaf_index": e.index,
        "data_base64": base64.b64encode(e.data).decode(),
        "leaf_hash": e.leaf_hash.hex(),
        "timestamp_ms": e.timestamp_ms,
    }


def create_app(log: AuditLog, publisher=None) -> FastAPI:
    app = FastAPI(title="Merkle Audit Log", version="1.0.0")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "tree_size": log.size()}

    @app.get("/public-key")
    def public_key() -> dict:
        return {"public_key": log.public_key_bytes().hex()}

    @app.post("/entries", status_code=201)
    def append_entry(req: AppendRequest) -> dict:
        if req.data is not None:
            raw = req.data.encode()
        elif req.data_base64 is not None:
            try:
                raw = base64.b64decode(req.data_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(status_code=400, detail="invalid base64") from exc
        else:
            raise HTTPException(status_code=400, detail="provide 'data' or 'data_base64'")
        r = log.append(raw)
        return {
            "leaf_index": r["index"],
            "leaf_hash": r["leaf_hash"].hex(),
            "tree_size": r["tree_size"],
            "root": r["root"].hex(),
        }

    @app.get("/sth")
    def get_sth() -> dict:
        # With a publisher, serve the head published on the fixed cadence (stable
        # between ticks); otherwise sign a fresh one on demand.
        s = publisher.current() if publisher is not None else log.signed_tree_head()
        body = {
            "tree_size": s.tree_size,
            "root": s.root_hash.hex(),
            "timestamp_ms": s.timestamp_ms,
            "signature": s.signature.hex(),
            "public_key": log.public_key_bytes().hex(),
        }
        if publisher is not None:
            body["interval_ms"] = publisher.interval_ms
        return body

    @app.get("/proofs/inclusion")
    def get_inclusion(leaf_index: int = Query(..., ge=0)) -> dict:
        try:
            p = log.inclusion_proof(leaf_index)
        except IndexError as exc:
            raise HTTPException(status_code=404, detail="leaf_index out of range") from exc
        return {
            "leaf_index": p["leaf_index"],
            "tree_size": p["tree_size"],
            "leaf_hash": p["leaf_hash"].hex(),
            "proof": [h.hex() for h in p["proof"]],
            "root": p["root"].hex(),
        }

    @app.get("/proofs/consistency")
    def get_consistency(first: int = Query(..., ge=0)) -> dict:
        try:
            p = log.consistency_proof(first)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "first_size": p["first_size"],
            "second_size": p["second_size"],
            "proof": [h.hex() for h in p["proof"]],
            "root": p["root"].hex(),
        }

    @app.get("/entries/{index}")
    def get_entry(index: int) -> dict:
        try:
            return _entry_json(log.get_entry(index))
        except IndexError as exc:
            raise HTTPException(status_code=404, detail="entry not found") from exc

    @app.get("/entries")
    def list_entries(
        start: int = Query(0, ge=0), end: int | None = Query(None, ge=0)
    ) -> dict:
        n = log.size()
        end_idx = n if end is None else min(end, n)
        return {"entries": [_entry_json(e) for e in log.entries(start, end_idx)]}

    return app


def build_default_app() -> FastAPI:
    """Factory for `uvicorn --factory merkle_log.api:build_default_app`.

    Persists the signing key and SQLite DB so the log survives restarts.
    """
    db_path = os.environ.get("MERKLE_DB", "audit.db")
    key_path = os.environ.get("MERKLE_KEY", "signer.key")
    if os.path.exists(key_path):
        with open(key_path, "rb") as fh:
            signer = Signer.from_private_bytes(fh.read())
    else:
        signer = Signer.generate()
        with open(key_path, "wb") as fh:
            fh.write(signer.private_bytes())
    log = AuditLog(SqliteStorage(db_path), signer=signer)
    interval_ms = int(os.environ.get("MERKLE_STH_INTERVAL_MS", "1000"))
    publisher = Publisher(log, interval_ms).start()
    return create_app(log, publisher=publisher)
