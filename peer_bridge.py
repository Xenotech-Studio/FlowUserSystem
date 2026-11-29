"""Storage bridge for pinned sibling account routes.

The pinned route still runs its own validation, credential processing,
hooks, and response filtering. Only account storage commands are forwarded.
"""
from __future__ import annotations

import asyncio
from contextvars import ContextVar
from dataclasses import dataclass, field
import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request as HTTPRequest, build_opener

from fastapi import FastAPI, HTTPException, Request
from fastapi.routing import APIRoute
from redis import Redis

from .redis_config import named_redis_from_url, redis_url_from_env

ACCOUNT_POSTS = frozenset({
    "/api/user", "/api/delete_user", "/api/change_user_password",
    "/api/srp/login/challenge", "/api/srp/login/proof", "/api/srp/change_password",
    "/api/srp/upload_k_user",
})


@dataclass
class AccountRequest:
    actor: str
    snapshots: dict[str, dict[str, Any]] = field(default_factory=dict)
    deleted: set[str] = field(default_factory=set)


_request: ContextVar[AccountRequest | None] = ContextVar("peer_account_request", default=None)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AccountPeerClient:
    def __init__(self, origin: str, service: str, secret: str) -> None:
        parts = urlsplit(origin)
        if (
            parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "::1"}
            or not parts.port or parts.path not in {"", "/"} or parts.username or parts.password
            or parts.query or parts.fragment or len(secret) < 32 or not secret.isascii()
            or service not in {"flowdoc", "flowdrive", "flowtask", "gitdoc"}
        ):
            raise ValueError("Invalid account peer configuration")
        self._base = f"{origin.rstrip('/')}/internal/account-writes/{service}"
        self._secret = secret

    def call(self, operation: str, body: dict[str, Any]) -> dict[str, Any]:
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        request = HTTPRequest(
            f"{self._base}/{operation}", data=json.dumps(body).encode(),
            headers={"Authorization": "Bearer " + self._secret, "Content-Type": "application/json"},
        )
        try:
            with opener.open(request, timeout=5) as response:
                return json.load(response)
        except HTTPError as error:
            if error.code in {400, 403, 404, 409}:
                raise HTTPException(error.code, "Account operation rejected") from None
            raise HTTPException(503, "Account write or resource cleanup is pending") from None
        except (OSError, URLError, ValueError):
            raise HTTPException(503, "Account service unavailable") from None


def _key_name(key: bytes | str) -> str:
    return key.decode() if isinstance(key, bytes) else key


class PeerAccountRedis:
    """Redis-compatible seam for the narrow storage commands of legacy routes."""

    def __init__(self, reader: Redis, sessions: Redis, peer: AccountPeerClient) -> None:
        self.reader = reader
        self.sessions = sessions
        self.peer = peer

    def _snapshot(self, user_id: str, context: AccountRequest) -> dict[str, Any]:
        if user_id not in context.snapshots:
            context.snapshots[user_id] = self.peer.call("read", {"user_id": user_id})
        return context.snapshots[user_id]

    def get(self, key):
        name = _key_name(key)
        context = _request.get()
        if name.startswith("user:"):
            if context is None:
                if os.getenv("FLOPS_ORDINARY_ACCOUNT_REDIS") == "1":
                    value = self.peer.call("read", {"user_id": name[5:]})["profile"]
                    return json.dumps(value, ensure_ascii=False).encode() if value is not None else None
                return self.reader.get(key)
            value = self._snapshot(name[5:], context)["profile"]
            return json.dumps(value, ensure_ascii=False).encode() if value is not None else None
        if name.startswith("srp_challenge:") and context is not None:
            with self.sessions.pipeline() as pipe:
                pipe.get(key)
                pipe.delete(key)
                value, _ = pipe.execute()
            if value is not None:
                challenge = json.loads(value)
                current = self._snapshot(challenge["user_id"], context)
                if current["profile"] is None or challenge.get("peer_revision") != current["revision"]:
                    return None
            return value
        return self.sessions.get(key)

    def exists(self, *keys):
        if len(keys) == 1 and _key_name(keys[0]).startswith("user:"):
            context = _request.get()
            if context is None and os.getenv("FLOPS_ORDINARY_ACCOUNT_REDIS") != "1":
                return self.reader.exists(keys[0])
            return int(self.get(keys[0]) is not None)
        return self.sessions.exists(*keys)

    def keys(self, pattern="*"):
        if _key_name(pattern).startswith("user:"):
            return self.reader.keys(pattern)
        return self.sessions.keys(pattern)

    def set(self, key, value, *args, **kwargs):
        name = _key_name(key)
        context = _request.get()
        if name.startswith(("user:", "user_deleted:")):
            if context is None:
                raise HTTPException(403, "Account writes require an authorized route")
            if name.startswith("user_deleted:"):
                if name.removeprefix("user_deleted:") not in context.deleted:
                    raise HTTPException(403, "Account archive has no matching deletion")
                return True
            user_id = name.removeprefix("user:")
            snapshot = self._snapshot(user_id, context)
            profile = json.loads(value)
            body = {"user_id": user_id, "expected_revision": snapshot["revision"]}
            if snapshot["profile"] is None:
                self.peer.call("upsert", {**body, "fields": profile})
            else:
                self.peer.call("replace", {**body, "profile": profile})
            context.snapshots.pop(user_id, None)
            return True
        if name.startswith("srp_challenge:") and context is not None:
            challenge = json.loads(value)
            current = self._snapshot(challenge["user_id"], context)
            value = json.dumps({**challenge, "peer_revision": current["revision"]}).encode()
        return self.sessions.set(key, value, *args, **kwargs)

    def delete(self, *keys):
        account_keys = [name for key in keys if (name := _key_name(key)).startswith(("user:", "user_deleted:"))]
        if not account_keys:
            return self.sessions.delete(*keys)
        context = _request.get()
        if context is None or len(keys) != 1 or not account_keys[0].startswith("user:"):
            raise HTTPException(403, "Account deletion requires an authorized route")
        user_id = account_keys[0].removeprefix("user:")
        self.peer.call("delete", {"user_id": user_id,
                                  "expected_revision": self._snapshot(user_id, context)["revision"]})
        context.deleted.add(user_id)
        return 1

    def close(self):
        try:
            self.reader.close()
        finally:
            self.sessions.close()

    def __getattr__(self, name):
        return getattr(self.sessions, name)


def scoped_account_redis_configured() -> bool:
    return any(os.getenv(name) for name in (
        "FLOPS_ACCOUNT_PEER_URL", "FLOPS_LEGACY_ACCOUNT_REDIS_URL",
        "FLOPS_LEGACY_ACCOUNT_REDIS_URL_FILE",
    ))


def install_peer_accounts(
    app: FastAPI, service: str, *, reader: Redis | None = None, sessions: Redis | None = None,
) -> AccountPeerClient | None:
    origin = os.getenv("FLOPS_ACCOUNT_PEER_URL")
    legacy_url = redis_url_from_env("FLOPS_LEGACY_ACCOUNT_REDIS_URL")
    if origin and legacy_url:
        raise RuntimeError("Peer mode and legacy account Redis are mutually exclusive")
    if not origin:
        if legacy_url:
            legacy = named_redis_from_url(legacy_url)
            app.state.redis_user = legacy

            @app.on_event("startup")
            def restore_named_legacy_redis():
                previous = app.state.redis_user
                app.state.redis_user = legacy
                if previous is not legacy:
                    previous.close()
        return None
    peer = AccountPeerClient(origin, service, os.environ["FLOPS_ACCOUNT_PEER_SECRET"])
    if reader is None:
        reader = Redis.from_url(os.environ["FLOPS_ACCOUNT_READER_REDIS_URL"])
    if sessions is None:
        sessions = Redis.from_url(os.environ["FLOPS_ACCOUNT_SESSION_REDIS_URL"])
    reader_name = reader.connection_pool.connection_kwargs.get("username")
    sessions_name = sessions.connection_pool.connection_kwargs.get("username")
    if os.getenv("FLOPS_ORDINARY_ACCOUNT_REDIS") != "1" and (
        not reader_name or not sessions_name or reader_name == sessions_name or "default" in (reader_name, sessions_name)
    ):
        raise ValueError("Account readers and session writers require distinct named Redis identities")
    bridge = PeerAccountRedis(reader, sessions, peer)

    @app.on_event("startup")
    def restore_bridge_after_legacy_redis_init():
        app.state.redis_user = bridge

    app.state.redis_user = bridge

    prepare_peer_account_context(app)
    if service == "gitdoc":
        for route in app.routes:
            if isinstance(route, APIRoute) and route.path == "/api/delete_user" and "POST" in route.methods:
                route.dependant.call = _guarded_gitdoc_delete(peer)
                break
        else:
            raise RuntimeError("GitDoc account deletion route is missing")
    return peer


def prepare_peer_account_context(app: FastAPI) -> None:
    if not os.getenv("FLOPS_ACCOUNT_PEER_URL") or getattr(app.state, "peer_account_context", False):
        return
    app.state.peer_account_context = True

    async def account_context(request: Request, call_next):
        if request.method != "POST" or request.url.path not in ACCOUNT_POSTS:
            return await call_next(request)
        auth = request.headers.get("Authorization", "")
        actor = auth[7:].strip() if auth.startswith("Bearer ") else ""
        token = _request.set(AccountRequest(actor))
        try:
            return await call_next(request)
        finally:
            _request.reset(token)

    app.middleware("http")(account_context)

def _guarded_gitdoc_delete(peer: AccountPeerClient):
    async def guarded(user_data: dict) -> dict[str, str]:
        user_id = user_data.get("id")
        if not isinstance(user_id, str) or not user_id:
            raise HTTPException(400, "User ID is required")
        context = _request.get()
        if not context or not context.actor:
            raise HTTPException(401, "Authorization header is required")
        snapshot = await asyncio.to_thread(peer.call, "read", {"user_id": user_id})
        revision = snapshot["revision"] - (snapshot["profile"] is None)
        await asyncio.to_thread(peer.call, "guarded-delete", {
            "user_id": user_id, "actor_token": context.actor, "expected_revision": revision,
        })
        return {"message": f"User {user_id} deleted successfully"}

    return guarded


class AccountReadsForBusiness:
    """Keep existing business callers' account lookups on the scoped clients."""

    def __init__(self, business: Redis, accounts: PeerAccountRedis | Redis) -> None:
        self.business = business
        self.accounts = accounts

    def _client(self, key: bytes | str):
        if _key_name(key).startswith(("user:", "access_token:", "access_token_lookup:", "access_token_meta:")):
            return self.accounts
        return self.business

    def get(self, key):
        return self._client(key).get(key)

    def exists(self, *keys):
        return sum(self._client(key).exists(key) for key in keys)

    def keys(self, pattern="*"):
        return self._client(pattern).keys(pattern)

    def __getattr__(self, name):
        return getattr(self.business, name)
