"""Redis URI configuration for account authority and rollback."""
from __future__ import annotations

from redis import Redis


def named_redis_from_url(
    url: str, *, decode_responses: bool = False, **connection_options,
) -> Redis:
    """Select an explicit ACL identity without exposing the configured URI."""
    try:
        client = Redis.from_url(url, **connection_options)
    except (ValueError, TypeError):
        raise RuntimeError("Invalid named Redis connection configuration") from None
    options = client.connection_pool.connection_kwargs
    if not options.get("username") or options["username"] == "default":
        client.close()
        raise RuntimeError("Configured Redis connection requires a named identity")
    # redis-py gives URL query parameters precedence over keyword arguments.
    # Account callers require bytes and GitDoc business callers require text.
    options["decode_responses"] = decode_responses
    return client


def redis_url_from_env(name: str) -> str | None:
    """Support a protected credential file without putting its value in environ."""
    import os
    from pathlib import Path

    value = os.getenv(name)
    filename = os.getenv(f"{name}_FILE")
    if filename is None:
        return value
    if value is not None:
        raise RuntimeError(f"Set only one of {name} and {name}_FILE")
    try:
        value = Path(filename).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        raise RuntimeError(f"Unable to read the {name} credential file") from None
    if not value:
        raise RuntimeError(f"The {name} credential file is empty")
    return value


def load_local_account_runtime(service: str) -> bool:
    """Load optional account settings from the existing config.py."""
    import json
    import os
    from pathlib import Path
    import sqlite3
    from contextlib import closing

    try:
        import config
    except ModuleNotFoundError as exc:
        if exc.name != "config":
            raise
        received = None
    else:
        received = getattr(config, "FLOPS_ACCOUNT_RUNTIME", None)
    if received is None:
        configured = (
            (os.getenv("FLOPS_ACCOUNT_PEERS") or os.getenv("FLOPS_SQLITE_ACCOUNTS") == "1"
             or os.getenv("FLOPS_USER_REDIS_URL") or os.getenv("FLOPS_USER_REDIS_URL_FILE"))
            if service == "flops" else
            (os.getenv("FLOPS_ACCOUNT_PEER_URL") or os.getenv("FLOPS_LEGACY_ACCOUNT_REDIS_URL")
             or os.getenv("FLOPS_LEGACY_ACCOUNT_REDIS_URL_FILE"))
        )
        source = Path(os.getenv("FLOPS_SQLITE_PATH", "/home/ubuntu/database/flops.sqlite"))
        if not configured and source.is_file():
            with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)) as sql:
                if sql.execute("SELECT 1 FROM sqlite_schema WHERE name = 'user_mutation_schema'").fetchone():
                    raise RuntimeError("Migrated accounts require the local account runtime")
        return False
    try:
        if service == "flops":
            keys = {"FLOPS_ACCOUNT_PEERS"}
        else:
            keys = {
                "FLOPS_ACCOUNT_PEER_URL", "FLOPS_ACCOUNT_PEER_SECRET",
                "FLOPS_ACCOUNT_READER_REDIS_URL", "FLOPS_ACCOUNT_SESSION_REDIS_URL",
                service.upper() + "_BUSINESS_REDIS_URL",
            }
            if service == "gitdoc":
                keys.add("GITDOC_ACCOUNT_CLEANUP_SECRET")
        if not isinstance(received, dict) or set(received) != keys:
            raise ValueError
        received = dict(received)
        if service == "flops" and isinstance(received["FLOPS_ACCOUNT_PEERS"], dict):
            received["FLOPS_ACCOUNT_PEERS"] = json.dumps(received["FLOPS_ACCOUNT_PEERS"])
        if any(not isinstance(v, str) or not v for v in received.values()):
            raise ValueError
        if os.getenv("FLOPS_LEGACY_ACCOUNT_REDIS_URL") or os.getenv("FLOPS_LEGACY_ACCOUNT_REDIS_URL_FILE"):
            raise ValueError
        env = {**received, "FLOPS_ORDINARY_ACCOUNT_REDIS": "1"}
        if service == "flops":
            env["FLOPS_SQLITE_ACCOUNTS"] = "1"
            if os.getenv("FLOPS_USER_REDIS_URL") or os.getenv("FLOPS_USER_REDIS_URL_FILE"):
                raise ValueError
        if any(key in os.environ and os.environ[key] != value for key, value in env.items()):
            raise ValueError
    except (KeyError, OSError, TypeError, UnicodeError, ValueError):
        raise RuntimeError("Invalid or conflicting local account runtime") from None
    os.environ.update(env)
    return True
