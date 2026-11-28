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
