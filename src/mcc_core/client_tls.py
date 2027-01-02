"""TLS client contexts that are read from disk once, not once per request.

``httpx.AsyncClient()`` builds a new TLS context each time, and that parses the
whole root-certificate bundle (several milliseconds of CPU on the event loop),
even for an ``http://`` address. The governed upstreams open a client per
execution on purpose: a fresh connection can never be a stale one that fails
after the request was sent. They keep doing that and share only the context.

Certificate and host-name checks are those of the library's own context. A
context is reused only while the files it was read from are unchanged, so
replaced root certificates take effect on the next request, as before.
"""
from __future__ import annotations

import os
import ssl
import threading
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

_lock = threading.Lock()
_contexts: Dict[Any, Tuple[Any, ssl.SSLContext]] = {}


def _stamp(path: Optional[str]) -> Any:
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return (path, None)
    return (path, st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def cached_context(key: Any, paths: Iterable[Optional[str]],
                   build: Callable[[], ssl.SSLContext]) -> ssl.SSLContext:
    """``build()``, or its earlier result while every file in ``paths`` is
    unchanged. A failing ``build`` raises and leaves nothing behind."""
    # Taken before the files are read: a change during the read shows next time.
    stamp = tuple(_stamp(p) for p in paths)
    with _lock:
        held = _contexts.get(key)
        if held is not None and held[0] == stamp:
            return held[1]
        _contexts.pop(key, None)
        context = build()
        _contexts[key] = (stamp, context)
        return context


def httpx_client_context() -> ssl.SSLContext:
    """What ``httpx.AsyncClient()`` would build for itself, shared."""
    import certifi
    import httpx

    ca_file = os.environ.get("SSL_CERT_FILE") or None
    ca_dir = None if ca_file else os.environ.get("SSL_CERT_DIR") or None
    if not ca_file and not ca_dir:
        ca_file = certifi.where()
    return cached_context("httpx", (ca_file, ca_dir), httpx.create_ssl_context)


os.register_at_fork(after_in_child=lambda: globals().__setitem__("_lock", threading.Lock()))
