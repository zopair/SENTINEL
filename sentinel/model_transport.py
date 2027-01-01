"""Transport rules for a model provider: HTTPS, no credential-carrying redirect, bounded reads.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The model path is the one place in this repository that sends a secret — the
operator's API key — to a host the operator configured. Three things could go
wrong with it, and each is refused here rather than left to the caller:

* **Plain HTTP to a remote host.** The key would travel in clear text. HTTPS is
  required for every host except loopback, where a local stub provider is the
  documented way to test the machinery without a network.
* **A redirect that carries the key somewhere else.** ``urllib`` rebuilds the
  redirected request with the original headers, ``Authorization`` included, so a
  provider answering ``302`` to another origin would hand it the key. A redirect
  to a different origin, or to a plain-HTTP non-loopback URL, is refused; the
  request is not retried.
* **An answer with no end.** ``response.read()`` reads until the peer stops, so a
  host that never stops, or one that answers with gigabytes, decides how much
  memory and time the harness spends. Reads here are bounded in bytes and in
  wall-clock time, and both limits are the harness's, not the provider's.

Nothing in this module retries, follows a refused redirect, or downgrades a
scheme. A refusal is reported as a refusal.
"""
from __future__ import annotations

import ipaddress
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

#: The hosts that may be reached over plain HTTP: a provider on this machine.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

#: The default ceiling on one answer. A chat completion is kilobytes; a megabyte
#: is generous, and it is the harness that decides where the read stops.
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024

#: How much is read per call. Small enough that the byte ceiling is checked often.
READ_CHUNK_BYTES = 64 * 1024

_DEFAULT_PORTS = {"http": 80, "https": 443}


class TransportRefused(RuntimeError):
    """The harness will not send this request, or will not read this answer."""


def is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_endpoint(url: str) -> urllib.parse.SplitResult:
    """Refuse anything but HTTPS, or HTTP to loopback. Returns the parsed URL."""
    parts = urllib.parse.urlsplit(url or "")
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise TransportRefused(
            f"refusing a provider URL with scheme {scheme or '(none)'!r}: only http and https "
            f"are reachable")
    host = parts.hostname
    if not host:
        raise TransportRefused(f"refusing a provider URL with no host: {url!r}")
    if scheme == "http" and not is_loopback(host):
        raise TransportRefused(
            f"refusing plain HTTP to {host!r}: an API key would travel in clear text. HTTPS is "
            f"required for any host that is not loopback")
    return parts


def _origin(parts: urllib.parse.SplitResult) -> tuple[str, str, int]:
    scheme = (parts.scheme or "").lower()
    port = parts.port or _DEFAULT_PORTS.get(scheme, 0)
    return scheme, (parts.hostname or "").lower(), int(port)


def same_origin(first: str, second: str) -> bool:
    return _origin(urllib.parse.urlsplit(first)) == _origin(urllib.parse.urlsplit(second))


class GuardedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only within the origin the request was sent to.

    ``urllib`` copies the request headers onto the redirected request, so a
    cross-origin redirect is exactly how the ``Authorization`` header would leak.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - stdlib hook
        target = urllib.parse.urljoin(getattr(req, "full_url", ""), newurl)
        check_endpoint(target)
        if not same_origin(getattr(req, "full_url", ""), target):
            raise TransportRefused(
                f"refusing a redirect from {getattr(req, 'full_url', '')!r} to {target!r}: a "
                f"different origin must not receive this request's Authorization header")
        return super().redirect_request(req, fp, code, msg, headers, target)


def build_opener() -> urllib.request.OpenerDirector:
    """An opener whose only redirect handler is the guarded one."""
    return urllib.request.build_opener(GuardedRedirectHandler)


def read_bounded(response: Any, *, max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
                 deadline: float | None = None,
                 what: str = "the provider's answer") -> bytes:
    """Read a response up to ``max_bytes`` and no later than ``deadline``."""
    declared = None
    headers = getattr(response, "headers", None)
    if headers is not None:
        try:
            declared = headers.get("Content-Length")
        except AttributeError:  # a test double with a plain dict
            declared = getattr(headers, "get", lambda _name: None)("Content-Length")
    if declared is not None:
        try:
            if int(declared) > max_bytes:
                raise TransportRefused(
                    f"{what} declares {declared} bytes, over the {max_bytes}-byte ceiling")
        except (TypeError, ValueError):
            declared = None
    chunks: list[bytes] = []
    total = 0
    while True:
        if deadline is not None and time.monotonic() > deadline:
            raise TransportRefused(f"{what} did not finish within the time limit")
        try:
            chunk = response.read(READ_CHUNK_BYTES)
        except TypeError:
            # A response object that only offers read(): by definition that reads
            # to the end of the body, so it is one chunk and the loop ends here.
            tail = response.read()
            total += len(tail or b"")
            if total > max_bytes:
                raise TransportRefused(
                    f"{what} is larger than the {max_bytes}-byte ceiling; the read was stopped")
            chunks.append(tail or b"")
            break
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise TransportRefused(
                f"{what} is larger than the {max_bytes}-byte ceiling; the read was stopped")
        chunks.append(chunk)
    return b"".join(chunks)


def fetch(request: Any, *, timeout_seconds: float,
          max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
          opener: Callable[..., Any] | None = None) -> bytes:
    """Send one request and read its answer under the harness's own limits."""
    url = getattr(request, "full_url", request)
    check_endpoint(url)
    if timeout_seconds <= 0:
        raise TransportRefused("refusing a request with no time limit")
    deadline = time.monotonic() + float(timeout_seconds)
    open_call = opener or build_opener().open
    with open_call(request, timeout=timeout_seconds) as response:
        return read_bounded(response, max_bytes=max_bytes, deadline=deadline)
