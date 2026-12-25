"""A safe TLS context for every outbound HTTPS client.

httpx2 verifies against the operating system's trust store through
``truststore`` by default. truststore reconfigures its underlying OpenSSL
context on every handshake, and the audit opens many probe connections at
once, each wrapped on a worker thread by anyio. Unserialized, that corrupts
OpenSSL's heap on Linux and can skip certificate checks on macOS and Windows.

This module keeps the trust behavior and removes the race:

- Linux: truststore's backend is OpenSSL's own verification against the
  default paths (plus a few known bundle locations), so a stdlib context
  built once is the same trust store without the per-handshake reload. It
  is a bare ``SSLContext(PROTOCOL_TLS_CLIENT)`` like truststore's, not
  ``create_default_context()``, which on Python 3.13+ also turns on
  ``VERIFY_X509_STRICT`` and ``VERIFY_X509_PARTIAL_CHAIN`` and would reject
  chains truststore accepts. A plain ``ssl.SSLContext`` also keeps anyio off
  worker threads.
- Emscripten (Pyodide): the lockfile swaps in httpx2's browser fetch
  backend, with no truststore, anyio, or working ``ssl``; httpx2's default
  ``verify=True`` is returned untouched.
- macOS and Windows: truststore verifies through the native APIs, which a
  stdlib context cannot do, so it stays. truststore 0.10.5, the lowest
  version allowed, serializes ``wrap_bio`` and the handshake itself;
  ``set_alpn_protocols``, which the HTTP stack calls per connection, is
  serialized here (see ``_serialized_truststore_context``).
- ``SSL_CERT_FILE`` / ``SSL_CERT_DIR`` keep the precedence httpx2 gives them,
  and like httpx2 they are consulted only when ``trust_env`` is on.

Every outbound client in the engine is built by :func:`async_client`, which
gives it a context of its own for the target *and* one for an HTTPS proxy
taken from the environment: httpx2 builds environment proxies with no context of their
own, and httpcore2 then falls back to a fresh truststore context for the
TLS connection to the proxy. A test walks the package tree to enforce that
nothing constructs ``httpx2.AsyncClient`` directly.
"""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import threading
from typing import TYPE_CHECKING, Any
from urllib.request import getproxies

import httpx2

from .pacing import mark_retry, paced_send
from .throttling import THROTTLED_STATUSES

if TYPE_CHECKING:
    from collections.abc import Callable

# The bundle locations truststore's OpenSSL backend falls back to when the
# compiled-in default paths hold no certificates (truststore/_openssl.py).
CA_BUNDLE_CANDIDATES: tuple[str, ...] = (
    "/etc/ssl/cert.pem",  # Alpine, Arch, Fedora 34-42, OpenWRT, RHEL 9-10, BSD
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  # Fedora 43+, RHEL 11+
    "/etc/pki/tls/cert.pem",  # Fedora <= 34, RHEL <= 9, CentOS <= 9
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu (ca-certificates)
    "/etc/ssl/ca-bundle.pem",  # SUSE
)

_HASHED_CERT_FILENAME = re.compile(r"^[0-9a-fA-F]{8}\.[0-9]$")

NATIVE_TRUST_PLATFORMS: frozenset[str] = frozenset({"darwin", "win32"})
"""Platforms where truststore verifies through an OS API rather than OpenSSL."""


def _capath_holds_certs(capath: str) -> bool:
    directory = Path(capath)
    if not directory.is_dir():
        return False
    return any(_HASHED_CERT_FILENAME.match(entry.name) for entry in directory.iterdir())


def _openssl_default_context(trust_env: bool) -> ssl.SSLContext:
    """Build a stdlib context trusting what truststore's OpenSSL backend would trust.

    Same construction as truststore: a bare client context (``CERT_REQUIRED``
    and hostname checking are its defaults) with the default paths loaded
    once. ``create_default_context()`` is deliberately not used; its extra
    verification flags would change which server chains pass.

    With ``trust_env`` off, OpenSSL's *compiled-in* locations are loaded by
    name: both ``get_default_verify_paths().cafile``/``capath`` and
    ``set_default_verify_paths()`` honor ``SSL_CERT_FILE``/``SSL_CERT_DIR``,
    which is exactly what that flag promises to ignore.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    defaults = ssl.get_default_verify_paths()
    if trust_env:
        if defaults.cafile or (defaults.capath and _capath_holds_certs(defaults.capath)):
            context.set_default_verify_paths()
            return context
    else:
        cafile = (
            defaults.openssl_cafile if defaults.openssl_cafile and Path(defaults.openssl_cafile).is_file() else None
        )
        capath = (
            defaults.openssl_capath
            if defaults.openssl_capath and _capath_holds_certs(defaults.openssl_capath)
            else None
        )
        if cafile or capath:
            context.load_verify_locations(cafile=cafile, capath=capath)
            return context
    for candidate in CA_BUNDLE_CANDIDATES:
        if Path(candidate).is_file():
            context.load_verify_locations(cafile=candidate)
            break
    return context


def _serialized_truststore_context() -> ssl.SSLContext:
    """Build truststore's native-API context with ``set_alpn_protocols`` serialized too.

    httpcore2 calls it before every TLS start, on the one context whose
    ``wrap_bio`` anyio runs on worker threads. truststore locks ``wrap_bio``
    and ``do_handshake`` against each other but not this call.
    """
    import truststore

    class SerializedTruststoreContext(truststore.SSLContext):
        def __init__(self, protocol: int) -> None:
            super().__init__(protocol)
            self._context_lock = threading.Lock()

        def wrap_bio(self, *args: Any, **kwargs: Any) -> ssl.SSLObject:
            with self._context_lock:
                return super().wrap_bio(*args, **kwargs)

        def set_alpn_protocols(self, alpn_protocols: Any) -> None:
            with self._context_lock:
                super().set_alpn_protocols(alpn_protocols)

    return SerializedTruststoreContext(ssl.PROTOCOL_TLS_CLIENT)


def client_ssl_context(trust_env: bool = True) -> ssl.SSLContext | bool:
    """Build the TLS context for one client: configured once, never reconfigured after.

    A context per client is httpx2's own lifetime for trust material, so a
    rotated bundle reaches the next client rather than a process restart.
    What makes it safe under concurrent handshakes is that nothing reloads
    or reconfigures it once built (Linux) or that every touch is serialized
    (native platforms), not sharing; two clients never share one.

    ``trust_env`` mirrors httpx2's: only when it is on do ``SSL_CERT_FILE``
    and ``SSL_CERT_DIR`` select the bundle. ``True`` on Emscripten, where
    httpx2 runs on the browser's fetch and its own default is the only
    working option.
    """
    if sys.platform == "emscripten":
        return True
    if trust_env:
        cafile = os.environ.get("SSL_CERT_FILE")
        if cafile:
            return ssl.create_default_context(cafile=cafile)
        capath = os.environ.get("SSL_CERT_DIR")
        if capath:
            return ssl.create_default_context(capath=capath)
    if sys.platform in NATIVE_TRUST_PLATFORMS:
        return _serialized_truststore_context()
    return _openssl_default_context(bool(trust_env))


_TRANSPORT_OPTIONS = ("limits", "http1", "http2")
"""Client options httpx2 forwards to the transports it builds for environment proxies."""


def _environment_proxies() -> dict[str, str | None]:
    """Map httpx2 mount patterns to the environment's proxy URLs, or to None where ``NO_PROXY`` excludes a host.

    Follows httpx2's own reading of the variables, which it does not export.
    """
    settings = getproxies()
    excluded = [entry for part in settings.get("no", "").split(",") if (entry := part.strip())]
    if "*" in excluded:
        return {}
    proxies: dict[str, str | None] = {}
    for scheme in ("http", "https", "all"):
        if url := settings.get(scheme):
            proxies[f"{scheme}://"] = url if "://" in url else f"http://{url}"
    for entry in excluded:
        if (pattern := _no_proxy_pattern(entry)) is not None:
            proxies[pattern] = None
    return {pattern: url for pattern, url in proxies.items() if _is_mount_pattern(pattern)}


def _no_proxy_pattern(entry: str) -> str | None:
    """Turn one ``NO_PROXY`` entry into a mount pattern; None when it names no host.

    A bare domain also covers its subdomains; a leading ``.`` or ``*.`` covers only them.
    """
    if "://" in entry:
        return entry
    address, slash, prefix = entry.partition("/")
    try:
        version = ipaddress.ip_address(address).version
    except ValueError:
        version = None
    if version == 6:
        # A zone identifier's "%" is written "%25" inside a URL.
        return f"all://[{address.replace('%', '%25')}]{slash}{prefix}"
    if version == 4 or entry.lower() == "localhost" or entry.startswith("["):
        return f"all://{entry}"
    if slash:
        return None
    return f"all://{entry}" if entry.startswith("*.") else f"all://*{entry}"


def _is_mount_pattern(pattern: str) -> bool:
    """Ask httpx2 whether it accepts *pattern*, since one it rejects would fail the whole client."""
    unused = httpx2.MockTransport(lambda _request: httpx2.Response(200))
    try:
        httpx2.AsyncClient(transport=unused, mounts={pattern: None}, trust_env=False)
    except (httpx2.InvalidURL, ValueError):
        return False
    return True


def _environment_proxy_mounts(
    context: ssl.SSLContext, make_proxy_context: Callable[[], ssl.SSLContext], client_kwargs: dict[str, Any]
) -> dict[str, Any]:
    """Mirror httpx2's environment proxy map, giving an HTTPS proxy a context of ours.

    ``None`` keeps httpx2's meaning: the pattern (a ``NO_PROXY`` entry) uses
    the client's own transport. ``context`` verifies the target; the hop to
    an HTTPS proxy gets one separate context per client, built on first
    need, because httpcore2 negotiates that hop as HTTP/1.1 regardless of
    the client's policy and writes the ALPN list onto whichever context it
    uses. A proxy reached over plain HTTP gets no context, which httpcore2
    requires for that scheme. The transport-level options the client was
    given travel along, as httpx2 would forward them.
    """
    transport_options = {name: client_kwargs[name] for name in _TRANSPORT_OPTIONS if name in client_kwargs}
    proxy_context: ssl.SSLContext | None = None
    mounts: dict[str, Any] = {}
    for pattern, url in _environment_proxies().items():
        if url is None:
            mounts[pattern] = None
            continue
        hop_context = None
        if httpx2.URL(url).scheme == "https":
            proxy_context = proxy_context or make_proxy_context()
            hop_context = proxy_context
        mounts[pattern] = httpx2.AsyncHTTPTransport(
            verify=context, proxy=httpx2.Proxy(url=url, ssl_context=hop_context), **transport_options
        )
    return mounts


class _PacedAsyncClient(httpx2.AsyncClient):
    """An ``AsyncClient`` whose requests wait out a server's rate limit when the audit paces them."""

    async def send(
        self,
        request: httpx2.Request,
        *,
        stream: bool = False,
        auth: Any = httpx2.USE_CLIENT_DEFAULT,
        follow_redirects: Any = httpx2.USE_CLIENT_DEFAULT,
    ) -> httpx2.Response:
        """Send *request*, retrying a throttled answer through the current pacer.

        Every attempt is streamed, so a throttled answer is judged on its status before any of its body is read.
        """
        parent_send = super().send
        sent = False

        async def once() -> httpx2.Response:
            nonlocal sent
            if sent:
                mark_retry(request)
            sent = True
            return await parent_send(request, stream=True, auth=auth, follow_redirects=follow_redirects)

        async def close(response: httpx2.Response) -> None:
            await response.aclose()

        response = await paced_send(once, close, retry=not _calls_a_tool(request))
        if response.status_code not in THROTTLED_STATUSES:
            if not stream:
                try:
                    await response.aread()
                except BaseException:
                    await response.aclose()
                    raise
            return response
        # A throttled answer reports its status alone; reading a stalled body would hold the call past its deadline.
        await response.aclose()
        headers = [(name, value) for name, value in response.headers.multi_items() if name not in _BODY_HEADERS]
        return httpx2.Response(response.status_code, headers=headers, request=request)


_BODY_HEADERS = frozenset({"content-type", "content-length", "content-encoding", "transfer-encoding"})


def _calls_a_tool(request: httpx2.Request) -> bool:
    """Say whether *request* may carry a JSON-RPC ``tools/call``, which may have run before a throttled answer.

    A POST whose body was not read, such as a redirected one, is assumed to.
    """
    if request.method != "POST":
        return False
    try:
        body = json.loads(request.content)
    except httpx2.RequestNotRead:
        return True
    except ValueError:
        return False
    messages = body if isinstance(body, list) else [body]
    return any(isinstance(message, dict) and message.get("method") == "tools/call" for message in messages)


def async_client(**kwargs: Any) -> httpx2.AsyncClient:
    """Build an ``httpx2.AsyncClient`` with a safe TLS context, proxies included.

    Accepts the client's own keyword arguments. ``verify=True`` (the default)
    becomes a context of ours; ``verify=False`` or a caller's own context is
    passed through untouched, and then the environment proxies are httpx2's
    business too, since the proxy hop must follow the caller's policy. A
    caller-supplied ``transport`` is left entirely alone, as httpx2 ignores
    ``verify`` and environment proxies for it. An explicit ``proxy`` gets a
    context of ours for its own HTTPS hop unless it brought one; caller
    ``mounts`` are laid over the safe environment mounts, as httpx2 lays
    them over its own environment map.
    """
    if "cert" in kwargs:
        # httpx2 deprecates `cert=` in favor of a caller-built context with
        # load_cert_chain() passed as `verify`, which async_client passes
        # through untouched; there is no reason to keep a second path that
        # mutates a context we hand out.
        raise TypeError(
            "async_client() does not accept cert=; load the chain into your own context and pass it as verify="
        )
    # Build a context only where httpx2 would build its own: the default
    # `verify=True` on a client without a caller-supplied transport.
    # `verify=False`, a caller's context, or a custom transport never touch
    # it, so a bad SSL_CERT_FILE cannot fail a client that does not verify.
    if kwargs.get("verify", True) is True and kwargs.get("transport") is None:
        trust_env = bool(kwargs.get("trust_env", True))
        context = client_ssl_context(trust_env)
        kwargs["verify"] = context

        def proxy_hop_context() -> ssl.SSLContext:
            hop = client_ssl_context(trust_env)
            assert isinstance(hop, ssl.SSLContext)  # same platform branch as `context`  # noqa: S101
            return hop

        if isinstance(context, ssl.SSLContext):
            if kwargs.get("proxy") is not None:
                # An explicit proxy replaces the environment map in httpx2;
                # its own HTTPS hop still needs a context of ours.
                kwargs["proxy"] = _proxy_with_own_context(kwargs["proxy"], proxy_hop_context)
            elif trust_env:
                # httpx2 lays caller mounts *over* the environment map, so the
                # safe environment mounts go underneath, never instead.
                kwargs["mounts"] = {
                    **_environment_proxy_mounts(context, proxy_hop_context, kwargs),
                    **(kwargs.get("mounts") or {}),
                }
    return _PacedAsyncClient(**kwargs)


def _proxy_with_own_context(proxy: Any, make_context: Callable[[], ssl.SSLContext]) -> httpx2.Proxy:
    """Give an explicit HTTPS proxy without a context of its own one of ours.

    A string or URL becomes a ``Proxy``; a ``Proxy`` that already carries a
    context is the caller's policy and is returned untouched. Plain-HTTP
    and SOCKS proxies never get a context, which httpcore2 requires.
    """
    if not isinstance(proxy, httpx2.Proxy):
        proxy = httpx2.Proxy(url=proxy)
    if proxy.url.scheme != "https" or proxy.ssl_context is not None:
        return proxy
    return httpx2.Proxy(url=proxy.url, ssl_context=make_context(), auth=proxy.auth, headers=proxy.headers)
