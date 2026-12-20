"""Tests for the sessionless probe layer."""

import asyncio
import json
import socket

import httpx2
import pytest

from mcpscore import probes, tls
from mcpscore.enums import MCPTransportType
from mcpscore.pacing import PacedDeadline
from mcpscore.probes import (
    ERROR_HEADER_MISMATCH,
    ERROR_INVALID_PARAMS,
    ERROR_LEGACY_RESOURCE_NOT_FOUND,
    ERROR_METHOD_NOT_FOUND,
    ERROR_UNSUPPORTED_PROTOCOL_VERSION,
    INVALID_CURSOR_PREFIX,
    INVALID_TOKEN_PREFIX,
    META_PREFIX,
    ORIGIN_PROBE_VALUE,
    PROBE_AUTH_METADATA,
    PROBE_DISCOVER,
    PROBE_GET_STREAM,
    PROBE_GET_STREAM_REMOVED,
    PROBE_HEADER_MISMATCH,
    PROBE_HOST_VALIDATION,
    PROBE_IDS,
    PROBE_INVALID_REQUEST,
    PROBE_INVALID_TOKEN,
    PROBE_LOCAL_BIND,
    PROBE_MALFORMED_JSON,
    PROBE_MALFORMED_META,
    PROBE_MISSING_METHOD_HEADER,
    PROBE_MISSING_PROTOCOL_VERSION,
    PROBE_MISSING_RESOURCE,
    PROBE_ORIGIN_VALIDATION,
    PROBE_PAGINATION_CACHE_SCOPE,
    PROBE_PROMPT_NAME_HEADER_MISMATCH,
    PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
    PROBE_PROMPTS_INVALID_CURSOR,
    PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
    PROBE_QUERY_CREDENTIAL,
    PROBE_REMOVED_METHOD,
    PROBE_RESOURCE_NAME_HEADER_MISMATCH,
    PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
    PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
    PROBE_RESOURCES_INVALID_CURSOR,
    PROBE_SESSION_DELETE,
    PROBE_SESSION_ID_ECHO,
    PROBE_STATELESS_LIST,
    PROBE_TASKS_EXTENSION,
    PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT,
    PROBE_TOOLS_INVALID_CURSOR,
    PROBE_UNAUTHENTICATED,
    PROBE_UNKNOWN_METHOD,
    PROBE_UNKNOWN_VERSION,
    UNKNOWN_METHOD_PREFIX,
    ProbeOutcome,
    ProbeResult,
    _auth_server_metadata_urls,
    _collect_catalog_identities,
    _discovery_url_refusal,
    _fetch_auth_server_metadata,
    _HttpTarget,
    _is_local_host,
    _metadata_candidates,
    _probe_auth_metadata,
    _probe_catalog_connection_independence,
    _probe_origin_validation,
    _resolve_host,
    _traverse_cache_scope_surface,
    _well_known_urls,
    not_applicable_results,
    run_all_probes,
)
from mcpscore.rules import AuditData, ErrorDataLeakRule
from mcpscore.rules.base import SKIP_REASON_INSUFFICIENT_DATA

URL = "https://server.example/mcp"


def _rpc_error(request_id, code: int, message: str, data: dict | None = None, http_status: int = 400):
    error: dict = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return httpx2.Response(
        http_status,
        json={"jsonrpc": "2.0", "id": request_id, "error": error},
    )


def _rpc_result(request_id, result: dict):
    return httpx2.Response(200, json={"jsonrpc": "2.0", "id": request_id, "result": result})


AUTH_SERVERS = ["https://auth.example"]


def _modern_envelope_response(request: httpx2.Request, body: dict) -> httpx2.Response | None:
    """Answer what the envelope alone decides: invalid JSON-RPC, SEP-2243 header mismatch, a notification."""
    if body.get("jsonrpc") != "2.0":
        return _rpc_error(None, -32600, "Invalid Request")
    method = body["method"]
    params = body.get("params", {})
    expected_name = params.get("uri") if method == "resources/read" else params.get("name")
    body_version = params.get("_meta", {}).get(f"{META_PREFIX}protocolVersion")
    if (
        request.headers.get("MCP-Protocol-Version") is None
        or (body_version is not None and request.headers.get("MCP-Protocol-Version") != body_version)
        or request.headers.get("Mcp-Method") != method
        or (method in {"resources/read", "prompts/get"} and request.headers.get("Mcp-Name") != expected_name)
    ):
        return _rpc_error(body.get("id"), ERROR_HEADER_MISMATCH, "HeaderMismatch")
    return httpx2.Response(202) if "id" not in body else None


def _modern_server_handler(request: httpx2.Request) -> httpx2.Response:
    """Simulate a server implementing the 2026-07-28 behaviors the probes check."""
    if request.method == "GET":
        # RFC 9728 path-aware well-known location for URL's /mcp path.
        if request.url.path == "/.well-known/oauth-protected-resource/mcp":
            return httpx2.Response(200, json={"resource": URL, "authorization_servers": AUTH_SERVERS})
        return httpx2.Response(405)
    if request.headers.get("Origin") == "https://mcpscore.invalid":
        return httpx2.Response(403)
    try:
        body = json.loads(request.content)
    except json.JSONDecodeError:
        return _rpc_error(None, -32700, "Parse error")
    if isinstance(body, list):
        return _rpc_error(None, -32600, "Batch requests are not supported")
    request_id = body.get("id")
    envelope = _modern_envelope_response(request, body)
    if envelope is not None:
        return envelope
    method = body["method"]
    meta = body.get("params", {}).get("_meta", {})

    # Unknown protocol version → 400 + UnsupportedProtocolVersion
    if meta.get(f"{META_PREFIX}protocolVersion") == "2099-01-01":
        return _rpc_error(
            request_id,
            ERROR_UNSUPPORTED_PROTOCOL_VERSION,
            "UnsupportedProtocolVersion",
            data={"supported": ["2026-07-28"], "requested": "2099-01-01"},
        )

    # Missing required _meta field → 400 + Invalid params
    required = (f"{META_PREFIX}protocolVersion", f"{META_PREFIX}clientInfo", f"{META_PREFIX}clientCapabilities")
    if any(key not in meta for key in required):
        return _rpc_error(request_id, ERROR_INVALID_PARAMS, "Invalid params")

    if str(body.get("params", {}).get("cursor", "")).startswith(INVALID_CURSOR_PREFIX):
        return _rpc_error(request_id, ERROR_INVALID_PARAMS, "Invalid cursor")

    if method == "server/discover":
        return _rpc_result(
            request_id,
            {
                "resultType": "complete",
                "supportedVersions": ["2025-11-25", "2026-07-28"],
                "capabilities": {"tools": {}},
                # 2026-07-28 carries serverInfo in the result's `_meta`;
                # DiscoverResult has no top-level field. Keep fixtures
                # spec-accurate — a legacy-shaped one hid a real extraction
                # bug until 2026-08-04.
                "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "modern", "version": "1.0"}},
                "ttlMs": 60000,
                "cacheScope": "public",
            },
        )
    if method == "tools/list":
        cursor = body.get("params", {}).get("cursor")
        if cursor == "modern-page-2":
            return _rpc_result(
                request_id,
                {"resultType": "complete", "tools": [], "ttlMs": 60000, "cacheScope": "public"},
            )
        return _rpc_result(
            request_id,
            {
                "resultType": "complete",
                "tools": [],
                "nextCursor": "modern-page-2",
                "ttlMs": 60000,
                "cacheScope": "public",
            },
        )
    if method == "resources/read":
        return _rpc_error(request_id, ERROR_INVALID_PARAMS, "Unknown resource", http_status=400)
    if method == "prompts/get":
        return _rpc_error(request_id, ERROR_INVALID_PARAMS, "Unknown prompt", http_status=400)
    return _rpc_error(request_id, -32601, "Method not found", http_status=404)


def _legacy_server_handler(request: httpx2.Request) -> httpx2.Response:
    """Simulate a stateful 2025-11-25 server: no session → everything is an error."""
    if request.method == "GET":
        return httpx2.Response(404)
    try:
        body = json.loads(request.content)
    except json.JSONDecodeError:
        return _rpc_error(None, -32700, "Parse error")
    if isinstance(body, list):
        return _rpc_error(None, -32600, "Batch requests are not supported")
    if body["method"] == "resources/read":
        return _rpc_error(body.get("id"), ERROR_LEGACY_RESOURCE_NOT_FOUND, "Resource not found", http_status=200)
    return httpx2.Response(
        400,
        json={"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32600, "message": "Bad Request: no session"}},
    )


def _client(handler) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


async def _run(handler) -> dict[str, ProbeResult]:
    async with _client(handler) as client, _client(handler) as fresh_client:
        return await run_all_probes(URL, client=client, fresh_client=fresh_client)


async def test_modern_server_supports_all_probed_behaviors():
    results = await _run(_modern_server_handler)

    assert set(results) == set(PROBE_IDS)
    not_applicable = {
        PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
        PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
        # Legacy-session probes: a modern-only server serves no `initialize`.
        PROBE_GET_STREAM,
        PROBE_SESSION_DELETE,
        # Serves anonymous requests, so there is no token check to probe.
        PROBE_INVALID_TOKEN,
        # The audited URL carries no credential in its query.
        PROBE_QUERY_CREDENTIAL,
        # A public host: Host routing and interface binds are judged only on loopback targets.
        PROBE_HOST_VALIDATION,
        PROBE_LOCAL_BIND,
        # The server does not advertise the Tasks extension.
        PROBE_TASKS_EXTENSION,
    }
    for probe_id in PROBE_IDS:
        expected = ProbeOutcome.NOT_APPLICABLE if probe_id in not_applicable else ProbeOutcome.SUPPORTED
        assert results[probe_id].outcome is expected, probe_id

    discover = results[PROBE_DISCOVER].details
    assert discover["supported_versions"] == ["2025-11-25", "2026-07-28"]
    assert discover["ttl_ms"] == 60000
    assert discover["cache_scope"] == "public"

    stateless = results[PROBE_STATELESS_LIST].details
    assert stateless["result_type"] == "complete"
    assert stateless["content_type"] == "application/json"

    unknown = results[PROBE_UNKNOWN_VERSION].details
    assert unknown["supported"] == ["2026-07-28"]
    assert unknown["requested"] == "2099-01-01"
    assert unknown["data_well_formed"] is True

    assert results[PROBE_MISSING_RESOURCE].details["legacy_code_emitted"] is False
    assert results[PROBE_ORIGIN_VALIDATION].details["http_status"] == 403
    assert results[PROBE_UNKNOWN_METHOD].details["error_code"] == -32601


async def test_legacy_server_is_unsupported_but_observed():
    results = await _run(_legacy_server_handler)

    for probe_id in (
        PROBE_DISCOVER,
        PROBE_STATELESS_LIST,
        PROBE_MALFORMED_META,
        PROBE_HEADER_MISMATCH,
        PROBE_MISSING_PROTOCOL_VERSION,
        PROBE_MISSING_METHOD_HEADER,
        PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
        PROBE_RESOURCE_NAME_HEADER_MISMATCH,
        PROBE_PROMPT_NAME_HEADER_MISMATCH,
        PROBE_GET_STREAM_REMOVED,
        PROBE_UNKNOWN_VERSION,
        PROBE_MISSING_RESOURCE,
        PROBE_SESSION_ID_ECHO,
        PROBE_REMOVED_METHOD,
        PROBE_UNKNOWN_METHOD,
        PROBE_TOOLS_INVALID_CURSOR,
        PROBE_RESOURCES_INVALID_CURSOR,
        PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
        PROBE_PROMPTS_INVALID_CURSOR,
    ):
        assert results[probe_id].outcome is ProbeOutcome.UNSUPPORTED, probe_id

    # Not UNSUPPORTED: this legacy server rejects the modern control AND the
    # legacy `initialize` fallback, so its Origin handling was never exercised.
    # Claiming "does not reject an invalid Origin" would assert something this
    # probe did not observe.
    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.NOT_APPLICABLE
    assert origin.details["modern_control_http_status"] == 400
    assert origin.details["control_shape"] == "legacy-initialize"
    assert origin.details["control_http_status"] == 400

    # The observation probe still succeeds against a legacy server.
    assert results[PROBE_UNAUTHENTICATED].outcome is ProbeOutcome.SUPPORTED
    assert results[PROBE_UNAUTHENTICATED].details["http_status"] == 400

    # The legacy resource-not-found code is recorded for the migration rule.
    assert results[PROBE_MISSING_RESOURCE].details["error_code"] == ERROR_LEGACY_RESOURCE_NOT_FOUND
    assert results[PROBE_MISSING_RESOURCE].details["legacy_code_emitted"] is True

    # Malformed JSON is a transport-independent JSON-RPC requirement. A legacy
    # server remains judgeable even though its valid modern control returns 400.
    malformed = results[PROBE_MALFORMED_JSON]
    assert malformed.outcome is ProbeOutcome.SUPPORTED
    assert malformed.details["control_http_status"] == 400
    assert malformed.details["error_code"] == -32700
    assert malformed.details["response_id_absent_or_null"] is True

    # No well-known metadata anywhere → UNSUPPORTED, with both locations tried.
    auth = results[PROBE_AUTH_METADATA]
    assert auth.outcome is ProbeOutcome.UNSUPPORTED
    assert len(auth.details["urls_tried"]) == 2


async def test_origin_and_unknown_method_probes_reject_noncompliant_behavior():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if request.headers.get("Origin") == "https://mcpscore.invalid":
            return httpx2.Response(307, headers={"location": "https://redirect.example/mcp"})
        if str(body.get("method", "")).startswith(UNKNOWN_METHOD_PREFIX):
            return _rpc_result(body.get("id"), {"resultType": "complete"})
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_ORIGIN_VALIDATION].outcome is ProbeOutcome.UNSUPPORTED
    # Security probes judge the target endpoint itself and never follow a
    # redirect that could carry caller context to another origin.
    assert results[PROBE_ORIGIN_VALIDATION].details["http_status"] == 307
    assert results[PROBE_UNKNOWN_METHOD].outcome is ProbeOutcome.UNSUPPORTED
    assert results[PROBE_UNKNOWN_METHOD].details["http_status"] == 200


def _stateful_legacy_handler(
    *,
    rejects_foreign_origin: bool,
    deletes: list[str],
    delete_fails: bool = False,
    unknown_method_status: int = 400,
):
    """Simulate a 2025-11-25 server: `initialize` opens a session, everything else needs one.

    ``unknown_method_status`` models servers that answer an unknown method with
    HTTP 200 carrying a JSON-RPC error instead of an HTTP error.
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "DELETE":
            deletes.append(request.headers.get("Mcp-Session-Id", ""))
            if delete_fails:
                raise httpx2.ConnectError("connection reset during DELETE")
            return httpx2.Response(200)
        if request.method != "POST":
            return httpx2.Response(405)
        body = json.loads(request.content)
        if request.headers.get("Origin") == ORIGIN_PROBE_VALUE and rejects_foreign_origin:
            return httpx2.Response(403, json={"detail": "bad origin"})
        if body.get("method") == "initialize":
            return httpx2.Response(
                200,
                headers={"Mcp-Session-Id": "sess-1"},
                json={"jsonrpc": "2.0", "id": body.get("id"), "result": {"protocolVersion": "2025-11-25"}},
            )
        if body.get("method") == "server/discover":
            return _rpc_error(
                body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=unknown_method_status
            )
        return _rpc_error(body.get("id"), -32600, "Bad Request: no session")

    return handler


async def test_origin_probe_does_not_mistake_a_200_json_rpc_error_for_an_accepted_control():
    """A legacy server answering `server/discover` with 200 + method-not-found is judged via `initialize`."""
    deletes: list[str] = []
    handler = _stateful_legacy_handler(rejects_foreign_origin=True, deletes=deletes, unknown_method_status=200)
    results = await _run(handler)

    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert origin.details["control_shape"] == "legacy-initialize"
    assert origin.details["modern_control_http_status"] == 200


async def test_origin_probe_reports_the_json_rpc_error_when_no_control_is_served():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        return _rpc_error(body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=200)

    results = await _run(handler)

    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.NOT_APPLICABLE
    assert origin.details["control_shape"] == "legacy-initialize"
    assert "JSON-RPC error -32601" in origin.details["reason"]


async def test_origin_probe_judges_a_legacy_server_through_initialize():
    deletes: list[str] = []
    async with _client(_stateful_legacy_handler(rejects_foreign_origin=True, deletes=deletes)) as client:
        origin = await _probe_origin_validation(_HttpTarget(client, URL))
    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert origin.details["control_shape"] == "legacy-initialize"
    assert origin.details["modern_control_http_status"] == 400
    assert origin.details["control_http_status"] == 200
    assert origin.details["http_status"] == 403
    # The control handshake opened a session; the probe closed it. The 403 opened none.
    assert deletes == ["sess-1"]


async def test_origin_probe_survives_a_failed_session_delete():
    """Closing the handshake session is a courtesy; its failure never changes the verdict."""
    deletes: list[str] = []
    async with _client(
        _stateful_legacy_handler(rejects_foreign_origin=True, deletes=deletes, delete_fails=True)
    ) as client:
        origin = await _probe_origin_validation(_HttpTarget(client, URL))
    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert origin.details["control_shape"] == "legacy-initialize"
    assert deletes == ["sess-1"]


async def test_origin_probe_control_ignores_a_caller_configured_origin():
    """A `--header 'Origin: …'` default must not turn the control into a spoofed request."""
    seen: list[str | None] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            seen.append(request.headers.get("Origin"))
            if request.headers.get("Origin") is not None:
                return httpx2.Response(403)
            return _rpc_result(body.get("id"), {"supportedVersions": ["2026-07-28"], "resultType": "complete"})
        return _modern_server_handler(request)

    async with (
        httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Origin": "https://caller.example"}
        ) as client,
        httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as fresh_client,
    ):
        results = await run_all_probes(URL, client=client, fresh_client=fresh_client)

    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert origin.details["control_http_status"] == 200
    # The control went out with no Origin at all; the spoofed twin carried ours.
    assert None in seen
    assert ORIGIN_PROBE_VALUE in seen


async def test_origin_probe_session_delete_carries_the_negotiated_version_and_no_origin():
    deletes: list[dict[str, str | None]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "DELETE":
            deletes.append(
                {
                    "session": request.headers.get("Mcp-Session-Id"),
                    "version": request.headers.get("MCP-Protocol-Version"),
                    "origin": request.headers.get("Origin"),
                }
            )
            return httpx2.Response(200)
        body = json.loads(request.content) if request.method == "POST" else {}
        if request.headers.get("Origin") == ORIGIN_PROBE_VALUE:
            return httpx2.Response(403)
        if body.get("method") == "initialize":
            return httpx2.Response(
                200,
                headers={"Mcp-Session-Id": "sess-9"},
                json={"jsonrpc": "2.0", "id": body.get("id"), "result": {"protocolVersion": "2025-06-18"}},
            )
        return _rpc_error(body.get("id"), -32600, "Bad Request: no session")

    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(handler), headers={"Origin": "https://caller.example"}
    ) as client:
        origin = await _probe_origin_validation(_HttpTarget(client, URL))

    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert deletes == [{"session": "sess-9", "version": "2025-06-18", "origin": None}]


async def test_origin_probe_fails_a_legacy_server_that_accepts_any_origin():
    deletes: list[str] = []
    async with _client(_stateful_legacy_handler(rejects_foreign_origin=False, deletes=deletes)) as client:
        origin = await _probe_origin_validation(_HttpTarget(client, URL))
    assert origin.outcome is ProbeOutcome.UNSUPPORTED
    assert origin.details["control_shape"] == "legacy-initialize"
    assert origin.details["http_status"] == 200
    # Both handshakes opened sessions; both were closed.
    assert deletes == ["sess-1", "sess-1"]


async def test_new_http_validation_probes_reject_noncompliant_behavior():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET" and request.url.path == "/mcp":
            return httpx2.Response(200, headers={"content-type": "text/event-stream"})
        body = json.loads(request.content) if request.method == "POST" else {}
        request_id = body.get("id")
        if request_id in {19, 20, 23}:
            return _rpc_result(request_id, {"resultType": "complete", "supportedVersions": ["2026-07-28"]})
        if request_id in {21, 22} and request.headers.get("Mcp-Name", "").endswith("-mismatch"):
            return _rpc_error(request_id, ERROR_INVALID_PARAMS, "Unknown item")
        return _modern_server_handler(request)

    results = await _run(handler)

    for probe_id in (
        PROBE_MISSING_PROTOCOL_VERSION,
        PROBE_MISSING_METHOD_HEADER,
        PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
        PROBE_RESOURCE_NAME_HEADER_MISMATCH,
        PROBE_PROMPT_NAME_HEADER_MISMATCH,
        PROBE_GET_STREAM_REMOVED,
    ):
        assert results[probe_id].outcome is ProbeOutcome.UNSUPPORTED, probe_id


async def test_missing_header_probes_remove_caller_default_headers_from_final_request():
    seen: dict[int, tuple[str | None, str | None]] = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        request_id = body.get("id")
        if request_id in {19, 20}:
            seen[request_id] = (
                request.headers.get("MCP-Protocol-Version"),
                request.headers.get("Mcp-Method"),
            )
        return _modern_server_handler(request)

    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(handler),
        headers={"MCP-Protocol-Version": "caller-default", "Mcp-Method": "caller-default"},
    ) as client:
        results = await run_all_probes(URL, client=client)

    assert seen[19] == (None, "server/discover")
    assert seen[20] == ("2026-07-28", None)
    assert results[PROBE_MISSING_PROTOCOL_VERSION].outcome is ProbeOutcome.SUPPORTED
    assert results[PROBE_MISSING_METHOD_HEADER].outcome is ProbeOutcome.SUPPORTED


async def test_named_header_probes_skip_unimplemented_optional_methods():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") in {"resources/read", "prompts/get"}:
            return _rpc_error(body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=404)
        return _modern_server_handler(request)

    results = await _run(handler)

    for probe_id in (PROBE_RESOURCE_NAME_HEADER_MISMATCH, PROBE_PROMPT_NAME_HEADER_MISMATCH):
        assert results[probe_id].outcome is ProbeOutcome.NOT_APPLICABLE
        assert results[probe_id].details["reason"] == "optional request method is not implemented"


async def test_new_http_validation_probes_skip_auth_gated_requests():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if request.method == "GET" and request.url.path == "/mcp":
            return httpx2.Response(401)
        if body.get("id") in {19, 20, 21, 22, 23}:
            return httpx2.Response(401)
        return _modern_server_handler(request)

    results = await _run(handler)

    for probe_id in (
        PROBE_MISSING_PROTOCOL_VERSION,
        PROBE_MISSING_METHOD_HEADER,
        PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
        PROBE_RESOURCE_NAME_HEADER_MISMATCH,
        PROBE_PROMPT_NAME_HEADER_MISMATCH,
        PROBE_GET_STREAM_REMOVED,
    ):
        assert results[probe_id].outcome is ProbeOutcome.NOT_APPLICABLE, probe_id
        assert "access-controlled" in results[probe_id].details["reason"]


async def test_new_http_validation_probes_do_not_follow_redirects():
    redirected_hosts: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.host == "redirect.example":
            redirected_hosts.append(request.url.host)
            return httpx2.Response(200)
        body = json.loads(request.content) if request.method == "POST" else {}
        if (request.method == "GET" and request.url.path == "/mcp") or body.get("id") in {19, 20, 21, 22, 23}:
            return httpx2.Response(307, headers={"location": "https://redirect.example/mcp"})
        return _modern_server_handler(request)

    await _run(handler)

    assert redirected_hosts == []


async def test_protocol_version_mismatch_probe_sends_contradicting_header_and_body():
    seen: list[tuple[str | None, str | None]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("id") == 23:
            seen.append(
                (
                    request.headers.get("MCP-Protocol-Version"),
                    body["params"]["_meta"][f"{META_PREFIX}protocolVersion"],
                )
            )
            # Routes on the header alone, as a dual-era server that skips the comparison would.
            return _rpc_error(23, ERROR_METHOD_NOT_FOUND, "Method not found", http_status=200)
        return _modern_server_handler(request)

    results = await _run(handler)

    assert seen == [("2025-11-25", "2026-07-28")]
    result = results[PROBE_PROTOCOL_VERSION_HEADER_MISMATCH]
    assert result.outcome is ProbeOutcome.UNSUPPORTED
    assert result.details["header_version"] == "2025-11-25"
    assert result.details["body_version"] == "2026-07-28"
    assert result.details["http_status"] == 200
    assert result.details["error_code"] == ERROR_METHOD_NOT_FOUND


@pytest.mark.parametrize("returns_page", [True, False])
async def test_invalid_cursor_probes_reject_servers_that_accept_fabricated_cursors(returns_page):
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        cursor = body.get("params", {}).get("cursor")
        if isinstance(cursor, str) and cursor.startswith(INVALID_CURSOR_PREFIX):
            result = {"resultType": "complete"}
            if returns_page:
                result.update(tools=[], resources=[], resourceTemplates=[], prompts=[])
            return _rpc_result(body.get("id"), result)
        return _modern_server_handler(request)

    results = await _run(handler)

    for probe_id in (
        PROBE_TOOLS_INVALID_CURSOR,
        PROBE_RESOURCES_INVALID_CURSOR,
        PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
        PROBE_PROMPTS_INVALID_CURSOR,
    ):
        assert results[probe_id].outcome is ProbeOutcome.UNSUPPORTED
        assert "error_code" not in results[probe_id].details
        assert results[probe_id].details["response_kind"] == ("page" if returns_page else "unexpected_response")


async def test_resource_template_cursor_probe_skips_an_unimplemented_optional_surface():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        cursor = body.get("params", {}).get("cursor")
        if body.get("method") == "resources/templates/list" and isinstance(cursor, str):
            return _rpc_error(body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=404)
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR]
    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert result.details["error_code"] == ERROR_METHOD_NOT_FOUND
    assert result.details["reason"] == "optional resource-template listing is not implemented"


@pytest.mark.parametrize(
    ("second_scope", "expected"),
    [
        ("public", ProbeOutcome.SUPPORTED),
        ("private", ProbeOutcome.UNSUPPORTED),
        (None, ProbeOutcome.UNSUPPORTED),
    ],
)
async def test_pagination_cache_scope_probe_compares_all_pages(second_scope, expected):
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            cursor = body.get("params", {}).get("cursor")
            if cursor == "page-2":
                return _rpc_result(
                    body.get("id"),
                    {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": second_scope},
                )
            if cursor is None:
                return _rpc_result(
                    body.get("id"),
                    {
                        "resultType": "complete",
                        "tools": [],
                        "nextCursor": "page-2",
                        "ttlMs": 0,
                        "cacheScope": "public",
                    },
                )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is expected
    assert result.details["surfaces"]["tools"]["cache_scopes"] == ["public", second_scope]
    assert result.details["inconsistent_surfaces"] == ([] if expected is ProbeOutcome.SUPPORTED else ["tools"])


async def test_pagination_cache_scope_probe_does_not_invent_scope_for_omitted_fields():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            cursor = body.get("params", {}).get("cursor")
            result = {"resultType": "complete", "tools": [], "ttlMs": 0}
            if cursor is None:
                result["nextCursor"] = "page-2"
            return _rpc_result(body.get("id"), result)
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.UNSUPPORTED
    assert result.details["surfaces"]["tools"]["cache_scopes"] == [None, None]
    assert result.details["inconsistent_surfaces"] == ["tools"]


async def test_pagination_cache_scope_probe_skips_single_page_catalogs():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list" and body.get("params", {}).get("cursor") is None:
            return _rpc_result(
                body.get("id"),
                {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "public"},
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert result.details["reason"] == "no declared list surface returned multiple pages"


async def test_pagination_cache_scope_probe_skips_when_no_list_capability_is_declared():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {}
            return httpx2.Response(response.status_code, json=payload)
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert result.details["reason"] == "server declares no paginated list capabilities"


async def test_pagination_cache_scope_probe_handles_optional_templates_and_other_surfaces():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        method = body.get("method")
        if method == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"resources": {}, "prompts": {}}
            return httpx2.Response(response.status_code, json=payload)
        if method == "resources/templates/list":
            return _rpc_error(body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=404)
        if method == "resources/list":
            return _rpc_result(
                body.get("id"),
                {"resultType": "complete", "resources": [], "ttlMs": 0, "cacheScope": "private"},
            )
        if method == "prompts/list":
            return _rpc_result(
                body.get("id"),
                {"resultType": "complete", "prompts": [], "ttlMs": 0, "cacheScope": "private"},
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert result.details["surfaces"]["resource_templates"] == {"implemented": False}


async def test_pagination_cache_scope_probe_degrades_on_incomplete_traversal():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            return _rpc_result(
                body.get("id"),
                {
                    "resultType": "complete",
                    "tools": [],
                    "nextCursor": "same",
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.ERROR
    assert result.details["surfaces"]["tools"]["complete"] is False
    assert result.details["reason"] == "at least one declared list traversal did not complete"


async def test_pagination_cache_scope_probe_rejects_non_string_next_cursor():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            return _rpc_result(
                body.get("id"),
                {
                    "resultType": "complete",
                    "tools": [],
                    "nextCursor": 7,
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.ERROR
    assert result.details["surfaces"]["tools"]["complete"] is False


async def test_pagination_cache_scope_probe_enforces_page_bound(monkeypatch):
    from mcpscore import probes as probes_module

    monkeypatch.setattr(probes_module, "PAGINATION_PROBE_MAX_PAGES", 1)

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            return _rpc_result(
                body.get("id"),
                {
                    "resultType": "complete",
                    "tools": [],
                    "nextCursor": "more",
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.ERROR
    assert result.details["surfaces"]["tools"]["pages"] == 1


async def test_pagination_cache_scope_probe_degrades_on_later_page_error():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            response = _modern_server_handler(request)
            payload = response.json()
            payload["result"]["capabilities"] = {"tools": {}}
            return httpx2.Response(response.status_code, json=payload)
        if body.get("method") == "tools/list":
            if body.get("params", {}).get("cursor") == "later":
                return _rpc_error(body.get("id"), -32603, "Internal error", http_status=500)
            return _rpc_result(
                body.get("id"),
                {
                    "resultType": "complete",
                    "tools": [],
                    "nextCursor": "later",
                    "ttlMs": 0,
                    "cacheScope": "private",
                },
            )
        return _modern_server_handler(request)

    result = (await _run(handler))[PROBE_PAGINATION_CACHE_SCOPE]

    assert result.outcome is ProbeOutcome.ERROR
    assert result.details["surfaces"]["tools"]["error_code"] == -32603


async def test_cache_scope_surface_respects_expired_total_deadline():
    with pytest.raises(TimeoutError):
        await _traverse_cache_scope_surface(
            object(),  # type: ignore[arg-type] — deadline expires before target use
            target_version="2026-07-28",
            method="tools/list",
            item_key="tools",
            deadline=PacedDeadline(0),
            request_id_base=1,
        )


async def test_malformed_json_probe_rejects_non_json_rpc_server_error():
    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(500)
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_MALFORMED_JSON].outcome is ProbeOutcome.UNSUPPORTED
    assert results[PROBE_MALFORMED_JSON].details["http_status"] == 500


async def test_malformed_json_probe_skips_when_control_is_auth_blocked():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return httpx2.Response(403)
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert "access-controlled" in result.details["reason"]
    assert result.details["control_http_status"] == 403


async def test_malformed_json_probe_rejects_canned_parse_error_control():
    """The malformed response means nothing unless valid JSON was parsed."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return _rpc_error(None, -32700, "Parse error")
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert result.details["control_http_status"] == 400
    assert "correlated JSON-RPC response" in result.details["reason"]


async def test_malformed_json_probe_accepts_correlated_auth_status_control():
    """A correlated 401 proves parsing even though authorization was denied."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            body = json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return _rpc_error(None, -32700, "Parse error")
        return _rpc_error(body.get("id"), -32600, "Authorization required", http_status=401)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.SUPPORTED
    assert result.details["control_http_status"] == 401


async def test_malformed_json_probe_requires_complete_error_object():
    responses = (
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700}},
        {
            "jsonrpc": "2.0",
            "id": None,
            "result": {},
            "error": {"code": -32700, "message": "Parse error"},
        },
    )

    for malformed_response in responses:

        def handler(
            request: httpx2.Request,
            response_body: dict = malformed_response,
        ) -> httpx2.Response:
            try:
                json.loads(request.content) if request.method == "POST" else {}
            except json.JSONDecodeError:
                return httpx2.Response(400, json=response_body)
            return _modern_server_handler(request)

        results = await _run(handler)
        assert results[PROBE_MALFORMED_JSON].outcome is ProbeOutcome.UNSUPPORTED


async def test_malformed_json_auth_status_is_judged_when_control_succeeds():
    """An invalid-only 401/403 is not evidence that the endpoint is auth-gated."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(401)
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.UNSUPPORTED
    assert result.details["control_http_status"] == 200


async def test_malformed_json_probe_rejects_unrelated_client_error():
    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(422)
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_MALFORMED_JSON].outcome is ProbeOutcome.UNSUPPORTED


@pytest.mark.parametrize("status", [408, 429, 503])
async def test_no_probe_judges_a_throttled_server(status):
    """A limiter that answers plain text before the MCP handler leaves every probe unjudged."""
    results = await _run(lambda _request: httpx2.Response(status, text="Too Many Requests"))

    judged = {
        probe_id: result.outcome
        for probe_id, result in results.items()
        if result.outcome in (ProbeOutcome.SUPPORTED, ProbeOutcome.UNSUPPORTED)
    }
    assert judged == {}
    assert results[PROBE_TOOLS_INVALID_CURSOR].details == {
        "reason": f"HTTP {status}: the server was throttling or unavailable",
        "http_status": status,
    }


@pytest.mark.parametrize("control_status", [200, 429])
async def test_a_throttled_page_is_not_scanned_for_leaks(control_status):
    """The leak rule judges any captured body, whatever the probe outcome, so a limiter's page must not be kept."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            try:
                json.loads(request.content)
            except json.JSONDecodeError:
                return httpx2.Response(429, text="Too Many Requests")
            if control_status != 200:
                return httpx2.Response(control_status, text="Too Many Requests")
        return _modern_server_handler(request)

    results = await _run(handler)
    audit_data = AuditData(transport_type=MCPTransportType.STREAMABLE_HTTP, probes=results)

    assert ErrorDataLeakRule().skip_reason(audit_data) == SKIP_REASON_INSUFFICIENT_DATA


async def test_a_throttled_answer_does_not_fail_a_probe_expecting_an_answer():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            cursor = json.loads(request.content).get("params", {}).get("cursor")
            if isinstance(cursor, str) and cursor.startswith(INVALID_CURSOR_PREFIX):
                return httpx2.Response(429, text="Too Many Requests")
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.ERROR
    assert results[PROBE_DISCOVER].outcome is ProbeOutcome.SUPPORTED


async def test_a_throttled_answer_does_not_pass_a_probe_expecting_a_rejection():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            body = json.loads(request.content)
            if isinstance(body, dict) and not isinstance(body.get("method"), str):
                return httpx2.Response(429, text="Too Many Requests")
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_INVALID_REQUEST].outcome is ProbeOutcome.ERROR


async def test_a_server_error_on_bad_input_is_still_judged():
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            cursor = json.loads(request.content).get("params", {}).get("cursor")
            if isinstance(cursor, str) and cursor.startswith(INVALID_CURSOR_PREFIX):
                return httpx2.Response(500, text="Internal Server Error")
        return _modern_server_handler(request)

    results = await _run(handler)

    assert results[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.UNSUPPORTED


async def test_malformed_json_probe_accepts_normative_error_at_any_http_status():
    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return _rpc_error(None, -32700, "Parse error", http_status=200)
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.SUPPORTED
    assert result.details["http_status"] == 200
    assert result.details["error_code"] == -32700
    assert result.details["response_id_absent_or_null"] is True


async def test_malformed_json_probe_requires_null_id():
    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return _rpc_error(13, -32700, "Parse error")
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.UNSUPPORTED
    assert result.details["response_id_absent_or_null"] is False


async def test_malformed_json_probe_accepts_a_missing_id():
    """A correct -32700 with the id field OMITTED is accepted as null-equivalent.

    The id is unknowable on a parse error, and the registry has real conforming
    servers that omit it (calibration 2026-08-22).
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            # No "id" key at all — not even null.
            return httpx2.Response(400, json={"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}})
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.SUPPORTED
    assert result.details["response_id_absent_or_null"] is True


async def test_malformed_json_probe_bounds_an_oversized_body():
    """A hostile server returning a huge error body cannot exhaust memory.

    The probe streams and stops reading at the 16 KB cap; the captured leak
    body is bounded, and a leak near the start is still detected.
    """
    huge = "/home/user/secret.py leaked here " + ("A" * 5_000_000)

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(400, content=huge, headers={"content-type": "text/plain"})
        return _modern_server_handler(request)

    async with _client(handler) as client:
        response, text, reason = await _HttpTarget(client, URL).post_raw(
            b'{"jsonrpc":"2.0","id":13,', {"Content-Type": "application/json"}
        )

    assert text is not None
    assert len(text) <= 16_384  # bounded, not the 5 MB the server sent
    assert "/home/user/secret.py" in text  # leak near the start survives the cap
    assert response.status_code == 400
    assert reason == "truncated"


async def test_malformed_json_probe_requests_identity_encoding():
    """The probe asks the server not to compress, so aiter_raw is plaintext."""
    seen = {}

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            seen["accept_encoding"] = request.headers.get("accept-encoding")
            return httpx2.Response(400, json={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "x"}})
        return _modern_server_handler(request)

    await _run(handler)
    assert seen["accept_encoding"] == "identity"


async def test_malformed_json_probe_does_not_decode_a_content_encoded_body():
    """A server that compresses despite the identity request is not decoded.

    aiter_bytes would inflate a gzip/brotli bomb before any cap; we read raw
    bytes and, on a Content-Encoding we did not ask for, report the body
    unobservable rather than decompress it.
    """
    import gzip

    bomb = gzip.compress(b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700}}' + b"A" * 1000)

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(400, content=bomb, headers={"content-encoding": "gzip"})
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert "content-encoded" in result.details["reason"]
    # No decoded body is offered to the leak scanner.
    assert result.payload == {"error_body": None}


async def test_malformed_json_probe_does_not_fail_a_truncated_valid_response():
    """A valid -32700 padded beyond the 16 KB cap must not be scored UNSUPPORTED.

    The prefix is unparsable (JSON cut mid-object), but the untruncated body
    was valid — so the verdict is unobservable, not a protocol failure.
    """
    # A real -32700 envelope with a huge message, so the prefix is cut mid-string.
    padded = '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"' + ("x" * 5_000_000) + '"}}'

    def handler(request: httpx2.Request) -> httpx2.Response:
        try:
            json.loads(request.content) if request.method == "POST" else {}
        except json.JSONDecodeError:
            return httpx2.Response(400, content=padded, headers={"content-type": "application/json"})
        return _modern_server_handler(request)

    results = await _run(handler)

    result = results[PROBE_MALFORMED_JSON]
    assert result.outcome is ProbeOutcome.NOT_APPLICABLE
    assert "scan cap" in result.details["reason"]


async def test_origin_probe_cannot_judge_an_access_controlled_server():
    """A 403 to everything is not Origin validation.

    Regression: judged on a single response, every server that refuses
    unauthenticated callers passed a CRITICAL DNS-rebinding check it had never
    demonstrated. Verified against three live registry servers whose control
    request — same body, no foreign Origin — also answered 403.
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            return httpx2.Response(403, json={"detail": "forbidden"})
        return _modern_server_handler(request)

    results = await _run(handler)

    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.NOT_APPLICABLE
    assert origin.details["control_http_status"] == 403
    assert "access-controlled" in origin.details["reason"]


async def test_origin_probe_passes_only_when_the_control_is_accepted():
    """403 for the foreign Origin *and* success without it is the real signal."""
    seen: list[str | None] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if body.get("method") == "server/discover":
            origin = request.headers.get("Origin")
            seen.append(origin)
            if origin == "https://mcpscore.invalid":
                return httpx2.Response(403, json={"detail": "bad origin"})
            return _rpc_result(
                body.get("id"),
                {
                    "supportedVersions": ["2025-11-25", "2026-07-28"],
                    "ttlMs": 0,
                    "cacheScope": "private",
                    "resultType": "complete",
                },
            )
        return _modern_server_handler(request)

    results = await _run(handler)

    origin = results[PROBE_ORIGIN_VALIDATION]
    assert origin.outcome is ProbeOutcome.SUPPORTED
    assert origin.details["control_http_status"] == 200
    # Other probes also call server/discover, so `seen` holds more than this probe's
    # two requests. Pin what matters: the spoofed Origin was sent exactly once,
    # and the request immediately before it carried none — that ordering is the
    # control. Compared by equality, not substring, so it cannot pass on a URL
    # that merely contains the probe value.
    assert seen.count(ORIGIN_PROBE_VALUE) == 1
    spoofed_at = seen.index(ORIGIN_PROBE_VALUE)
    assert spoofed_at > 0
    assert seen[spoofed_at - 1] is None


async def test_unknown_method_probe_uses_a_fresh_method_name_each_run():
    """A fixed name could be pre-implemented and would pass without the behavior."""
    seen: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        method = str(body.get("method", ""))
        if method.startswith(UNKNOWN_METHOD_PREFIX):
            seen.append(method)
            return _rpc_error(body.get("id"), ERROR_METHOD_NOT_FOUND, "Method not found", http_status=404)
        return _modern_server_handler(request)

    first = await _run(handler)
    second = await _run(handler)

    assert first[PROBE_UNKNOWN_METHOD].outcome is ProbeOutcome.SUPPORTED
    assert second[PROBE_UNKNOWN_METHOD].outcome is ProbeOutcome.SUPPORTED
    assert len(seen) == 2
    assert seen[0] != seen[1]
    assert all(m.startswith(UNKNOWN_METHOD_PREFIX) for m in seen)


async def test_unknown_method_probe_cannot_judge_an_auth_gated_server():
    """401 says nothing about method dispatch — auth-gated servers are healthy.

    Regression: 9 of 200 sampled registry servers answered 401 here and were
    marked non-compliant on evidence about their auth posture, not their
    transport.
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content) if request.method == "POST" else {}
        if str(body.get("method", "")).startswith(UNKNOWN_METHOD_PREFIX):
            return httpx2.Response(401, json={"error": "invalid_token"})
        return _modern_server_handler(request)

    results = await _run(handler)

    unknown = results[PROBE_UNKNOWN_METHOD]
    assert unknown.outcome is ProbeOutcome.NOT_APPLICABLE
    assert unknown.details["http_status"] == 401
    assert "access-controlled" in unknown.details["reason"]


class TestWellKnownUrls:
    def test_path_aware_form_first_then_root(self):
        assert _well_known_urls("https://server.example/mcp") == [
            "https://server.example/.well-known/oauth-protected-resource/mcp",
            "https://server.example/.well-known/oauth-protected-resource",
        ]

    def test_root_resource_has_single_location(self):
        assert _well_known_urls("https://server.example") == [
            "https://server.example/.well-known/oauth-protected-resource",
        ]

    def test_trailing_slash_is_normalized(self):
        assert _well_known_urls("https://server.example/mcp/") == [
            "https://server.example/.well-known/oauth-protected-resource/mcp",
            "https://server.example/.well-known/oauth-protected-resource",
        ]


class TestAuthMetadataProbe:
    async def test_modern_server_serves_path_aware_metadata(self):
        results = await _run(_modern_server_handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.SUPPORTED
        assert auth.details["metadata_url"].endswith("/oauth-protected-resource/mcp")
        assert auth.details["resource"] == URL
        assert auth.details["authorization_servers"] == AUTH_SERVERS
        assert auth.payload == {"resource": URL, "authorization_servers": AUTH_SERVERS}

    async def test_falls_back_to_origin_root_location(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET" and request.url.path == "/.well-known/oauth-protected-resource":
                return httpx2.Response(200, json={"resource": URL})
            if request.method == "GET":
                return httpx2.Response(404)
            return _modern_server_handler(request)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.SUPPORTED
        assert auth.details["metadata_url"] == "https://server.example/.well-known/oauth-protected-resource"
        assert auth.details["authorization_servers"] is None

    async def test_walks_to_authorization_server_metadata(self):
        """PRM → first authorization server's RFC 8414 metadata (endpoints + PKCE)."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            if request.url.host == "auth.example" and path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(
                    200,
                    json={
                        "issuer": "https://auth.example",
                        "authorization_endpoint": "https://auth.example/authorize",
                        "token_endpoint": "https://auth.example/token",
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
            return httpx2.Response(404)

        results = await _run(handler)
        d = results[PROBE_AUTH_METADATA].details
        assert d["auth_server_metadata_present"] is True
        assert d["auth_server_has_endpoints"] is True
        assert d["auth_server_pkce_s256"] is True
        assert d["auth_server_issuer"] == "https://auth.example"
        assert d["auth_server_cimd_supported"] is False
        assert d["auth_server_registration_endpoint"] is False
        assert d["auth_server_iss_parameter_supported"] is False

    @pytest.mark.parametrize(
        ("extra", "cimd", "registration"),
        [
            ({"client_id_metadata_document_supported": True}, True, False),
            ({"registration_endpoint": "https://auth.example/register"}, False, True),
            ({"client_id_metadata_document_supported": "true", "registration_endpoint": "  "}, False, False),
            ({"registration_endpoint": "not-a-url"}, False, False),
            ({"registration_endpoint": "/register"}, False, False),
            ({"registration_endpoint": "https://"}, False, False),
            ({"registration_endpoint": "http://auth.example/register"}, False, False),
            ({"registration_endpoint": "https://[bad"}, False, False),
            ({"registration_endpoint": 7}, False, False),
        ],
    )
    async def test_authorization_server_registration_paths(self, extra: dict, cimd: bool, registration: bool):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            if request.url.host == "auth.example" and path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(
                    200,
                    json={
                        "issuer": "https://auth.example",
                        "authorization_endpoint": "https://auth.example/authorize",
                        "token_endpoint": "https://auth.example/token",
                        "code_challenge_methods_supported": ["S256"],
                    }
                    | extra,
                )
            return httpx2.Response(404)

        d = (await _run(handler))[PROBE_AUTH_METADATA].details
        assert d["auth_server_cimd_supported"] is cimd
        assert d["auth_server_registration_endpoint"] is registration

    @pytest.mark.parametrize(("value", "supported"), [(True, True), (False, False), ("true", False), (1, False)])
    async def test_authorization_server_iss_parameter(self, value: object, supported: bool):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            if request.url.host == "auth.example" and path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(
                    200,
                    json={
                        "issuer": "https://auth.example",
                        "authorization_endpoint": "https://auth.example/authorize",
                        "token_endpoint": "https://auth.example/token",
                        "authorization_response_iss_parameter_supported": value,
                    },
                )
            return httpx2.Response(404)

        d = (await _run(handler))[PROBE_AUTH_METADATA].details
        assert d["auth_server_iss_parameter_supported"] is supported

    @pytest.mark.parametrize(
        ("extra", "profile", "jwt_bearer"),
        [
            (
                {
                    "authorization_grant_profiles_supported": [probes.ID_JAG_GRANT_PROFILE],
                    "grant_types_supported": ["authorization_code", probes.JWT_BEARER_GRANT_TYPE],
                },
                True,
                True,
            ),
            (
                {
                    "authorization_grant_profiles_supported": [probes.ID_JAG_GRANT_PROFILE],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                },
                True,
                False,
            ),
            ({"grant_types_supported": [probes.JWT_BEARER_GRANT_TYPE]}, False, True),
            ({}, False, False),
            (
                {
                    "authorization_grant_profiles_supported": probes.ID_JAG_GRANT_PROFILE,
                    "grant_types_supported": probes.JWT_BEARER_GRANT_TYPE,
                },
                False,
                False,
            ),
        ],
        ids=["profile-and-grant", "profile-only", "grant-only", "neither", "strings-not-arrays"],
    )
    async def test_authorization_server_id_jag(self, extra: dict, profile: bool, jwt_bearer: bool):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            if request.url.host == "auth.example" and path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(
                    200,
                    json={
                        "issuer": "https://auth.example",
                        "authorization_endpoint": "https://auth.example/authorize",
                        "token_endpoint": "https://auth.example/token",
                    }
                    | extra,
                )
            return httpx2.Response(404)

        d = (await _run(handler))[PROBE_AUTH_METADATA].details
        assert d["auth_server_id_jag_profile"] is profile
        assert d["auth_server_jwt_bearer_grant"] is jwt_bearer

    async def test_authorization_server_without_pkce(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            if request.url.host == "auth.example":
                # OIDC fallback path, no PKCE advertised.
                if path == "/.well-known/openid-configuration":
                    return httpx2.Response(
                        200,
                        json={
                            "issuer": "https://auth.example",
                            "authorization_endpoint": "https://auth.example/authorize",
                            "token_endpoint": "https://auth.example/token",
                        },
                    )
                return httpx2.Response(404)
            return httpx2.Response(404)

        results = await _run(handler)
        d = results[PROBE_AUTH_METADATA].details
        assert d["auth_server_metadata_present"] is True  # found via OIDC fallback
        assert d["auth_server_has_endpoints"] is True
        assert d["auth_server_pkce_s256"] is False
        assert d["auth_server_cimd_supported"] is False
        assert d["auth_server_registration_endpoint"] is False

    async def test_unreachable_authorization_server_preserves_resource_metadata(self):
        """An unreachable AS is a finding about the AS — it must not void the PRM.

        Regression: the RFC 8414 walk leaves the audited server's origin, so a
        ConnectError there used to propagate out of the probe and discard the
        protected-resource metadata already collected, silently skipping six
        auth rules (and shrinking max_score) for a correctly-configured server.
        """

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            if request.url.host == "auth.example":
                raise httpx2.ConnectError("name resolution failed")
            if request.url.path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(
                    200,
                    json={
                        "resource": URL,
                        "authorization_servers": ["https://auth.example"],
                        "scopes_supported": ["read"],
                    },
                )
            return httpx2.Response(404)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.SUPPORTED
        # Everything established before the failing hop survives.
        assert auth.details["resource"] == URL
        assert auth.details["metadata_url"].endswith("/oauth-protected-resource/mcp")
        assert auth.details["scopes_supported"] == ["read"]
        # The unreachable issuer is recorded as data, not as a lost observation.
        assert auth.details["auth_server_issuer"] == "https://auth.example"
        assert auth.details["auth_server_metadata_present"] is False
        assert auth.details["auth_server_metadata_error"] == "ConnectError"

    async def test_authorization_server_timeout_is_recorded_not_raised(self):
        """A merely slow authorization server degrades the same way as an absent one."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            if request.url.host == "auth.example":
                raise httpx2.ReadTimeout("too slow")
            if request.url.path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            return httpx2.Response(404)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.SUPPORTED
        assert auth.details["auth_server_metadata_present"] is False
        assert auth.details["auth_server_metadata_error"] == "ReadTimeout"

    async def test_reachable_issuer_publishing_nothing_records_no_transport_error(self):
        """A 404 from the second AS location must clear the first one's transport error.

        ``auth_server_metadata_error`` means "the issuer could not be contacted
        at all". An issuer that answers one location — even with a 404 — is
        reachable and simply publishes no usable document there; reporting a
        stale transport error would misattribute that to an unreachable host.
        """

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if request.url.host == "auth.example":
                if path == "/.well-known/oauth-authorization-server":
                    raise httpx2.ConnectError("refused")
                return httpx2.Response(404)  # reachable, just nothing published
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            return httpx2.Response(404)

        results = await _run(handler)
        d = results[PROBE_AUTH_METADATA].details
        assert d["auth_server_metadata_present"] is False
        assert "auth_server_metadata_error" not in d

    async def test_oidc_fallback_recovers_after_first_candidate_transport_error(self):
        """A transport error on the RFC 8414 URL still lets the OIDC location answer."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            path = request.url.path
            if request.url.host == "auth.example":
                if path == "/.well-known/oauth-authorization-server":
                    raise httpx2.ConnectError("refused")
                return httpx2.Response(
                    200,
                    json={
                        "issuer": "https://auth.example",
                        "authorization_endpoint": "https://auth.example/authorize",
                        "token_endpoint": "https://auth.example/token",
                        "code_challenge_methods_supported": ["S256"],
                    },
                )
            if path == "/.well-known/oauth-protected-resource/mcp":
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://auth.example"]})
            return httpx2.Response(404)

        results = await _run(handler)
        d = results[PROBE_AUTH_METADATA].details
        assert d["auth_server_metadata_present"] is True
        assert d["auth_server_pkce_s256"] is True
        # A recovered candidate leaves no stale error behind.
        assert "auth_server_metadata_error" not in d

    async def test_well_known_transport_error_falls_through_to_origin_root(self):
        """A transport error on the path-aware PRM location must not abort discovery."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            if request.url.path == "/.well-known/oauth-protected-resource/mcp":
                raise httpx2.ConnectError("refused")
            if request.url.path == "/.well-known/oauth-protected-resource":
                return httpx2.Response(200, json={"resource": URL})
            return httpx2.Response(404)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.SUPPORTED
        assert auth.details["metadata_url"] == "https://server.example/.well-known/oauth-protected-resource"

    async def test_all_well_known_locations_unreachable_stays_error(self):
        """Unreachable ≠ "publishes no metadata" — the rules must skip, not fail.

        Only the well-known fetches fail here, so the probe cannot claim the
        server lacks a PRM document; ERROR keeps the dependent rules on
        insufficient-data rather than scoring the server down for something
        that was never observed.
        """

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                raise httpx2.ConnectError("refused")
            return _modern_server_handler(request)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.ERROR
        assert auth.details["exception"] == "ConnectError"
        # An ERROR outcome is the case that most needs diagnostic context, so
        # the details established before the failure must survive it.
        assert auth.details["urls_tried"] == _well_known_urls(URL)
        assert auth.details["unreachable_locations"] == _well_known_urls(URL)

    async def test_partially_unreachable_locations_are_recorded(self):
        """A firewalled location must stay distinguishable from one that answered 404.

        The mixed case: one well-known location cannot be contacted, another
        answers but carries no metadata. The outcome is UNSUPPORTED either way,
        but silently dropping the transport error makes an unreachable location
        look identical to an absent document.
        """

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method != "GET":
                return _modern_server_handler(request)
            if request.url.path == "/.well-known/oauth-protected-resource/mcp":
                raise httpx2.ConnectError("refused")
            return httpx2.Response(404)

        results = await _run(handler)
        auth = results[PROBE_AUTH_METADATA]
        assert auth.outcome is ProbeOutcome.UNSUPPORTED
        assert auth.details["http_status"] == 404
        assert auth.details["unreachable_locations"] == [
            "https://server.example/.well-known/oauth-protected-resource/mcp"
        ]

    async def test_reachable_locations_record_no_unreachable_list(self):
        """The diagnostic key is absent entirely when every location answered."""
        results = await _run(_modern_server_handler)
        assert "unreachable_locations" not in results[PROBE_AUTH_METADATA].details

    @pytest.mark.parametrize(
        "issuer",
        [
            "https://256.256.256.256",  # invalid IPv4 literal
            "https://999.999.999.999",
            "https://::1",  # bare IPv6, unbracketed
            "http://[::1",  # unterminated bracket
        ],
    )
    async def test_unusable_issuer_url_is_a_finding_not_an_exception(self, issuer: str):
        """A syntactically plausible but unusable issuer must not void the audit.

        ``authorization_servers`` is server-controlled and only prefix-checked,
        so these values raise httpx2.InvalidURL — which does NOT derive from
        HTTPError. Letting it escape would hand a server a way to skip the six
        auth rules out of its own max_score by advertising a malformed issuer.

        Hermetic: URL parsing fails before any connection is attempted, so the
        real client here never touches the network.
        """
        details: dict[str, object] = {}
        async with httpx2.AsyncClient(follow_redirects=True) as client:
            await _fetch_auth_server_metadata(client, issuer, URL, details)
        assert details["auth_server_issuer"] == issuer
        assert details["auth_server_metadata_present"] is False
        assert details["auth_server_metadata_error"] == "InvalidURL"

    async def test_invalid_json_is_unsupported(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                return httpx2.Response(200, text="<html>not metadata</html>")
            return _modern_server_handler(request)

        results = await _run(handler)
        assert results[PROBE_AUTH_METADATA].outcome is ProbeOutcome.UNSUPPORTED

    async def test_metadata_without_resource_field_is_unsupported(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                return httpx2.Response(200, json={"authorization_servers": AUTH_SERVERS})
            return _modern_server_handler(request)

        results = await _run(handler)
        assert results[PROBE_AUTH_METADATA].outcome is ProbeOutcome.UNSUPPORTED


async def test_network_failure_yields_error_outcomes_not_exceptions():
    def handler(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused")

    results = await _run(handler)

    # These send nothing for a public URL without a credential in its query.
    unsent = {PROBE_QUERY_CREDENTIAL, PROBE_HOST_VALIDATION, PROBE_LOCAL_BIND}
    for probe_id in set(PROBE_IDS) - unsent:
        assert results[probe_id].outcome is ProbeOutcome.ERROR, probe_id
        assert results[probe_id].details["exception"] == "ConnectError"
    for probe_id in unsent:
        assert results[probe_id].outcome is ProbeOutcome.NOT_APPLICABLE, probe_id


async def test_non_mcp_endpoint_is_unsupported():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, text="<html>not an MCP server</html>")

    results = await _run(handler)

    assert results[PROBE_DISCOVER].outcome is ProbeOutcome.UNSUPPORTED
    assert results[PROBE_STATELESS_LIST].outcome is ProbeOutcome.UNSUPPORTED


async def test_sse_response_body_is_parsed():
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if body["method"] != "server/discover" or request.headers.get("Mcp-Method") != "server/discover":
            return httpx2.Response(
                400, json={"jsonrpc": "2.0", "id": body.get("id"), "error": {"code": -32600, "message": "bad"}}
            )
        message = {
            "jsonrpc": "2.0",
            "id": body["id"],
            "result": {
                "resultType": "complete",
                "supportedVersions": ["2026-07-28"],
                "ttlMs": 0,
                "cacheScope": "private",
            },
        }
        return httpx2.Response(
            200,
            headers={"content-type": "text/event-stream"},
            text=f"event: message\ndata: {json.dumps(message)}\n\n",
        )

    results = await _run(handler)

    assert results[PROBE_DISCOVER].outcome is ProbeOutcome.SUPPORTED
    assert results[PROBE_DISCOVER].details["supported_versions"] == ["2026-07-28"]
    assert results[PROBE_DISCOVER].details["cache_scope"] == "private"


async def test_unauthenticated_probe_records_challenge():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            401,
            headers={
                "WWW-Authenticate": 'Bearer resource_metadata="https://server.example/.well-known/oauth-protected-resource"'
            },
            json={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "unauthorized"}},
        )

    results = await _run(handler)

    unauth = results[PROBE_UNAUTHENTICATED]
    assert unauth.outcome is ProbeOutcome.SUPPORTED
    assert unauth.details["http_status"] == 401
    assert "resource_metadata" in unauth.details["www_authenticate"]


def test_not_applicable_results_cover_all_probes():
    results = not_applicable_results(reason="stdio transport")

    assert set(results) == set(PROBE_IDS)
    for probe_id, result in results.items():
        assert result.probe_id == probe_id
        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details == {"reason": "stdio transport"}


def test_probe_result_to_dict():
    result = ProbeResult(PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {"http_status": 200})
    assert result.to_dict() == {
        "probe_id": PROBE_DISCOVER,
        "outcome": "supported",
        "details": {"http_status": 200},
    }


async def test_auditor_records_not_applicable_without_probeable_transport(monkeypatch):
    from mcpscore.mcp_auditor import MCPAuditor

    auditor = MCPAuditor()
    auditor.audit_data.url = None

    await auditor._collect_probes()

    assert auditor.audit_data.probes is not None
    assert set(auditor.audit_data.probes) == set(PROBE_IDS)
    for result in auditor.audit_data.probes.values():
        assert result.outcome is ProbeOutcome.NOT_APPLICABLE


async def test_auditor_runs_probes_for_http_url(monkeypatch):
    from mcpscore import mcp_auditor
    from mcpscore.mcp_auditor import MCPAuditor

    seen: dict = {}

    async def fake_run_all_probes(url: str, client=None, headers=None):
        seen["url"] = url
        return {PROBE_DISCOVER: ProbeResult(PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {})}

    monkeypatch.setattr(mcp_auditor, "run_all_probes", fake_run_all_probes)
    auditor = MCPAuditor()
    auditor.audit_data.url = URL

    await auditor._collect_probes()

    assert seen["url"] == URL
    assert auditor.audit_data.probes is not None
    assert auditor.audit_data.probes[PROBE_DISCOVER].outcome is ProbeOutcome.SUPPORTED


async def test_leaky_modern_server_is_detected():
    """A server speaking the modern lifecycle but leaking legacy artifacts."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        request_id = body.get("id")
        method = body["method"]
        if method == "ping":  # removed method, still served
            return _rpc_result(request_id, {})
        if method == "tools/list":
            response = _rpc_result(
                request_id, {"resultType": "complete", "tools": [], "ttlMs": 0, "cacheScope": "public"}
            )
            response.headers["Mcp-Session-Id"] = "leaked-session"  # minted session id
            return response
        if method == "server/discover":
            return _rpc_result(
                request_id,
                {"resultType": "complete", "supportedVersions": ["2026-07-28"], "ttlMs": 0, "cacheScope": "public"},
            )
        return _rpc_error(request_id, -32601, "Method not found", http_status=404)

    results = await _run(handler)

    assert results[PROBE_DISCOVER].outcome is ProbeOutcome.SUPPORTED
    session = results[PROBE_SESSION_ID_ECHO]
    assert session.outcome is ProbeOutcome.UNSUPPORTED
    assert session.details["response_session_id"] == "leaked-session"
    removed = results[PROBE_REMOVED_METHOD]
    assert removed.outcome is ProbeOutcome.UNSUPPORTED
    assert removed.details["method_served"] is True


async def test_probe_payloads_are_captured_for_data_extraction():
    results = await _run(_modern_server_handler)

    discover_payload = results[PROBE_DISCOVER].payload
    assert discover_payload is not None
    # The extractor reads the spec location; assert the shape it consumes.
    assert discover_payload["_meta"]["io.modelcontextprotocol/serverInfo"] == {
        "name": "modern",
        "version": "1.0",
    }
    stateless_payload = results[PROBE_STATELESS_LIST].payload
    assert stateless_payload is not None
    assert stateless_payload["tools"] == []
    # Payloads never leak into report serialization.
    assert "payload" not in results[PROBE_DISCOVER].to_dict()


async def test_sse_response_without_data_line_is_unsupported():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, text="event: ping\n\n")

    results = await _run(handler)
    assert results[PROBE_DISCOVER].outcome is ProbeOutcome.UNSUPPORTED


async def test_error_without_message_field_is_handled():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(400, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32600}})

    results = await _run(handler)
    details = results[PROBE_DISCOVER].details
    assert details["error_code"] == -32600
    assert "error_message" not in details


def _unknown_version_handler(data: object) -> object:
    """Build a handler answering every request with -32022 carrying the given error data.

    ``data`` is spliced into the error verbatim; the sentinel ``_OMIT`` leaves
    the data member out entirely (a bare -32022).
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        error: dict = {"code": ERROR_UNSUPPORTED_PROTOCOL_VERSION, "message": "nope"}
        if data is not _OMIT:
            error["data"] = data
        return httpx2.Response(400, json={"jsonrpc": "2.0", "id": body.get("id"), "error": error})

    return handler


_OMIT = object()


async def test_unknown_version_error_with_non_dict_data():
    # The error code alone is not enough (schema requires data.supported +
    # data.requested); before the tightening this outcome was SUPPORTED.
    results = await _run(_unknown_version_handler("not-a-dict"))
    unknown = results[PROBE_UNKNOWN_VERSION]
    assert unknown.outcome is ProbeOutcome.UNSUPPORTED
    assert unknown.details["supported"] is None
    assert unknown.details["data_well_formed"] is False


async def test_unknown_version_error_without_data():
    results = await _run(_unknown_version_handler(_OMIT))
    unknown = results[PROBE_UNKNOWN_VERSION]
    assert unknown.outcome is ProbeOutcome.UNSUPPORTED
    assert unknown.details["data_well_formed"] is False


async def test_unknown_version_error_with_empty_supported_list():
    results = await _run(_unknown_version_handler({"supported": [], "requested": "2099-01-01"}))
    unknown = results[PROBE_UNKNOWN_VERSION]
    assert unknown.outcome is ProbeOutcome.UNSUPPORTED
    assert unknown.details["data_well_formed"] is False


async def test_unknown_version_error_without_requested_echo():
    results = await _run(_unknown_version_handler({"supported": ["2026-07-28"]}))
    unknown = results[PROBE_UNKNOWN_VERSION]
    assert unknown.outcome is ProbeOutcome.UNSUPPORTED
    assert unknown.details["supported"] == ["2026-07-28"]
    assert unknown.details["data_well_formed"] is False


async def test_run_all_probes_creates_its_own_client_when_none_given(monkeypatch):
    from mcpscore import probes as probes_module

    def make_stub(probe_id: str):
        async def stub(target: object) -> ProbeResult:
            return ProbeResult(probe_id, ProbeOutcome.SUPPORTED, {"stubbed": True})

        return stub

    monkeypatch.setattr(probes_module, "_HTTP_PROBES", {pid: make_stub(pid) for pid in PROBE_IDS})

    async def stub_connection_probes(first: object, second: object, _failures: object = None) -> dict[str, ProbeResult]:
        del first, second
        return {
            probe_id: ProbeResult(probe_id, ProbeOutcome.SUPPORTED, {"stubbed": True})
            for probe_id in (
                PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT,
                PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
                PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
            )
        }

    monkeypatch.setattr(probes_module, "_probe_catalog_connection_independence", stub_connection_probes)

    results = await run_all_probes(URL)  # no client injected -> own-client branch

    assert set(results) == set(PROBE_IDS)


async def test_one_injected_client_cannot_manufacture_connection_independence():
    async with _client(_modern_server_handler) as client:
        results = await run_all_probes(URL, client=client)

    for probe_id in (
        PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT,
        PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
        PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
    ):
        assert results[probe_id].outcome is ProbeOutcome.NOT_APPLICABLE
        assert results[probe_id].details["reason"] == "a second independent probe client was not supplied"


async def test_same_injected_client_cannot_manufacture_connection_independence():
    async with _client(_modern_server_handler) as client:
        results = await run_all_probes(URL, client=client, fresh_client=client)

    for probe_id in (
        PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT,
        PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
        PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
    ):
        assert results[probe_id].outcome is ProbeOutcome.NOT_APPLICABLE
        assert results[probe_id].details["reason"] == "a second independent probe client was not supplied"


async def test_catalog_comparison_runs_before_single_probes_can_mutate_client_cookies(monkeypatch):
    from mcpscore import probes as probes_module

    def make_single_probe(probe_id: str):
        async def single_probe(target: _HttpTarget) -> ProbeResult:
            target.client.cookies.set("probe-state", "mutated")
            return ProbeResult(probe_id, ProbeOutcome.SUPPORTED)

        return single_probe

    monkeypatch.setattr(
        probes_module,
        "_HTTP_PROBES",
        {probe_id: make_single_probe(probe_id) for probe_id in probes_module._SINGLE_TARGET_PROBE_IDS},
    )

    async def compare(first: _HttpTarget, second: _HttpTarget, _failures: object = None) -> dict[str, ProbeResult]:
        assert not first.client.cookies
        assert not second.client.cookies
        return {
            probe_id: ProbeResult(probe_id, ProbeOutcome.SUPPORTED)
            for probe_id in (
                PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT,
                PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT,
                PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT,
            )
        }

    monkeypatch.setattr(probes_module, "_probe_catalog_connection_independence", compare)
    async with _client(_modern_server_handler) as client, _client(_modern_server_handler) as fresh_client:
        results = await run_all_probes(URL, client=client, fresh_client=fresh_client)

    assert set(results) == set(PROBE_IDS)
    assert client.cookies.get("probe-state") == "mutated"
    assert not fresh_client.cookies


async def test_run_all_probes_preserves_positional_headers_parameter():
    async with _client(_modern_server_handler) as client:
        results = await run_all_probes(URL, client, {"X-Api-Key": "ignored-for-injected-client"})

    assert set(results) == set(PROBE_IDS)


class TestAnonymousProbes:
    """The unauthenticated and metadata probes must not send a caller's bearer."""

    async def test_own_client_path_keeps_all_caller_headers_off_anonymous_probes(self, monkeypatch):
        """Anonymous probes run on a client with no caller headers at all.

        --header can carry non-Authorization credentials (API keys, cookies);
        they must not reach the unauthenticated probe or the auth-discovery
        fetches — the latter can leave the server's origin entirely.
        """
        requests_log: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            requests_log.append(request)
            if request.url.path.startswith("/.well-known/"):
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://as.example"]})
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"}, json={})

        transport = httpx2.MockTransport(handler)
        real_async_client = tls._PacedAsyncClient

        def patched_client(**kwargs):
            kwargs.setdefault("transport", transport)
            return real_async_client(**kwargs)

        monkeypatch.setattr(tls, "_PacedAsyncClient", patched_client)

        await run_all_probes(URL, headers={"X-Api-Key": "sekret", "Authorization": "Bearer tok"})

        wellknown = [r for r in requests_log if r.url.path.startswith("/.well-known/")]
        assert wellknown, "auth-metadata discovery should have run"
        for request in wellknown:
            assert "X-Api-Key" not in request.headers
            assert "Authorization" not in request.headers
        # The unauthenticated probe's request reached the server with neither header.
        assert any(
            r.url.path == "/mcp" and "X-Api-Key" not in r.headers and "Authorization" not in r.headers
            for r in requests_log
        )
        # Authenticated probes still carry the caller's headers.
        assert any(r.headers.get("X-Api-Key") == "sekret" for r in requests_log)

    async def test_unauthenticated_probe_strips_authorization(self):
        from mcpscore.probes import _probe_unauthenticated

        seen_auth: dict[str, str | None] = {}

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen_auth["post"] = request.headers.get("Authorization")
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"}, json={})

        # Client carries a default bearer, as if --token was passed.
        async with httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Authorization": "Bearer secret"}
        ) as client:
            result = await _probe_unauthenticated(_HttpTarget(client, URL))

        # The probe reached the server without the bearer, so it saw the 401 challenge.
        assert seen_auth["post"] is None
        assert result.details["http_status"] == 401
        assert result.details["www_authenticate"] == "Bearer"

    async def test_unauthenticated_probe_strips_cookies(self):
        from mcpscore.probes import _probe_unauthenticated

        seen: dict[str, str | None] = {}

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen["cookie"] = request.headers.get("Cookie")
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"}, json={})

        async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), cookies={"session": "s"}) as client:
            await _probe_unauthenticated(_HttpTarget(client, URL))

        assert seen["cookie"] is None

    async def test_unauthenticated_probe_ignores_client_auth_flow(self):
        from mcpscore.probes import _probe_unauthenticated

        seen: dict[str, str | None] = {}

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen["auth"] = request.headers.get("Authorization")
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"}, json={})

        async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), auth=("user", "password")) as client:
            await _probe_unauthenticated(_HttpTarget(client, URL))

        assert seen["auth"] is None

    async def test_unauthenticated_probe_survives_oauth_error_body(self):
        """An RFC 6750 401 body must not crash the probe.

        Its ``error`` field is a string (``"invalid_token"``), not a JSON-RPC
        error object.
        """
        from mcpscore.probes import _probe_unauthenticated

        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                401,
                headers={"WWW-Authenticate": "Bearer"},
                json={"error": "invalid_token", "error_description": "Authentication required"},
            )

        async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as client:
            result = await _probe_unauthenticated(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["http_status"] == 401
        assert result.details["www_authenticate"] == "Bearer"
        # The string "error" is not a JSON-RPC error object, so no error_code.
        assert "error_code" not in result.details

    async def test_auth_metadata_probe_strips_authorization(self):
        seen_auth: dict[str, str | None] = {}

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                seen_auth["get"] = request.headers.get("Authorization")
                return httpx2.Response(200, json={"resource": URL})
            return httpx2.Response(401)

        async with httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Authorization": "Bearer secret"}
        ) as client:
            results = await run_all_probes(URL, client=client)

        assert seen_auth["get"] is None
        assert results[PROBE_AUTH_METADATA].outcome is ProbeOutcome.SUPPORTED


def _catalog_handler(
    catalogs: dict[str, list[dict]],
    *,
    malformed: str | None = None,
    capabilities: dict | None = None,
    result_type: str | None = None,
):
    """Build a modern catalog handler for one independent client."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        request_id = body["id"]
        method = body["method"]
        if method == "server/discover":
            return _rpc_result(
                request_id,
                {
                    "capabilities": capabilities
                    if capabilities is not None
                    else {"tools": {}, "resources": {}, "prompts": {}}
                },
            )
        result_keys = {
            "tools/list": "tools",
            "resources/list": "resources",
            "prompts/list": "prompts",
        }
        item_key = result_keys[method]
        if malformed == item_key:
            return _rpc_result(request_id, {})
        result: dict = {item_key: catalogs[item_key]}
        if result_type is not None:
            result["resultType"] = result_type
        return _rpc_result(request_id, result)

    return handler


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("first_type", "second_type", "complete"),
    [("complete", "complete", True), ("complete", None, False), ("incomplete", "incomplete", False)],
)
async def test_catalog_connection_probe_records_whether_every_page_was_complete(first_type, second_type, complete):
    catalogs: dict[str, list[dict]] = {"tools": [], "resources": [], "prompts": []}
    async with (
        _client(_catalog_handler(catalogs, result_type=first_type)) as first,
        _client(_catalog_handler(catalogs, result_type=second_type)) as second,
    ):
        results = await _probe_catalog_connection_independence(_HttpTarget(first, URL), _HttpTarget(second, URL))

    for result in results.values():
        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["first_count"] == result.details["second_count"] == 0
        assert result.details["results_complete"] is complete


@pytest.mark.asyncio
async def test_catalog_connection_probe_error_after_discovery_keeps_the_declarations():
    catalogs: dict[str, list[dict]] = {"tools": [], "resources": [], "prompts": []}
    handler = _catalog_handler(catalogs, malformed="prompts", capabilities={"prompts": {}})
    async with _client(handler) as first, _client(handler) as second:
        results = await _probe_catalog_connection_independence(_HttpTarget(first, URL), _HttpTarget(second, URL))

    prompts = results[PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT]
    assert prompts.outcome is ProbeOutcome.ERROR
    assert prompts.details["first_declares_capability"] is prompts.details["second_declares_capability"] is True


@pytest.mark.asyncio
async def test_catalog_connection_probe_compares_identity_sets_without_order():
    first_catalogs = {
        "tools": [{"name": "search"}, {"name": "read"}],
        "resources": [{"uri": "file:///a"}, {"uri": "file:///b"}],
        "prompts": [{"name": "review"}, {"name": "summarize"}],
    }
    second_catalogs = {key: list(reversed(items)) for key, items in first_catalogs.items()}

    async with (
        _client(_catalog_handler(first_catalogs)) as first,
        _client(_catalog_handler(second_catalogs)) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    assert all(result.outcome is ProbeOutcome.SUPPORTED for result in results.values())
    assert results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT].details["first_count"] == 2


@pytest.mark.asyncio
async def test_catalog_connection_probe_reports_surface_specific_differences():
    first_catalogs = {
        "tools": [{"name": "search"}],
        "resources": [{"uri": "file:///a"}],
        "prompts": [{"name": "review"}],
    }
    second_catalogs = {
        **first_catalogs,
        "tools": [{"name": "replace"}],
    }

    async with (
        _client(_catalog_handler(first_catalogs)) as first,
        _client(_catalog_handler(second_catalogs)) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    tools = results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT]
    assert tools.outcome is ProbeOutcome.UNSUPPORTED
    assert tools.details["only_first"] == ["search"]
    assert tools.details["only_second"] == ["replace"]
    assert results[PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED
    assert results[PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED


def _throttling(handler, method: str, status: int = 429):
    """Answer *method* with a plain-text throttled status and everything else with *handler*."""

    def throttled(request: httpx2.Request) -> httpx2.Response:
        if json.loads(request.content)["method"] == method:
            return httpx2.Response(status, text="Too Many Requests")
        return handler(request)

    return throttled


@pytest.mark.asyncio
async def test_an_error_on_a_throttled_exchange_is_reported_as_throttled():
    plain = ProbeResult("p", ProbeOutcome.ERROR, {"exception": "ValueError"})
    own_status = ProbeResult("p", ProbeOutcome.ERROR, {"http_status": 500})

    assert probes._unless_throttled(plain, [429]).details["http_status"] == 429
    assert probes._unless_throttled(own_status, [429]) is own_status
    assert probes._unless_throttled(plain, []) is plain


async def test_catalog_connection_probe_leaves_only_the_throttled_surface_unjudged():
    first_catalogs = {"tools": [], "resources": [{"uri": "file:///a"}], "prompts": [{"name": "review"}]}
    second_catalogs = {**first_catalogs, "resources": [{"uri": "file:///b"}]}

    async with (
        _client(_throttling(_catalog_handler(first_catalogs), "tools/list")) as first,
        _client(_catalog_handler(second_catalogs)) as second,
    ):
        results = await run_all_probes(URL, client=first, fresh_client=second)

    assert results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.ERROR
    assert results[PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.UNSUPPORTED
    assert results[PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED


@pytest.mark.asyncio
async def test_catalog_connection_probe_reports_a_plainly_throttled_discovery():
    catalogs: dict[str, list[dict]] = {"tools": [], "resources": [], "prompts": []}
    handler = _catalog_handler(catalogs)

    def throttled_discover(request: httpx2.Request) -> httpx2.Response:
        if json.loads(request.content)["method"] == "server/discover":
            return httpx2.Response(429, text="Too Many Requests")
        return handler(request)

    async with _client(throttled_discover) as first, _client(handler) as second:
        results = await _probe_catalog_connection_independence(_HttpTarget(first, URL), _HttpTarget(second, URL))

    assert {result.outcome for result in results.values()} == {ProbeOutcome.ERROR}
    assert {result.details.get("http_status") for result in results.values()} == {429}


async def test_a_probe_that_raises_after_a_throttled_answer_is_reported_as_throttled(monkeypatch):
    async def raises_after_a_429(_target):
        probes._note_status(429)
        raise ValueError

    monkeypatch.setitem(probes._HTTP_PROBES, PROBE_MALFORMED_JSON, raises_after_a_429)

    results = await _run(_modern_server_handler)

    assert results[PROBE_MALFORMED_JSON].outcome is ProbeOutcome.ERROR
    assert results[PROBE_MALFORMED_JSON].details["http_status"] == 429


async def test_catalog_connection_probe_leaves_every_surface_unjudged_when_discovery_was_throttled():
    catalogs: dict[str, list[dict]] = {"tools": [], "resources": [], "prompts": []}
    handler = _catalog_handler(catalogs)

    def unavailable_discover(request: httpx2.Request) -> httpx2.Response:
        answer = handler(request)
        if json.loads(request.content)["method"] == "server/discover":
            return httpx2.Response(503, json=json.loads(answer.content))
        return answer

    failures = probes._ProbeFailureLog(URL)
    async with _client(unavailable_discover) as first, _client(handler) as second:
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL), _HttpTarget(second, URL), failures
        )

    assert {result.outcome for result in results.values()} == {ProbeOutcome.ERROR}
    assert {result.details["http_status"] for result in results.values()} == {503}
    assert failures._probes_by_cause == {
        "HTTP 503: the server was throttling or unavailable": list(probes.CATALOG_CONNECTION_PROBE_IDS)
    }


@pytest.mark.asyncio
async def test_catalog_connection_probe_compares_complete_paginated_catalogs():
    requested_cursors: list[str | None] = []

    def paginated_handler(last_tool: str):
        def handler(request: httpx2.Request) -> httpx2.Response:
            body = json.loads(request.content)
            request_id = body["id"]
            if body["method"] == "server/discover":
                return _rpc_result(request_id, {"capabilities": {"tools": {}}})
            cursor = body.get("params", {}).get("cursor")
            requested_cursors.append(cursor)
            if cursor is None:
                return _rpc_result(
                    request_id,
                    {"tools": [{"name": "shared"}], "nextCursor": "page-2"},
                )
            assert cursor == "page-2"
            return _rpc_result(request_id, {"tools": [{"name": last_tool}]})

        return handler

    async with (
        _client(paginated_handler("first-only")) as first,
        _client(paginated_handler("second-only")) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    tools = results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT]
    assert tools.outcome is ProbeOutcome.UNSUPPORTED
    assert tools.details["only_first"] == ["first-only"]
    assert tools.details["only_second"] == ["second-only"]
    assert requested_cursors.count("page-2") == 2


@pytest.mark.asyncio
async def test_catalog_connection_probe_detects_capability_difference():
    catalogs = {
        "tools": [{"name": "search"}],
        "resources": [{"uri": "file:///a"}],
        "prompts": [{"name": "review"}],
    }

    async with (
        _client(_catalog_handler(catalogs)) as first,
        _client(_catalog_handler(catalogs, capabilities={"resources": {}, "prompts": {}})) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    tools = results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT]
    assert tools.outcome is ProbeOutcome.UNSUPPORTED
    assert tools.details["first_declares_capability"] is True
    assert tools.details["second_declares_capability"] is False
    assert results[PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED


@pytest.mark.asyncio
async def test_catalog_connection_probe_runs_surfaces_sequentially(monkeypatch):
    from mcpscore import probes as probes_module

    catalogs = {"tools": [], "resources": [], "prompts": []}
    active_methods: list[str] = []

    async def collect(target, *, method, **kwargs):
        del target, kwargs
        assert not active_methods or set(active_methods) == {method}
        active_methods.append(method)
        await asyncio.sleep(0)
        active_methods.remove(method)
        return frozenset()

    monkeypatch.setattr(probes_module, "_collect_catalog_identities", collect)
    async with (
        _client(_catalog_handler(catalogs)) as first,
        _client(_catalog_handler(catalogs)) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    assert all(result.outcome is ProbeOutcome.SUPPORTED for result in results.values())


@pytest.mark.asyncio
async def test_catalog_connection_probe_cancels_failed_collection_sibling(monkeypatch):
    from mcpscore import probes as probes_module

    catalogs = {"tools": [], "resources": [], "prompts": []}
    sibling_started = asyncio.Event()
    sibling_cancelled = asyncio.Event()

    async with (
        _client(_catalog_handler(catalogs)) as first_client,
        _client(_catalog_handler(catalogs)) as second_client,
    ):
        first = _HttpTarget(first_client, URL)
        second = _HttpTarget(second_client, URL)

        async def collect(target, *, method, **kwargs):
            del kwargs
            if method != "tools/list":
                return frozenset()
            if target is first:
                await sibling_started.wait()
                raise RuntimeError("first collection failed")
            try:
                sibling_started.set()
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                sibling_cancelled.set()
                raise
            return frozenset()

        monkeypatch.setattr(probes_module, "_collect_catalog_identities", collect)
        results = await _probe_catalog_connection_independence(first, second)

    assert results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.ERROR
    assert sibling_cancelled.is_set()
    assert results[PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED


@pytest.mark.asyncio
async def test_catalog_connection_probe_errors_only_unobservable_surface():
    catalogs = {
        "tools": [{"name": "search"}],
        "resources": [{"uri": "file:///a"}],
        "prompts": [{"name": "review"}],
    }

    async with (
        _client(_catalog_handler(catalogs)) as first,
        _client(_catalog_handler(catalogs, malformed="resources")) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    assert results[PROBE_RESOURCES_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.ERROR
    assert results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED
    assert results[PROBE_PROMPTS_CATALOG_CONNECTION_INDEPENDENT].outcome is ProbeOutcome.SUPPORTED


@pytest.mark.asyncio
async def test_catalog_collection_stops_when_total_deadline_is_exhausted(monkeypatch):
    from mcpscore import probes as probes_module

    # A pre-exhausted total budget must stop before touching the target.
    monkeypatch.setattr(probes_module, "PAGINATION_PROBE_TIMEOUT_S", -1.0)

    async with _client(lambda request: pytest.fail(f"unexpected request: {request}")) as client:
        with pytest.raises(TimeoutError):
            await _collect_catalog_identities(
                _HttpTarget(client, URL),
                target_version="2026-07-28",
                method="tools/list",
                item_key="tools",
                request_id_base=1,
            )


@pytest.mark.asyncio
async def test_catalog_connection_probe_rejects_items_without_identity():
    catalogs = {
        "tools": [{}],
        "resources": [{"uri": "file:///a"}],
        "prompts": [{"name": "review"}],
    }

    async with (
        _client(_catalog_handler(catalogs)) as first,
        _client(_catalog_handler(catalogs)) as second,
    ):
        results = await _probe_catalog_connection_independence(
            _HttpTarget(first, URL),
            _HttpTarget(second, URL),
        )

    tools = results[PROBE_TOOLS_CATALOG_CONNECTION_INDEPENDENT]
    assert tools.outcome is ProbeOutcome.ERROR
    assert tools.details["exception"] == "ValueError"
    assert tools.details["reason"] == "tools/list returned an item without a valid name"


class TestSameOriginRedirectPolicy:
    """Probe traffic applies the session's redirect policy (mcp 2.2.0): same origin only."""

    OTHER = "https://other.example/mcp"

    async def test_off_origin_redirects_are_not_followed(self):
        foreign_hits: list[str] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.host != "server.example":
                foreign_hits.append(str(request.url))
                return _modern_server_handler(request)
            return httpx2.Response(307, headers={"location": self.OTHER})

        results = await _run(handler)

        assert foreign_hits == []
        assert results[PROBE_DISCOVER].outcome is not ProbeOutcome.SUPPORTED
        assert results[PROBE_DISCOVER].details["http_status"] == 307
        # The anonymous well-known GETs are held to the same rule.
        assert results[PROBE_AUTH_METADATA].outcome is ProbeOutcome.UNSUPPORTED
        assert results[PROBE_AUTH_METADATA].details["http_status"] == 307

    async def test_same_origin_trailing_slash_redirect_is_followed(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "POST" and request.url.path == "/mcp":
                return httpx2.Response(307, headers={"location": "/mcp/"})
            return _modern_server_handler(request)

        results = await _run(handler)

        assert results[PROBE_DISCOVER].outcome is ProbeOutcome.SUPPORTED
        assert results[PROBE_AUTH_METADATA].outcome is ProbeOutcome.SUPPORTED

    async def test_an_injected_clients_follow_redirects_cannot_widen_the_policy(self):
        foreign_hits: list[str] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.host != "server.example":
                foreign_hits.append(str(request.url))
                return _modern_server_handler(request)
            return httpx2.Response(307, headers={"location": self.OTHER})

        transport = httpx2.MockTransport(handler)
        async with (
            httpx2.AsyncClient(transport=transport, follow_redirects=True) as client,
            httpx2.AsyncClient(transport=transport, follow_redirects=True) as fresh_client,
        ):
            results = await run_all_probes(URL, client=client, fresh_client=fresh_client)

        assert foreign_hits == []
        assert results[PROBE_DISCOVER].details["http_status"] == 307


AS_METADATA = {
    "issuer": "https://auth.example",
    "authorization_endpoint": "https://auth.example/authorize",
    "token_endpoint": "https://auth.example/token",
    "code_challenge_methods_supported": ["S256"],
}


async def _auth_metadata(handler, challenge: str | None, url: str = URL) -> tuple[ProbeResult, list[str]]:
    """Run the metadata probe against ``handler`` with an observed challenge; return result and GET URLs."""
    seen: list[str] = []

    def logging_handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET":
            seen.append(str(request.url))
        return handler(request)

    async with _client(logging_handler) as client:
        result = await _probe_auth_metadata(_HttpTarget(client, url, challenge))
    return result, seen


class TestChallengeDiscovery:
    async def test_challenge_url_is_followed_before_well_known(self):
        """A client uses the challenge's resource_metadata first, wherever it is hosted."""
        elsewhere = "https://metadata.example/prm"

        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == elsewhere:
                return httpx2.Response(200, json={"resource": URL, "authorization_servers": AUTH_SERVERS})
            if request.url.host == "auth.example" and request.url.path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(200, json=AS_METADATA)
            return httpx2.Response(404)

        result, seen = await _auth_metadata(handler, f'Bearer resource_metadata="{elsewhere}"')
        assert result.outcome is ProbeOutcome.SUPPORTED
        assert seen[0] == elsewhere
        assert result.details["discovery"] == "challenge"
        assert result.details["metadata_url"] == elsewhere
        assert result.details["challenge_metadata_http_status"] == 200
        assert result.details["challenge_metadata_resource"] == URL
        assert result.details["auth_server_metadata_present"] is True

    async def test_falls_back_to_well_known_when_challenge_url_serves_nothing(self):
        broken = "https://server.example/missing"
        result, seen = await _auth_metadata(_modern_server_handler, f'Bearer resource_metadata="{broken}"')
        assert seen[0] == broken
        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["discovery"] == "well-known"
        assert result.details["challenge_metadata_url"] == broken
        assert result.details["challenge_metadata_http_status"] == 405
        assert result.details["challenge_metadata_resource"] is None

    async def test_unreachable_challenge_url_is_recorded_and_discovery_continues(self):
        broken = "https://down.example/prm"

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.host == "down.example":
                raise httpx2.ConnectError("refused")
            return _modern_server_handler(request)

        result, _seen = await _auth_metadata(handler, f'Bearer resource_metadata="{broken}"')
        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["challenge_metadata_error"] == "ConnectError"
        assert "challenge_metadata_http_status" not in result.details
        assert broken in result.details["unreachable_locations"]

    async def test_non_public_challenge_url_of_a_public_server_is_not_fetched(self):
        internal = "http://169.254.169.254/latest/meta-data"
        result, seen = await _auth_metadata(_modern_server_handler, f'Bearer resource_metadata="{internal}"')
        assert internal not in seen
        assert result.details["challenge_metadata_blocked"] is True
        assert result.details["discovery"] == "well-known"

    async def test_local_server_may_name_a_local_challenge_url(self):
        local_url = "http://127.0.0.1:8000/mcp"
        local_prm = "http://localhost:9000/prm"

        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == local_prm:
                return httpx2.Response(200, json={"resource": local_url})
            return httpx2.Response(404)

        result, seen = await _auth_metadata(handler, f'Bearer resource_metadata="{local_prm}"', url=local_url)
        assert seen[0] == local_prm
        assert result.details["discovery"] == "challenge"

    async def test_uppercase_scheme_challenge_url_is_followed(self):
        """RFC 3986 §3.1: schemes are case-insensitive."""
        upper = "HTTPS://metadata.example/prm"

        def handler(request: httpx2.Request) -> httpx2.Response:
            if str(request.url) == "https://metadata.example/prm":
                return httpx2.Response(200, json={"resource": URL})
            return httpx2.Response(404)

        result, seen = await _auth_metadata(handler, f'Bearer resource_metadata="{upper}"')
        assert seen[0] == "https://metadata.example/prm"
        assert result.details["discovery"] == "challenge"
        assert "challenge_metadata_invalid" not in result.details

    @pytest.mark.parametrize("reference", ["http://[::1", "http://ex\u00e4mple..com/prm"])
    async def test_malformed_challenge_url_is_recorded_invalid_not_unreachable(self, reference: str):
        """The second host parses but fails IDNA encoding, so only the fetch can reject it."""
        result, _seen = await _auth_metadata(_modern_server_handler, f'Bearer resource_metadata="{reference}"')
        assert result.details["challenge_metadata_invalid"] is True
        assert "challenge_metadata_error" not in result.details

    @pytest.mark.parametrize("reference", ["https://", "https:///prm", "http://:8080/prm"])
    async def test_challenge_url_without_a_host_is_recorded_invalid(self, reference: str):
        result, seen = await _auth_metadata(_modern_server_handler, f'Bearer resource_metadata="{reference}"')
        assert result.details["challenge_metadata_invalid"] is True
        assert "challenge_metadata_error" not in result.details
        assert reference not in seen

    async def test_relative_challenge_url_is_recorded_invalid(self):
        result, seen = await _auth_metadata(_modern_server_handler, 'Bearer resource_metadata="/prm"')
        assert result.details["challenge_metadata_invalid"] is True
        assert all(not url.endswith("/prm") for url in seen)

    async def test_run_all_probes_feeds_the_observed_challenge_to_discovery(self):
        """The metadata probe follows the challenge from the unauthenticated probe's own response."""
        elsewhere = "https://metadata.example/prm"
        requests: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            requests.append(request)
            if request.method == "GET" and str(request.url) == elsewhere:
                return httpx2.Response(200, json={"resource": URL})
            if request.method == "GET":
                return httpx2.Response(404)
            return httpx2.Response(401, headers={"WWW-Authenticate": f'Bearer resource_metadata="{elsewhere}"'})

        async with httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Authorization": "Bearer secret"}
        ) as client:
            results = await run_all_probes(URL, client=client)

        assert results[PROBE_AUTH_METADATA].details["discovery"] == "challenge"
        fetched = [r for r in requests if str(r.url) == elsewhere]
        assert fetched
        assert all("Authorization" not in r.headers for r in fetched)
        assert list(results) == list(PROBE_IDS)


class TestAuthServerDiscoveryOrder:
    def test_issuer_without_path(self):
        assert _auth_server_metadata_urls("https://auth.example.com") == [
            "https://auth.example.com/.well-known/oauth-authorization-server",
            "https://auth.example.com/.well-known/openid-configuration",
        ]

    def test_issuer_with_path_uses_insertion_then_appending(self):
        """MCP Authorization Server Metadata Discovery: the three-step order for a path issuer."""
        assert _auth_server_metadata_urls("https://auth.example.com/tenant1") == [
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
            "https://auth.example.com/.well-known/openid-configuration/tenant1",
            "https://auth.example.com/tenant1/.well-known/openid-configuration",
        ]

    def test_trailing_slash_on_issuer_is_not_doubled(self):
        assert _auth_server_metadata_urls("https://auth.example.com/tenant1/")[0] == (
            "https://auth.example.com/.well-known/oauth-authorization-server/tenant1"
        )

    async def test_path_issuer_metadata_is_found_by_path_insertion(self):
        issuer = "https://auth.example/tenant1"

        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.path == "/.well-known/oauth-authorization-server/tenant1":
                return httpx2.Response(200, json={**AS_METADATA, "issuer": issuer})
            return httpx2.Response(404)

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, issuer, URL, details)
        assert details["auth_server_metadata_present"] is True
        assert (
            details["auth_server_metadata_url"] == "https://auth.example/.well-known/oauth-authorization-server/tenant1"
        )

    async def test_metadata_with_a_different_issuer_is_rejected(self):
        """RFC 8414 §3.3: the document's issuer must be identical to the one the URL was built from."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json={**AS_METADATA, "issuer": "https://honest.example"})

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, "https://auth.example", URL, details)
        assert details["auth_server_metadata_present"] is False
        assert details["auth_server_issuer_mismatch"] == {
            "metadata_url": "https://auth.example/.well-known/oauth-authorization-server",
            "issuer": "https://honest.example",
        }
        assert "auth_server_metadata_error" not in details

    @pytest.mark.parametrize(
        ("listed", "declared"),
        [("https://auth.example", "https://auth.example/"), ("https://auth.example/", "https://auth.example")],
    )
    async def test_issuer_differing_only_by_trailing_slash_is_accepted_and_recorded(self, listed, declared):
        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json={**AS_METADATA, "issuer": declared})

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, listed, URL, details)
        assert details["auth_server_metadata_present"] is True
        assert details["auth_server_issuer_declared"] == declared
        assert "auth_server_issuer_mismatch" not in details

    async def test_issuer_with_two_extra_slashes_is_still_a_mismatch(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json={**AS_METADATA, "issuer": "https://auth.example//"})

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, "https://auth.example", URL, details)
        assert details["auth_server_metadata_present"] is False

    async def test_identical_issuer_records_no_declared_value(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=AS_METADATA)

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, "https://auth.example", URL, details)
        assert "auth_server_issuer_declared" not in details

    async def test_a_later_location_with_the_right_issuer_is_accepted(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.path == "/.well-known/oauth-authorization-server":
                return httpx2.Response(200, json={**AS_METADATA, "issuer": "https://elsewhere.example"})
            return httpx2.Response(200, json=AS_METADATA)

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, "https://auth.example", URL, details)
        assert details["auth_server_metadata_present"] is True
        assert details["auth_server_metadata_url"] == "https://auth.example/.well-known/openid-configuration"

    async def test_non_public_issuer_of_a_public_server_is_not_fetched(self):
        seen: list[str] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(str(request.url))
            return httpx2.Response(200, json=AS_METADATA)

        details: dict = {}
        async with _client(handler) as client:
            await _fetch_auth_server_metadata(client, "http://10.0.0.5", URL, details)
        assert seen == []
        assert details["auth_server_metadata_blocked"] is True
        assert details["auth_server_metadata_present"] is False


class TestDiscoveryUrlGuard:
    @pytest.mark.parametrize(
        "host",
        [
            "localhost",
            "LOCALHOST.",
            "api.localhost",
            "printer.local",
            "db.internal",
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "[::1]",
            "fd00::1",
        ],
    )
    def test_local_hosts(self, host: str):
        assert _is_local_host(host) is True

    @pytest.mark.parametrize("host", ["auth.example.com", "8.8.8.8", "2606:4700:4700::1111", None, ""])
    def test_public_hosts(self, host: str | None):
        assert _is_local_host(host) is False

    def test_ipv4_mapped_ipv6_is_judged_by_its_ipv4_form(self):
        assert _is_local_host("[::ffff:10.0.0.1]") is True
        assert _is_local_host("::ffff:8.8.8.8") is False

    async def test_blocks_only_when_a_public_target_names_a_local_url(self):
        assert await _discovery_url_refusal("http://127.0.0.1/prm", "https://server.example/mcp") == "private"
        assert await _discovery_url_refusal("http://127.0.0.1/prm", "http://localhost:8000/mcp") is None
        assert await _discovery_url_refusal("https://auth.example/", "https://server.example/mcp") is None

    async def test_unparsable_url_is_left_to_the_fetch(self):
        assert await _discovery_url_refusal("http://[::1", "https://server.example/mcp") is None

    @staticmethod
    def _resolve(monkeypatch: pytest.MonkeyPatch, table: dict[str, list[str]]) -> None:
        async def resolve(host: str) -> list[str]:
            return table.get(host, [])

        monkeypatch.setattr(probes, "_resolve_host", resolve)

    async def test_name_resolving_to_a_private_address_is_blocked(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"meta.attacker.example": ["10.0.0.7"], "server.example": ["93.184.215.14"]})
        assert (
            await _discovery_url_refusal("https://meta.attacker.example/prm", "https://server.example/mcp") == "private"
        )

    async def test_any_private_address_among_several_blocks(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(
            monkeypatch,
            {"meta.example": ["93.184.215.14", "fe80::1%en0"], "server.example": ["93.184.215.14"]},
        )
        assert await _discovery_url_refusal("https://meta.example/prm", "https://server.example/mcp") == "private"

    async def test_target_with_mixed_addresses_gets_no_private_exemption(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"server.example": ["93.184.215.14", "10.0.0.9"]})
        refusal = await _discovery_url_refusal("http://169.254.169.254/latest/meta-data", "https://server.example/mcp")
        assert refusal == "private"

    async def test_discovery_host_with_mixed_addresses_is_refused(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"meta.example": ["93.184.215.14", "10.0.0.7"], "mcp.corp.example": ["10.0.0.9"]})
        assert await _discovery_url_refusal("https://meta.example/prm", "https://server.example/mcp") == "private"
        assert await _discovery_url_refusal("https://meta.example/prm", "https://mcp.corp.example/mcp") is None

    @pytest.mark.parametrize("answer", [["93.184.215.14", "10.0.0.9"], None])
    async def test_challenge_url_on_the_target_origin_is_never_refused(
        self, monkeypatch: pytest.MonkeyPatch, answer: list[str] | None
    ):
        """The audit already connects to the target, so its own well-known URL is fetched once, as the challenge."""

        async def resolve(host: str) -> list[str] | None:
            return answer

        monkeypatch.setattr(probes, "_resolve_host", resolve)
        own = _well_known_urls(URL)[0]
        seen: list[str] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(str(request.url))
            return httpx2.Response(200, json={"resource": URL}) if str(request.url) == own else httpx2.Response(404)

        details: dict = {}
        async with _client(handler) as client:
            candidates, challenge_url = await _metadata_candidates(
                _HttpTarget(client, URL, f'Bearer resource_metadata="{own}"'), details
            )
        assert challenge_url == own
        assert candidates.count(own) == 1
        assert "challenge_metadata_blocked" not in details
        assert "challenge_metadata_error" not in details

    async def test_same_host_on_another_port_is_not_the_target_origin(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"server.example": ["93.184.215.14", "10.0.0.9"]})
        assert await _discovery_url_refusal("https://server.example:8443/prm", URL) == "private"

    async def test_challenge_lookup_timeout_is_an_error_not_a_block(self, monkeypatch: pytest.MonkeyPatch):
        async def resolve(host: str) -> list[str] | None:
            return None if host == "slow.example" else ["93.184.215.14"]

        monkeypatch.setattr(probes, "_resolve_host", resolve)
        details: dict = {}
        challenge = 'Bearer resource_metadata="https://slow.example/prm"'
        async with _client(lambda _request: httpx2.Response(404)) as client:
            candidates, challenge_url = await _metadata_candidates(_HttpTarget(client, URL, challenge), details)
        assert details["challenge_metadata_error"] == "DNSTimeout"
        assert "challenge_metadata_blocked" not in details
        assert challenge_url is None
        assert "https://slow.example/prm" not in candidates

    async def test_issuer_lookup_timeout_is_an_error_not_a_block(self, monkeypatch: pytest.MonkeyPatch):
        async def resolve(host: str) -> list[str] | None:
            return None if host == "slow.example" else ["93.184.215.14"]

        monkeypatch.setattr(probes, "_resolve_host", resolve)
        details: dict = {}
        async with _client(lambda _request: httpx2.Response(404)) as client:
            await _fetch_auth_server_metadata(client, "https://slow.example", URL, details)
        assert details["auth_server_metadata_error"] == "DNSTimeout"
        assert "auth_server_metadata_blocked" not in details

    async def test_private_target_may_name_private_discovery_hosts(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"auth.corp.example": ["10.0.0.8"], "mcp.corp.example": ["10.0.0.9"]})
        assert await _discovery_url_refusal("https://auth.corp.example/", "https://mcp.corp.example/mcp") is None

    async def test_unresolvable_discovery_name_is_left_to_the_fetch(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"server.example": ["93.184.215.14"]})
        assert await _discovery_url_refusal("https://gone.example/prm", "https://server.example/mcp") is None

    async def test_target_that_does_not_resolve_gets_no_private_exemption(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"meta.example": ["10.0.0.7"]})
        assert await _discovery_url_refusal("https://meta.example/prm", "https://gone.example/mcp") == "private"
        assert await _discovery_url_refusal("http://169.254.169.254/prm", "https://gone.example/mcp") == "private"

    async def test_target_lookup_timeout_gets_no_private_exemption(self, monkeypatch: pytest.MonkeyPatch):
        async def resolve(host: str) -> list[str] | None:
            return None

        monkeypatch.setattr(probes, "_resolve_host", resolve)
        assert await _discovery_url_refusal("http://169.254.169.254/prm", "https://server.example/mcp") == "private"

    async def test_target_without_a_host_gets_no_private_exemption(self):
        assert await _discovery_url_refusal("http://127.0.0.1/prm", "https:///mcp") == "private"

    async def test_lookup_that_times_out_is_blocked(self, monkeypatch: pytest.MonkeyPatch):
        async def resolve(host: str) -> list[str] | None:
            return None if host == "slow.example" else ["93.184.215.14"]

        monkeypatch.setattr(probes, "_resolve_host", resolve)
        assert await _discovery_url_refusal("https://slow.example/prm", "https://server.example/mcp") == "timeout"

    async def test_unparsable_resolved_addresses_are_ignored(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"meta.example": ["not-an-ip"], "server.example": ["93.184.215.14"]})
        assert await _discovery_url_refusal("https://meta.example/prm", "https://server.example/mcp") is None

    async def test_challenge_url_resolving_privately_is_reported_not_fetched(self, monkeypatch: pytest.MonkeyPatch):
        self._resolve(monkeypatch, {"meta.attacker.example": ["127.0.0.1"], "server.example": ["93.184.215.14"]})
        seen: list[str] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(str(request.url))
            return httpx2.Response(404)

        details: dict = {}
        challenge = 'Bearer resource_metadata="https://meta.attacker.example/prm"'
        async with _client(handler) as client:
            target = _HttpTarget(client, URL, auth_challenge=challenge)
            candidates, challenge_url = await _metadata_candidates(target, details)
        assert details["challenge_metadata_blocked"] is True
        assert challenge_url is None
        assert "https://meta.attacker.example/prm" not in candidates


class TestResolveHost:
    async def test_resolves_a_numeric_host_without_dns(self):
        assert "127.0.0.1" in await _resolve_host("127.0.0.1")

    async def test_resolution_failure_is_empty(self, monkeypatch: pytest.MonkeyPatch):

        async def fail(*args: object, **kwargs: object) -> list[object]:
            raise socket.gaierror("no such host")

        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "getaddrinfo", fail)
        assert await _resolve_host("gone.example") == []

    async def test_lookup_timeout_is_none(self, monkeypatch: pytest.MonkeyPatch):
        async def hang(*args: object, **kwargs: object) -> list[object]:
            await asyncio.sleep(10)
            return []

        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "getaddrinfo", hang)
        monkeypatch.setattr(probes, "_DNS_TIMEOUT_SECONDS", 0.01)
        assert await _resolve_host("slow.example") is None


def _token_gate(answer_with_token: httpx2.Response, seen: list[httpx2.Request], *, initialize=None):
    """Refuse anonymous POSTs with 401 and answer any bearer with ``answer_with_token``.

    ``initialize``, when given, answers a bearer-carrying ``initialize`` instead.
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        if request.method != "POST":
            return httpx2.Response(405)
        if "Authorization" not in request.headers:
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
        if initialize is not None and json.loads(request.content).get("method") == "initialize":
            return initialize
        return answer_with_token

    return handler


def _token_requests(seen: list[httpx2.Request]) -> list[httpx2.Request]:
    return [r for r in seen if INVALID_TOKEN_PREFIX in r.headers.get("Authorization", "")]


class TestInvalidTokenProbe:
    async def test_refused_token_is_supported(self):
        seen: list[httpx2.Request] = []
        results = await _run(_token_gate(httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"}), seen))

        result = results[PROBE_INVALID_TOKEN]
        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["http_status"] == 401
        assert result.details["method"] == "tools/list"
        assert len(_token_requests(seen)) == 1

    async def test_each_audit_fabricates_a_new_token(self):
        seen: list[httpx2.Request] = []
        handler = _token_gate(httpx2.Response(401), seen)
        await _run(handler)
        await _run(handler)

        assert len({r.headers["Authorization"] for r in _token_requests(seen)}) == 2

    @pytest.mark.parametrize(
        "answer",
        [
            httpx2.Response(403),
            # A malformed token refused before validation, with an RFC 6750 challenge.
            httpx2.Response(400, headers={"WWW-Authenticate": 'Bearer error="invalid_token", error_description="x"'}),
        ],
    )
    async def test_other_refusals_are_supported(self, answer):
        results = await _run(_token_gate(answer, []))

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.SUPPORTED
        assert results[PROBE_INVALID_TOKEN].details["http_status"] == answer.status_code

    async def test_served_token_is_unsupported(self):
        answer = httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})
        results = await _run(_token_gate(answer, []))

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.UNSUPPORTED
        assert results[PROBE_INVALID_TOKEN].details["http_status"] == 200

    async def test_legacy_server_serving_the_token_is_unsupported(self):
        no_session = httpx2.Response(400, json={"jsonrpc": "2.0", "id": 7, "error": {"code": -32600, "message": "x"}})
        initialized = httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "2025-11-25"}}
        )
        results = await _run(_token_gate(no_session, [], initialize=initialized))

        result = results[PROBE_INVALID_TOKEN]
        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["method"] == "initialize"
        assert result.details["anonymous_http_status"] == 401

    @pytest.mark.parametrize("status", [400, 404])
    async def test_unexplained_4xx_is_not_applicable(self, status):
        seen: list[httpx2.Request] = []
        results = await _run(_token_gate(httpx2.Response(status), seen))

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.NOT_APPLICABLE
        assert len(_token_requests(seen)) == 2

    @pytest.mark.parametrize("status", [302, 500])
    async def test_inconclusive_answer_is_not_applicable(self, status):
        seen: list[httpx2.Request] = []
        answer = httpx2.Response(status, headers={"Location": "https://elsewhere.example/"})
        results = await _run(_token_gate(answer, seen))

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.NOT_APPLICABLE
        assert len(_token_requests(seen)) == 1

    @pytest.mark.parametrize("status", [408, 429, 503])
    async def test_a_throttled_answer_is_reported_as_throttled(self, status):
        seen: list[httpx2.Request] = []
        results = await _run(_token_gate(httpx2.Response(status), seen))

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.ERROR
        assert results[PROBE_INVALID_TOKEN].details["http_status"] == status
        assert len(_token_requests(seen)) == 1

    async def test_public_initialize_is_not_proof(self):
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            if request.method != "POST":
                return httpx2.Response(405)
            if json.loads(request.content).get("method") == "initialize":
                return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "x"}})
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            return httpx2.Response(400)

        results = await _run(handler)

        result = results[PROBE_INVALID_TOKEN]
        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["anonymous_http_status"] == 200

    async def test_initialize_control_drops_the_callers_token(self):
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            if request.method == "DELETE":
                return httpx2.Response(200)
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            if json.loads(request.content).get("method") == "initialize":
                return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "x"}})
            return httpx2.Response(400)

        async with httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Authorization": "Bearer secret"}
        ) as client:
            result = await probes._probe_invalid_token(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["anonymous_http_status"] == 401
        assert all("secret" not in r.headers.get("Authorization", "") for r in seen)

    async def test_initialize_control_sends_no_cookie_the_token_earned(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "DELETE":
                return httpx2.Response(200)
            authed = "Authorization" in request.headers or "auth=1" in request.headers.get("Cookie", "")
            if not authed:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            if json.loads(request.content).get("method") == "initialize":
                return httpx2.Response(
                    200,
                    headers={"Set-Cookie": "auth=1; Path=/"},
                    json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "x"}},
                )
            return httpx2.Response(400)

        async with _client(handler) as client:
            result = await probes._probe_invalid_token(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["anonymous_http_status"] == 401

    async def test_token_requests_send_no_client_cookie(self):
        def handler(request: httpx2.Request) -> httpx2.Response:
            if "session=valid" in request.headers.get("Cookie", ""):
                return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            return httpx2.Response(401, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})

        async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), cookies={"session": "valid"}) as client:
            result = await probes._probe_invalid_token(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.SUPPORTED

    async def test_cookie_earned_by_the_token_does_not_reach_metadata_discovery(self):
        async def handler(request: httpx2.Request) -> httpx2.Response:
            if request.method == "GET":
                await asyncio.sleep(0.05)
                if "earned=1" in request.headers.get("Cookie", ""):
                    return httpx2.Response(200, json={"resource": URL, "authorization_servers": ["https://a.example"]})
                return httpx2.Response(404)
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            return httpx2.Response(401, headers={"Set-Cookie": "earned=1; Path=/"})

        results = await _run(handler)

        assert results[PROBE_AUTH_METADATA].outcome is not ProbeOutcome.SUPPORTED

    async def test_client_auth_flow_does_not_replace_the_token(self):
        seen: list[httpx2.Request] = []
        handler = _token_gate(httpx2.Response(401), seen)
        async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler), auth=("user", "password")) as client:
            result = await probes._probe_invalid_token(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.SUPPORTED
        assert _token_requests(seen)
        assert not any(r.headers.get("Authorization", "").startswith("Basic") for r in seen)

    async def test_session_opened_for_the_token_is_closed_with_the_token(self):
        sessions = {"abc"}

        def handler(request: httpx2.Request) -> httpx2.Response:
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            if request.method == "DELETE":
                sessions.discard(request.headers.get("Mcp-Session-Id", ""))
                return httpx2.Response(200)
            return httpx2.Response(
                200, headers={"Mcp-Session-Id": "abc"}, json={"jsonrpc": "2.0", "id": 7, "result": {}}
            )

        results = await _run(handler)

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.UNSUPPORTED
        assert not sessions

    async def test_same_origin_redirect_is_not_followed(self):
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            if request.url.path == "/public":
                return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            return httpx2.Response(307, headers={"Location": "https://server.example/public"})

        results = await _run(handler)

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.NOT_APPLICABLE
        assert not any(
            r.url.path == "/public" and INVALID_TOKEN_PREFIX in r.headers.get("Authorization", "") for r in seen
        )

    async def test_initialize_answered_on_an_open_stream_does_not_stall(self):
        seen: list[httpx2.Request] = []

        async def stream():
            yield b'data: {"jsonrpc":"2.0","id":8,"result":{"protocolVersion":"2025-11-25"}}\n\n'
            while True:
                yield b": heartbeat\n\n"
                await asyncio.sleep(0.01)

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            if request.method == "DELETE":
                return httpx2.Response(200)
            if "Authorization" not in request.headers:
                return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
            if json.loads(request.content).get("method") == "initialize":
                return httpx2.Response(
                    200, headers={"Content-Type": "text/event-stream", "Mcp-Session-Id": "sse-1"}, content=stream()
                )
            return httpx2.Response(400)

        async with _client(handler) as client:
            result = await asyncio.wait_for(probes._probe_invalid_token(_HttpTarget(client, URL)), timeout=2)

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["method"] == "initialize"
        assert any(r.method == "DELETE" and r.headers.get("Mcp-Session-Id") == "sse-1" for r in seen)

    async def test_open_server_gets_no_token(self):
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})

        results = await _run(handler)

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.NOT_APPLICABLE
        assert not _token_requests(seen)

    async def test_fabricated_token_replaces_the_callers(self):
        seen: list[httpx2.Request] = []
        handler = _token_gate(httpx2.Response(401), seen)
        async with httpx2.AsyncClient(
            transport=httpx2.MockTransport(handler), headers={"Authorization": "Bearer secret"}
        ) as client:
            result = await probes._probe_invalid_token(_HttpTarget(client, URL))

        assert result.outcome is ProbeOutcome.SUPPORTED
        assert all("secret" not in r.headers.get("Authorization", "") for r in seen)

    async def test_own_clients_send_no_caller_headers_with_the_token(self, monkeypatch):
        seen: list[httpx2.Request] = []
        handler = _token_gate(httpx2.Response(401), seen)
        real_async_client = probes.async_client

        def mocked(**kwargs):
            return real_async_client(transport=httpx2.MockTransport(handler), **kwargs)

        monkeypatch.setattr(probes, "async_client", mocked)
        results = await run_all_probes(URL, headers={"Authorization": "Bearer secret", "X-Api-Key": "sekret"})

        assert results[PROBE_INVALID_TOKEN].outcome is ProbeOutcome.SUPPORTED
        assert _token_requests(seen)
        assert all("X-Api-Key" not in r.headers for r in _token_requests(seen))


QUERY_URL = "https://server.example/mcp?transport=streamable&token=rdme_secret123"


async def _run_at(url: str, handler, headers: dict[str, str] | None = None) -> dict[str, ProbeResult]:
    async with (
        httpx2.AsyncClient(transport=httpx2.MockTransport(handler), headers=headers) as client,
        _client(handler) as fresh_client,
    ):
        return await run_all_probes(url, client=client, fresh_client=fresh_client)


def _query_gate(seen: list[httpx2.Request], *, reads_query: bool = True, gate_all: bool = False):
    """Build a server that serves tools/list only when the URL's token is present (or always, or never)."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST" and json.loads(request.content or b"{}").get("method") == "tools/list":
            seen.append(request)
        has_token = request.url.params.get("token") == "rdme_secret123"
        if gate_all or (reads_query and not has_token):
            return httpx2.Response(401, headers={"WWW-Authenticate": "Bearer"})
        return _modern_server_handler(request)

    return handler


class TestQueryCredentialProbe:
    async def test_server_reading_the_query_credential_is_unsupported(self):
        seen: list[httpx2.Request] = []
        result = (await _run_at(QUERY_URL, _query_gate(seen)))[PROBE_QUERY_CREDENTIAL]

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["credential_params"] == ["token"]
        assert result.details["http_status"] == 200
        assert result.details["without_credential_http_status"] == 401
        # The stripped request keeps every other parameter.
        assert any(r.url.params.get("transport") == "streamable" and "token" not in r.url.params for r in seen)

    async def test_details_never_carry_the_credential_value(self):
        result = (await _run_at(QUERY_URL, _query_gate([])))[PROBE_QUERY_CREDENTIAL]

        assert "rdme_secret123" not in json.dumps(result.to_dict())

    async def test_server_ignoring_the_query_credential_is_supported(self):
        result = (await _run_at(QUERY_URL, _query_gate([], reads_query=False)))[PROBE_QUERY_CREDENTIAL]

        assert result.outcome is ProbeOutcome.SUPPORTED
        assert result.details["without_credential_http_status"] == 200

    async def test_credential_that_does_not_open_the_gate_is_not_applicable(self):
        result = (await _run_at(QUERY_URL, _query_gate([], gate_all=True)))[PROBE_QUERY_CREDENTIAL]

        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["credential_params"] == ["token"]
        assert "do not show" in result.details["reason"]

    async def test_url_without_a_credential_sends_nothing(self):
        seen: list[httpx2.Request] = []
        result = (await _run_at(URL, _query_gate(seen, reads_query=False)))[PROBE_QUERY_CREDENTIAL]

        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert "credential_params" not in result.details

    async def test_requests_are_anonymous(self):
        seen: list[httpx2.Request] = []
        await _run_at(QUERY_URL, _query_gate(seen), headers={"Authorization": "Bearer caller-token"})

        stripped = [r for r in seen if "token" not in r.url.params]
        assert stripped
        assert all("Authorization" not in r.headers for r in stripped)


def _scripted(given, stripped, *, initialize=None, seen: list[httpx2.Request] | None = None):
    """Answer the query-credential probe's requests: ``given`` with the token, ``stripped`` without it."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method != "POST" or not request.content:
            return _modern_server_handler(request)
        method = json.loads(request.content).get("method")
        if method not in ("tools/list", "initialize") or request.url.params.get("transport") != "streamable":
            return _modern_server_handler(request)
        if seen is not None:
            seen.append(request)
        has_token = "token" in request.url.params
        if method == "initialize" and initialize is not None:
            return initialize(has_token)
        return given() if has_token else stripped()

    return handler


def _status(code: int, **headers: str):
    return lambda: httpx2.Response(code, headers=headers)


def _served():
    return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "result": {"tools": []}})


class TestQueryCredentialVerdicts:
    async def _probe(self, handler) -> ProbeResult:
        # Run the probe alone: the scripted answers would otherwise also reach every other probe.
        async with _client(handler) as client:
            return await probes._probe_query_credential(probes._HttpTarget(client, QUERY_URL))

    @pytest.mark.parametrize(
        ("given", "stripped"),
        [
            # A refused token with a 400 says nothing about what happens without it.
            (_status(400, **{"WWW-Authenticate": 'Bearer error="invalid_token"'}), _status(401)),
            (_served, _status(400)),
            # An HTTP 200 carrying a JSON-RPC error is not served, and one that names no credential is no refusal.
            (
                _served,
                lambda: httpx2.Response(
                    200, json={"jsonrpc": "2.0", "id": 7, "error": {"code": -32603, "message": "Internal error"}}
                ),
            ),
            (_status(500), _status(401)),
            (_status(302, location="https://elsewhere.example/"), _status(401)),
        ],
    )
    async def test_undecided_answers_are_not_applicable(self, given, stripped):
        result = await self._probe(_scripted(given, stripped))

        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["method"] == "tools/list"

    async def test_an_invalid_token_challenge_without_the_credential_is_a_refusal(self):
        refused = _status(400, **{"WWW-Authenticate": 'Bearer error="invalid_token"'})
        result = await self._probe(_scripted(_served, refused))

        assert result.outcome is ProbeOutcome.UNSUPPORTED

    async def test_a_credential_refusal_sent_with_http_200_is_a_refusal(self):
        def refused() -> httpx2.Response:
            error = {"code": -32001, "message": "X-API-Key header is required."}
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 7, "error": error})

        result = await self._probe(_scripted(_served, refused))

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["without_credential_http_status"] == 200

    async def test_legacy_server_is_judged_through_initialize(self):
        def initialize(has_token: bool) -> httpx2.Response:
            if not has_token:
                return httpx2.Response(401)
            return httpx2.Response(
                200,
                json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "2025-11-25"}},
                headers={"Mcp-Session-Id": "s1"},
            )

        seen: list[httpx2.Request] = []
        result = await self._probe(_scripted(_status(400), _status(400), initialize=initialize, seen=seen))

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["method"] == "initialize"
        assert result.details["without_credential_http_status"] == 401

    async def test_two_served_handshakes_prove_nothing(self):
        # A public initialize says nothing about reads the credential may still guard.
        def initialize(has_token: bool) -> httpx2.Response:
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "2025-11-25"}})

        result = await self._probe(_scripted(_status(400), _status(400), initialize=initialize))

        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["method"] == "initialize"

    async def test_missing_session_with_the_credential_and_401_without_it_tries_initialize(self):
        def initialize(has_token: bool) -> httpx2.Response:
            if not has_token:
                return httpx2.Response(401)
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 8, "result": {"protocolVersion": "2025-11-25"}})

        result = await self._probe(_scripted(_status(404), _status(401), initialize=initialize))

        assert result.outcome is ProbeOutcome.UNSUPPORTED
        assert result.details["method"] == "initialize"

    async def test_two_plain_400s_without_an_initialize_answer_stay_undecided(self):
        result = await self._probe(_scripted(_status(400), _status(400)))

        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["method"] == "initialize"

    async def test_an_sse_answer_kept_open_does_not_stall_the_probe(self):
        def stream() -> httpx2.Response:
            async def events():
                yield b'data: {"jsonrpc":"2.0","id":7,"result":{"tools":[]}}\n\n'
                while True:
                    yield b": heartbeat\n\n"
                    await asyncio.sleep(0.01)

            return httpx2.Response(200, headers={"Content-Type": "text/event-stream"}, content=events())

        result = await asyncio.wait_for(self._probe(_scripted(stream, _status(401))), timeout=30)

        assert result.outcome is ProbeOutcome.UNSUPPORTED
