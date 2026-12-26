"""Session answers are read up to a byte limit: a large or inflating body is unread, never judged."""

import asyncio
from collections.abc import AsyncIterator, Callable
import gzip
import json
from typing import Any
from unittest.mock import patch
import zlib

import httpx2
from mcp.shared.exceptions import MCPError
from mcp_types import Tool
import pytest

from mcpscore import mcp_client
from mcpscore.enums import ConnectionErrorReason, MCPTransportType
from mcpscore.mcp_client import MCPClient
from mcpscore.probes import ProbeOutcome
from mcpscore.rules.base import SKIP_REASON_INSUFFICIENT_DATA, AuditData
from mcpscore.rules.capabilities import CapabilityToolsPresentRule
from mcpscore.session_reads import SESSION_READ_LIMIT, AnswerOverLimitError, cap_body
from mcpscore.skills import UNOBSERVED_OUTCOMES, HTTPRefusedCallError, UnreadAnswerError, rpc_error
from mcpscore.smoke import CHECK_SAMPLE_ARGUMENTS, SmokeVerdict, run_smoke_checks
from mcpscore.tls import async_client

URL = "https://example.com/mcp"
URI = "ui://server/app.html"
CHUNK = 64 * 1024
DEADLINE_S = 60  # generous: the bound is on bytes, the deadline only stops a regression from hanging the suite


class _Body(httpx2.AsyncByteStream):
    """A streamed body that counts what it hands out, as a network body would arrive."""

    def __init__(self, chunks: Callable[[], AsyncIterator[bytes]]) -> None:
        super().__init__()
        self._chunks = chunks
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._chunks():
            self.sent += len(chunk)
            yield chunk


async def _endless() -> AsyncIterator[bytes]:
    while True:
        yield b" " * CHUNK


async def _gzip_bomb() -> AsyncIterator[bytes]:
    """Yield an endless gzip stream of zeros: a few KiB on the wire per MiB inflated."""
    compressor = zlib.compressobj(9, zlib.DEFLATED, zlib.MAX_WBITS | 16)
    block = b"\0" * (1024 * 1024)
    while True:
        if piece := compressor.compress(block):
            yield piece


def _answer(body: _Body, *, gzip_encoded: bool = False) -> httpx2.Response:
    headers = {"content-type": "application/json"}
    if gzip_encoded:
        headers["content-encoding"] = "gzip"
    return httpx2.Response(200, headers=headers, stream=body)


def _initialize_result(body: dict[str, Any]) -> httpx2.Response:
    result = {
        "protocolVersion": body["params"]["protocolVersion"],
        "capabilities": {"tools": {}, "resources": {}},
        "serverInfo": {"name": "bounded", "version": "1"},
    }
    return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})


def _server(answer: Callable[[dict[str, Any]], httpx2.Response | None]) -> httpx2.MockTransport:
    """Serve the handshake unless *answer* returns a response for the request first."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method != "POST":
            return httpx2.Response(405)
        body = json.loads(request.content)
        if (response := answer(body)) is not None:
            return response
        if body.get("method") == "initialize":
            return _initialize_result(body)
        if "id" not in body:
            return httpx2.Response(202)
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {}})

    return httpx2.MockTransport(handler)


async def _connect(transport: httpx2.MockTransport) -> tuple[MCPClient, bool]:
    def client_with_transport(**kwargs: Any) -> httpx2.AsyncClient:
        return async_client(transport=transport, **kwargs)

    client = MCPClient()
    with patch.object(mcp_client, "async_client", client_with_transport):
        async with asyncio.timeout(DEADLINE_S):
            connected = await client.connect_to_server(MCPTransportType.STREAMABLE_HTTP, URL)
    return client, connected


@pytest.mark.parametrize(("chunks", "encoded"), [(_endless, False), (_gzip_bomb, True)], ids=["endless", "gzip-bomb"])
async def test_oversized_initialize_answer_is_unread_not_a_protocol_failure(
    chunks: Callable[[], AsyncIterator[bytes]], encoded: bool
) -> None:
    bodies: list[_Body] = []

    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") != "initialize":
            return None
        bodies.append(_Body(chunks))
        return _answer(bodies[-1], gzip_encoded=encoded)

    client, connected = await _connect(_server(answer))
    try:
        assert not connected
        failure = client.last_connection_error
        assert failure is not None
        assert failure.reason is ConnectionErrorReason.UNKNOWN
        assert "read limit" in (failure.detail or "")
        assert bodies
        # Identity bytes stop at the limit; compressed ones far below it.
        assert all(body.sent <= SESSION_READ_LIMIT + CHUNK for body in bodies)
    finally:
        await client.cleanup()


@pytest.mark.parametrize(("chunks", "encoded"), [(_endless, False), (_gzip_bomb, True)], ids=["endless", "gzip-bomb"])
async def test_oversized_listing_page_is_recorded_as_unread(
    chunks: Callable[[], AsyncIterator[bytes]], encoded: bool
) -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        return _answer(_Body(chunks), gzip_encoded=encoded) if body.get("method") == "tools/list" else None

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            assert await client.list_tools() is None
        assert client.listing_errors["tools"] == {"outcome": "unread", "page_index": 0}
        assert "tools" in client.incomplete_listings
        assert client._unread_calls == set()
    finally:
        await client.cleanup()


async def test_an_oversized_throttled_listing_answer_keeps_its_status() -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") != "tools/list":
            return None
        return httpx2.Response(429, headers={"content-type": "application/json"}, stream=_Body(_endless))

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            assert await client.list_tools() is None
        assert client.listing_errors["tools"]["http_status"] == 429
        assert client._unread_calls == set()
    finally:
        await client.cleanup()


async def _stalled() -> AsyncIterator[bytes]:
    await asyncio.sleep(3600)
    yield b""


async def test_a_throttled_answer_whose_body_stalls_still_reports_its_status() -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") != "resources/read":
            return None
        return httpx2.Response(429, headers={"content-type": "application/json"}, stream=_Body(_stalled))

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        with pytest.raises(HTTPRefusedCallError) as caught:
            async with asyncio.timeout(5):
                await client.read_resource_contents(URI)
        assert caught.value.http_status == 429
    finally:
        await client.cleanup()


@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("body", [_endless, _stalled], ids=["oversized", "stalled"])
async def test_a_gated_answer_keeps_its_status_whatever_its_body(
    monkeypatch: pytest.MonkeyPatch, status: int, body: Callable[[], AsyncIterator[bytes]]
) -> None:
    def answer(request: dict[str, Any]) -> httpx2.Response | None:
        if request.get("method") not in ("tools/list", "resources/read"):
            return None
        return httpx2.Response(status, headers={"content-type": "application/json"}, stream=_Body(body))

    if body is _stalled:
        monkeypatch.setattr(mcp_client, "REQUEST_TIMEOUT_S", 0.2)
        monkeypatch.setattr(mcp_client, "INVALID_CURSOR_PROBE_TIMEOUT_S", 0.2)
    client, connected = await _connect(_server(answer))
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            assert await client.list_tools() is None
            cursor = (await client.probe_invalid_cursors({"tools": "cursor"}))["cursor"]
            with pytest.raises(HTTPRefusedCallError) as caught:
                await client.read_resource_contents(URI)
        assert client.listing_errors["tools"]["http_status"] == status
        assert client.listing_errors["tools"]["credential_refusal"] is True
        assert cursor.outcome is ProbeOutcome.NOT_APPLICABLE
        assert cursor.details["http_status"] == status
        assert rpc_error(caught.value) == {"outcome": "gated", "http_status": status}
    finally:
        await client.cleanup()


def _throttled_then_silent(method: str) -> httpx2.MockTransport:
    """Answer *method* with a 429 naming no wait, then never answer its retry; serve the handshake otherwise."""
    attempts: list[int] = []

    async def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method != "POST":
            return httpx2.Response(405)
        body = json.loads(request.content)
        if body.get("method") == method:
            attempts.append(1)
            if len(attempts) == 1:
                return httpx2.Response(429, headers={"retry-after": "0"})
            await asyncio.sleep(3600)
        if body.get("method") == "initialize":
            return _initialize_result(body)
        if "id" not in body:
            return httpx2.Response(202)
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {}})

    return httpx2.MockTransport(handler)


async def test_a_listing_retry_cut_off_by_its_deadline_keeps_the_429(monkeypatch, use_pacer) -> None:
    from mcpscore import pacing

    use_pacer(pacing.ThrottlePacer())
    monkeypatch.setattr(mcp_client, "REQUEST_TIMEOUT_S", 0.2)
    client, connected = await _connect(_throttled_then_silent("tools/list"))
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            assert await client.list_tools() is None
        assert client.listing_errors["tools"]["http_status"] == 429
    finally:
        await client.cleanup()


async def test_an_extension_call_retry_cut_off_by_its_deadline_keeps_the_429(monkeypatch, use_pacer) -> None:
    from mcpscore import pacing

    use_pacer(pacing.ThrottlePacer())
    monkeypatch.setattr(mcp_client, "REQUEST_TIMEOUT_S", 0.2)
    client, connected = await _connect(_throttled_then_silent("skills/get"))
    try:
        assert connected
        with pytest.raises(HTTPRefusedCallError) as caught:
            async with asyncio.timeout(DEADLINE_S):
                await client.request_raw("skills/get", {"uri": "skill://demo/SKILL.md"})
        assert caught.value.http_status == 429
    finally:
        await client.cleanup()


async def test_oversized_resource_read_is_unobserved() -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        return _answer(_Body(_endless)) if body.get("method") == "resources/read" else None

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        with pytest.raises(UnreadAnswerError) as caught:
            async with asyncio.timeout(DEADLINE_S):
                await client.read_resource_contents(URI)
        error = rpc_error(caught.value)
        assert error == {"outcome": "transport", "exception": "UnreadAnswer"}
        assert error["outcome"] in UNOBSERVED_OUTCOMES
    finally:
        await client.cleanup()


async def test_a_small_compressed_answer_is_still_read() -> None:
    page = {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}

    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") != "tools/list":
            return None
        payload = gzip.compress(json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": page}).encode())

        async def chunks() -> AsyncIterator[bytes]:
            yield payload

        return _answer(_Body(chunks), gzip_encoded=True)

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        tools = await client.list_tools()
        assert [tool.name for tool in tools or []] == ["echo"]
        assert "tools" not in client.listing_errors
    finally:
        await client.cleanup()


async def test_sse_bodies_are_left_to_the_sdk_event_limit() -> None:
    response = httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=_Body(_endless))
    stream = response.stream
    cap_body(response, lambda: None)
    assert response.stream is stream


async def test_cap_reports_the_cut_off_answer() -> None:
    capped: list[bool] = []
    response = httpx2.Response(
        200,
        headers={"content-type": "application/json"},
        stream=_Body(_endless),
        request=httpx2.Request("POST", URL),
    )
    cap_body(response, lambda: capped.append(True), limit=CHUNK * 2)
    with pytest.raises(AnswerOverLimitError):
        await response.aread()
    assert capped == [True]


def test_capability_rule_skips_a_first_page_that_was_not_read() -> None:
    audit_data = AuditData()
    audit_data.listings_attempted = frozenset({"tools"})
    audit_data.listing_errors = {"tools": {"outcome": "unread", "page_index": 0}}
    assert CapabilityToolsPresentRule().skip_reason(audit_data) == SKIP_REASON_INSUFFICIENT_DATA

    audit_data.listing_errors = {"tools": {"outcome": "unread", "page_index": 2}}
    assert CapabilityToolsPresentRule().skip_reason(audit_data) is None


@pytest.mark.parametrize("status", [408, 429, 503])
def test_capability_rule_skips_a_throttled_first_page(status: int) -> None:
    audit_data = AuditData()
    audit_data.listings_attempted = frozenset({"tools"})
    audit_data.listing_errors = {"tools": {"outcome": "rpc_error", "http_status": status, "page_index": 0}}
    assert CapabilityToolsPresentRule().skip_reason(audit_data) == SKIP_REASON_INSUFFICIENT_DATA

    audit_data.listing_errors = {"tools": {"outcome": "rpc_error", "http_status": 500, "page_index": 0}}
    assert CapabilityToolsPresentRule().skip_reason(audit_data) is None


async def test_oversized_invalid_cursor_answer_is_a_probe_error() -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") == "tools/list" and (body.get("params") or {}).get("cursor"):
            return _answer(_Body(_endless))
        return None

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            results = await client.probe_invalid_cursors({"tools": "probe_tools_invalid_cursor"})
        result = results["probe_tools_invalid_cursor"]
        assert result.outcome is ProbeOutcome.ERROR
        assert result.details == {"exception": "UnreadAnswer"}
    finally:
        await client.cleanup()


async def test_oversized_sse_handshake_answer_is_unread() -> None:
    client = MCPClient()

    async def establish(*_args: Any, **_kwargs: Any) -> None:
        client._unread_calls.add(("initialize", None))
        raise RuntimeError("handshake failed")

    with patch.object(client, "_establish_session", establish):
        assert not await client._connect_with_sse("https://example.com/sse")
    failure = client.last_connection_error
    assert failure is not None
    assert failure.reason is ConnectionErrorReason.UNKNOWN
    assert "initialize answer exceeded" in (failure.detail or "")


async def test_a_capped_answer_outside_a_call_records_nothing() -> None:
    client = MCPClient()
    response = httpx2.Response(
        200,
        headers={"content-type": "application/json"},
        stream=_Body(_endless),
        request=httpx2.Request("GET", URL),
    )
    await client._cap_answer(response)
    with pytest.raises(AnswerOverLimitError):
        await response.aread()
    assert client._unread_calls == set()


async def test_sse_exemption_matches_the_media_type_only() -> None:
    async def four_chunks() -> AsyncIterator[bytes]:
        for _ in range(4):
            yield b" " * CHUNK

    response = httpx2.Response(
        200,
        headers={"content-type": 'application/json; profile="text/event-stream"'},
        stream=_Body(four_chunks),
        request=httpx2.Request("POST", URL),
    )
    cap_body(response, lambda: None, limit=CHUNK * 2)
    with pytest.raises(AnswerOverLimitError):
        await response.aread()


async def test_status_recovery_reads_no_body() -> None:
    async def sse_megabyte() -> AsyncIterator[bytes]:
        for _ in range(16):
            yield b"data: x\n\n" + b":" * CHUNK + b"\n"

    body = _Body(sse_megabyte)
    transport = httpx2.MockTransport(
        lambda _request: httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=body)
    )

    def client_with_transport(**kwargs: Any) -> httpx2.AsyncClient:
        return async_client(transport=transport, **kwargs)

    client = MCPClient()
    with patch.object(mcp_client, "async_client", client_with_transport):
        recovered = await client._recover_http_response(URL)
    assert recovered is not None
    assert recovered.status_code == 200
    assert body.sent == 0


@pytest.mark.parametrize("status", [429, 500])
async def test_a_failed_tool_call_reports_its_http_status(status: int) -> None:
    client, connected = await _connect(
        _server(lambda body: httpx2.Response(status) if body.get("method") == "tools/call" else None)
    )
    try:
        assert connected
        assert client.session is not None
        with pytest.raises(MCPError) as raised:
            await client.session.call_tool("echo", {"q": "x"})

        annotated = client.tool_call_error(raised.value, "echo")

        assert getattr(annotated, "http_status", None) == status
        assert client.tool_call_error(raised.value, "echo") is raised.value  # a status is claimed once
    finally:
        await client.cleanup()


@pytest.mark.parametrize(
    ("result", "message"),
    [
        ({"content": "nope"}, "invalid tool result (first problem at /content)"),
        ({}, "invalid tool result (first problem at /content)"),
        ([], "something other than JSON-RPC"),
    ],
)
async def test_a_malformed_answer_to_a_sample_call_fails(result: Any, message: str) -> None:
    def answer(body: dict[str, Any]) -> httpx2.Response | None:
        if body.get("method") != "tools/call":
            return None
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    client, connected = await _connect(_server(answer))
    try:
        assert connected
        assert client.session is not None
        report = await run_smoke_checks(
            client.session,
            [Tool(name="writer", input_schema={"type": "object"})],
            call_all=False,
            catalog_complete=False,
            sample_arguments={"writer": {}},
            annotate_error=client.tool_call_error,
        )
    finally:
        await client.cleanup()

    (sample,) = [check for check in report.checks if check.check_id == CHECK_SAMPLE_ARGUMENTS]
    assert sample.verdict is SmokeVerdict.FAIL
    assert message in sample.message
