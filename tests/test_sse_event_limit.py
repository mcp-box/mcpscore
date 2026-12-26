"""The SDK stops reading a server-sent event past its size limit; mcpscore sets no limit of its own for SSE."""

import asyncio
from collections.abc import AsyncIterator, Callable
import json
import logging
from typing import Any
from unittest.mock import patch

import httpx2
import pytest

from mcpscore import mcp_client
from mcpscore.cli import _SSE_TRACEBACK_FILTER, configure_logging
from mcpscore.enums import MCPTransportType
from mcpscore.mcp_client import MCPClient
from mcpscore.tls import async_client

URL = "https://example.com/mcp"
CHUNK = 64 * 1024
READ_BOUND = 2 * 1024 * 1024
STREAM_END = 8 * 1024 * 1024  # the stream ends here, so a missing limit fails on bytes read, not on memory
DEADLINE_S = 60  # generous: the bound is on bytes, the deadline only stops a regression from hanging the suite
LIMIT_ERROR = "Server-sent event exceeded the 1048576 byte limit"


class _UnendedEvent(httpx2.AsyncByteStream):
    """An event stream whose last ``data:`` line never ends, counting the bytes read from it."""

    def __init__(self, first: bytes = b"", closed: asyncio.Event | None = None) -> None:
        super().__init__()
        self._first = first
        self._closed = closed
        self.sent = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._first + b"data: "
        while self.sent < STREAM_END:
            self.sent += CHUNK
            yield b"x" * CHUNK

    async def aclose(self) -> None:
        if self._closed is not None:
            self._closed.set()


def _event_stream(body: httpx2.AsyncByteStream) -> httpx2.Response:
    return httpx2.Response(200, headers={"content-type": "text/event-stream"}, stream=body)


async def _connect(
    handler: Callable[[httpx2.Request], httpx2.Response], transport: MCPTransportType
) -> tuple[MCPClient, bool]:
    def client_with_transport(**kwargs: Any) -> httpx2.AsyncClient:
        return async_client(transport=httpx2.MockTransport(handler), **kwargs)

    client = MCPClient()
    with patch.object(mcp_client, "async_client", client_with_transport):
        async with asyncio.timeout(DEADLINE_S):
            connected = await client.connect_to_server(transport, URL)
    return client, connected


def _streamable_server(
    *, unended_post: str | None = None, get_closed: asyncio.Event | None = None
) -> tuple[Callable[[httpx2.Request], httpx2.Response], list[_UnendedEvent]]:
    """Serve a session, answering one call with an event that never ends.

    That call is the *unended_post* method, or the GET stream when *get_closed* is given: it is set once the
    client gives the stream up.
    """
    bodies: list[_UnendedEvent] = []

    def unended() -> httpx2.Response:
        bodies.append(_UnendedEvent(closed=get_closed))
        return _event_stream(bodies[-1])

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "GET" and get_closed is not None:
            return unended()
        if request.method != "POST":
            return httpx2.Response(405)
        body = json.loads(request.content)
        if body.get("method") == unended_post:
            return unended()
        if "id" not in body:
            return httpx2.Response(202)
        result: dict[str, Any] = {}
        if body["method"] == "initialize":
            result = {
                "protocolVersion": body["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "unended", "version": "1"},
            }
        elif body["method"] == "tools/list":
            result = {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
        return httpx2.Response(
            200, headers={"mcp-session-id": "s1"}, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler, bodies


def _assert_bounded(bodies: list[_UnendedEvent]) -> None:
    assert bodies
    assert 0 < max(body.sent for body in bodies) < READ_BOUND, [body.sent for body in bodies]


async def test_legacy_sse_stream_stops_at_the_event_limit(caplog: pytest.LogCaptureFixture) -> None:
    body = _UnendedEvent(b"event: endpoint\ndata: /messages?session_id=s1\n\n")

    def handler(request: httpx2.Request) -> httpx2.Response:
        return _event_stream(body) if request.method == "GET" else httpx2.Response(202)

    configure_logging()
    try:
        client, connected = await _connect(handler, MCPTransportType.SSE)
    finally:
        logging.getLogger("mcp.client.sse").removeFilter(_SSE_TRACEBACK_FILTER)
    try:
        assert not connected
        _assert_bounded([body])
        assert client.last_connection_error is not None
        assert LIMIT_ERROR in caplog.text
        assert "Traceback" not in caplog.text
    finally:
        await client.cleanup()


async def test_streamable_http_handshake_stops_at_the_event_limit() -> None:
    handler, bodies = _streamable_server(unended_post="initialize")
    client, connected = await _connect(handler, MCPTransportType.STREAMABLE_HTTP)
    try:
        assert not connected
        _assert_bounded(bodies)
        failure = client.last_connection_error
        assert failure is not None
        assert LIMIT_ERROR in (failure.detail or "")
    finally:
        await client.cleanup()


async def test_streamable_http_listing_stops_at_the_event_limit() -> None:
    handler, bodies = _streamable_server(unended_post="tools/list")
    client, connected = await _connect(handler, MCPTransportType.STREAMABLE_HTTP)
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            assert await client.list_tools() is None
        _assert_bounded(bodies)
        assert "tools" in client.listing_errors
    finally:
        await client.cleanup()


async def test_streamable_http_get_stream_stops_at_the_event_limit() -> None:
    get_closed = asyncio.Event()
    handler, bodies = _streamable_server(get_closed=get_closed)
    client, connected = await _connect(handler, MCPTransportType.STREAMABLE_HTTP)
    try:
        assert connected
        async with asyncio.timeout(DEADLINE_S):
            await get_closed.wait()
            # Only the background stream was given up; the session itself keeps working.
            assert [tool.name for tool in await client.list_tools() or []] == ["echo"]
        _assert_bounded(bodies)
    finally:
        await client.cleanup()
