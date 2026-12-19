"""The SDK's own failures and a server's own JSON-RPC errors can share a code; only the SDK's types mean no answer."""

from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError
from mcp_types import CONNECTION_CLOSED, REQUEST_TIMEOUT
import pytest

from mcpscore.sdk_errors import is_connection_closed, is_sdk_timeout
from mcpscore.skills import HTTPRefusedCallError, UnreadAnswerError


def test_the_sdks_timeout_is_a_timeout() -> None:
    assert is_sdk_timeout(RequestTimeoutError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"))


@pytest.mark.parametrize(
    "error",
    [
        MCPError(REQUEST_TIMEOUT, "Unauthorized"),
        MCPError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"),
        HTTPRefusedCallError(MCPError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"), 504),
        ConnectionClosedError(CONNECTION_CLOSED, "Connection closed"),
        TimeoutError(),
    ],
    ids=["server-message", "server-echoing-the-sdk-message", "with-http-status", "closed", "not-an-mcp-error"],
)
def test_anything_else_is_not_the_sdks_timeout(error: BaseException) -> None:
    assert not is_sdk_timeout(error)


@pytest.mark.parametrize(
    "error",
    [
        ConnectionClosedError(CONNECTION_CLOSED, "Connection closed"),
        MCPError(CONNECTION_CLOSED, "SSE stream failed: peer closed connection"),
        MCPError(CONNECTION_CLOSED, "server answered a request with 202 Accepted"),
        MCPError(CONNECTION_CLOSED, "HTTP request failed: ConnectError"),
        UnreadAnswerError(MCPError(CONNECTION_CLOSED, "closed")),
    ],
    ids=["typed", "sse-stream-failed", "202-accepted", "legacy-sse-send-failed", "unread-answer"],
)
def test_the_sdks_closed_connections_are_closed(error: MCPError) -> None:
    assert is_connection_closed(error)


@pytest.mark.parametrize(
    "error",
    [
        MCPError(CONNECTION_CLOSED, "Connection closed"),
        MCPError(CONNECTION_CLOSED, "Internal error"),
        MCPError(CONNECTION_CLOSED, "SSE stream failed: x", {"upstream": True}),
        HTTPRefusedCallError(MCPError(CONNECTION_CLOSED, "HTTP request failed: ConnectError"), 502),
        MCPError(-32603, "SSE stream failed: x"),
        RequestTimeoutError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"),
        ConnectionError(),
    ],
    ids=["server-message", "server-generic", "with-data", "with-http-status", "other-code", "timeout", "not-mcp"],
)
def test_a_servers_own_error_is_not_a_closed_connection(error: BaseException) -> None:
    assert not is_connection_closed(error)
