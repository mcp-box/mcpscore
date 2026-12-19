"""The SDK's own failures and a server's own JSON-RPC errors can share a code; only the SDK's shape means no answer."""

from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError, SessionNotFoundError
from mcp_types import CONNECTION_CLOSED, INVALID_REQUEST, PARSE_ERROR, REQUEST_TIMEOUT
import pytest

from mcpscore.sdk_errors import (
    CONNECTION_CLOSED_REASON,
    NO_ANSWER_REASON,
    SESSION_LOST_REASON,
    is_sdk_timeout,
    is_unanswered,
    unanswered_reason,
)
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
    ("error", "reason"),
    [
        (ConnectionClosedError(CONNECTION_CLOSED, "Connection closed"), CONNECTION_CLOSED_REASON),
        (UnreadAnswerError(MCPError(CONNECTION_CLOSED, "closed")), CONNECTION_CLOSED_REASON),
        (MCPError(CONNECTION_CLOSED, "SSE stream failed: peer closed connection"), CONNECTION_CLOSED_REASON),
        (SessionNotFoundError(INVALID_REQUEST, "Session terminated"), SESSION_LOST_REASON),
        (MCPError(INVALID_REQUEST, "server answered a request with 202 Accepted"), NO_ANSWER_REASON),
        (MCPError(INVALID_REQUEST, "Redirect to https://b.example/mcp not followed; use that URL"), NO_ANSWER_REASON),
        (
            MCPError(INVALID_REQUEST, "Redirect to http://b.example/mcp not followed: it\ndowngrades"),
            NO_ANSWER_REASON,
        ),
        (MCPError(INVALID_REQUEST, "Unexpected content type: text/html; charset=utf-8"), NO_ANSWER_REASON),
        (MCPError(PARSE_ERROR, "Failed to parse JSON response: 1 validation error\n  input"), NO_ANSWER_REASON),
        (MCPError(PARSE_ERROR, "Failed to parse SSE message: bad"), NO_ANSWER_REASON),
        (MCPError(PARSE_ERROR, "Server response contains undecodable text"), NO_ANSWER_REASON),
    ],
    ids=[
        "closed",
        "unread-answer",
        "sse-stream-failed",
        "session-lost",
        "202-accepted",
        "redirect",
        "redirect-downgrade",
        "content-type",
        "json-parse",
        "sse-parse",
        "stdio-undecodable",
    ],
)
def test_the_sdks_unanswered_requests_say_why(error: MCPError, reason: str) -> None:
    assert unanswered_reason(error) == reason
    assert is_unanswered(error)


@pytest.mark.parametrize(
    "error",
    [
        MCPError(CONNECTION_CLOSED, "Connection closed"),
        MCPError(CONNECTION_CLOSED, "Internal error"),
        MCPError(CONNECTION_CLOSED, "HTTP request failed: ConnectError"),
        MCPError(CONNECTION_CLOSED, "SSE stream failed: x", {"upstream": True}),
        HTTPRefusedCallError(MCPError(INVALID_REQUEST, "Unexpected content type: text/html"), 502),
        MCPError(CONNECTION_CLOSED, "server answered a request with 202 Accepted"),
        MCPError(INVALID_REQUEST, "Invalid request"),
        MCPError(PARSE_ERROR, "Parse error"),
        MCPError(-32603, "SSE stream failed: x"),
        RequestTimeoutError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"),
        ConnectionError(),
    ],
    ids=[
        "server-connection-closed",
        "server-generic",
        "server-echoing-an-old-sdk-message",
        "with-data",
        "with-http-status",
        "202-message-under-another-code",
        "server-invalid-request",
        "server-parse-error",
        "other-code",
        "timeout",
        "not-mcp",
    ],
)
def test_a_servers_own_error_is_its_answer(error: BaseException) -> None:
    assert unanswered_reason(error) is None
    assert not is_unanswered(error)
