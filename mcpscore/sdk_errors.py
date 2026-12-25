"""Tell the SDK giving up on a request apart from a server's own JSON-RPC error with the same code."""

from __future__ import annotations

import re

from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError, SessionNotFoundError
from mcp_types import CONNECTION_CLOSED, INVALID_REQUEST, PARSE_ERROR

from mcpscore.credential_challenge import is_credential_challenge

CONNECTION_CLOSED_REASON = "connection closed"
SESSION_LOST_REASON = "session lost"
NO_ANSWER_REASON = "no JSON-RPC answer"

_SDK_UNANSWERED: dict[int, tuple[re.Pattern[str], str]] = {
    CONNECTION_CLOSED: (re.compile(r"SSE stream failed: .*", re.DOTALL), CONNECTION_CLOSED_REASON),
    INVALID_REQUEST: (
        re.compile(
            r"server answered a request with 202 Accepted|Redirect to \S+ not followed.*|Unexpected content type: .*",
            re.DOTALL,
        ),
        NO_ANSWER_REASON,
    ),
    PARSE_ERROR: (
        re.compile(
            r"Failed to parse JSON response: .*|Failed to parse SSE message: .*"
            r"|Server response contains undecodable text",
            re.DOTALL,
        ),
        NO_ANSWER_REASON,
    ),
}
"""The errors the SDK raises as a plain ``MCPError`` when a request ends without a JSON-RPC answer, by code.

The SDK builds these from what it observed (a failed stream, an HTTP 202, a body that is not JSON-RPC); a server's
error with the same code and another message is the server's answer.
"""


def is_sdk_timeout(exc: BaseException) -> bool:
    """Whether *exc* is the SDK's request timeout, not a server answering with code -32001.

    -32001 is in the implementation-defined server-error range (JSON-RPC 2.0 §5.1), and servers use it for their own
    errors ("Unauthorized", "UCP discovery failed"). The SDK raises ``RequestTimeoutError`` only for a request that got
    no answer; a server's error with that code is a plain ``MCPError``.
    """
    return isinstance(exc, RequestTimeoutError)


def unanswered_reason(exc: BaseException) -> str | None:
    """Say why the SDK ended a request without the server's JSON-RPC answer, or None if *exc* is not that.

    A timeout is not included; ``is_sdk_timeout`` covers it. Servers use -32000, -32600 and -32700 for their own
    errors, so the untyped SDK errors are told apart by their exact messages.
    """
    if isinstance(exc, ConnectionClosedError):
        return CONNECTION_CLOSED_REASON
    if isinstance(exc, SessionNotFoundError):
        return SESSION_LOST_REASON
    if not isinstance(exc, MCPError) or exc.data is not None or getattr(exc, "http_status", None) is not None:
        return None
    entry = _SDK_UNANSWERED.get(exc.code)
    if entry is None or entry[0].fullmatch(exc.message) is None:
        return None
    return entry[1]


def refuses_credential(exc: MCPError) -> bool:
    """Whether the server's own JSON-RPC error refuses the call for a missing or invalid credential.

    An error the SDK wrote can quote the body it could not parse, so its text is never read as the server's refusal.
    """
    return unanswered_reason(exc) is None and is_credential_challenge(exc.error.model_dump())


def is_unanswered(exc: BaseException) -> bool:
    """Whether the SDK ended the request without the server's JSON-RPC answer (other than by timing out)."""
    return unanswered_reason(exc) is not None
