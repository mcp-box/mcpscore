"""Tell the SDK giving up on a request apart from a server's own JSON-RPC error with the same code."""

from __future__ import annotations

import re

from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError
from mcp_types import CONNECTION_CLOSED, INVALID_REQUEST

_SDK_UNANSWERED = {
    CONNECTION_CLOSED: re.compile(r"SSE stream failed: .*|HTTP request failed: \w+", re.DOTALL),
    INVALID_REQUEST: re.compile(
        r"server answered a request with 202 Accepted|Redirect to \S+ not followed.*", re.DOTALL
    ),
}
"""The errors the SDK raises as a plain ``MCPError`` when a request ends without the server's answer, by code.

The SDK raises ``ConnectionClosedError`` for the other ways a connection ends; these keep the base class.
"""


def is_sdk_timeout(exc: BaseException) -> bool:
    """Whether *exc* is the SDK's request timeout, not a server answering with code -32001.

    -32001 is in the implementation-defined server-error range (JSON-RPC 2.0 §5.1), and servers use it for their own
    errors ("Unauthorized", "UCP discovery failed"). The SDK raises ``RequestTimeoutError`` only for a request that got
    no answer; a server's error with that code is a plain ``MCPError``.
    """
    return isinstance(exc, RequestTimeoutError)


def is_connection_closed(exc: BaseException) -> bool:
    """Whether *exc* is the SDK ending a request without the server's answer, not a server's own error.

    Servers use -32000 (in the implementation-defined server-error range) and -32600 for their own errors, so the
    untyped SDK errors are told apart by their exact messages.
    """
    if isinstance(exc, ConnectionClosedError):
        return True
    if not isinstance(exc, MCPError) or exc.data is not None or getattr(exc, "http_status", None) is not None:
        return False
    pattern = _SDK_UNANSWERED.get(exc.code)
    return pattern is not None and pattern.fullmatch(exc.message) is not None
