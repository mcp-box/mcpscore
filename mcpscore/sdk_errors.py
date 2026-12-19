"""Tell the SDK giving up on a request apart from a server's own JSON-RPC error with the same code."""

from __future__ import annotations

import re

from mcp.shared.exceptions import ConnectionClosedError, MCPError, RequestTimeoutError
from mcp_types import CONNECTION_CLOSED

_SDK_CLOSED_MESSAGE = re.compile(
    r"SSE stream failed: .*|server answered a request with 202 Accepted|HTTP request failed: \w+", re.DOTALL
)
"""The messages of the -32000 errors the SDK raises as a plain ``MCPError`` when a request's stream fails.

The SDK raises ``ConnectionClosedError`` for the other ways a connection ends; these three keep the base class.
"""


def is_sdk_timeout(exc: BaseException) -> bool:
    """Whether *exc* is the SDK's request timeout, not a server answering with code -32001.

    -32001 is in the implementation-defined server-error range (JSON-RPC 2.0 §5.1), and servers use it for their own
    errors ("Unauthorized", "UCP discovery failed"). The SDK raises ``RequestTimeoutError`` only for a request that got
    no answer; a server's error with that code is a plain ``MCPError``.
    """
    return isinstance(exc, RequestTimeoutError)


def is_connection_closed(exc: BaseException) -> bool:
    """Whether *exc* is the SDK losing the connection or the response stream, not a server answering with -32000.

    -32000 is in the implementation-defined server-error range too, and servers use it widely for their own errors.
    """
    if isinstance(exc, ConnectionClosedError):
        return True
    return (
        isinstance(exc, MCPError)
        and exc.code == CONNECTION_CLOSED
        and exc.data is None
        and getattr(exc, "http_status", None) is None
        and _SDK_CLOSED_MESSAGE.fullmatch(exc.message) is not None
    )
