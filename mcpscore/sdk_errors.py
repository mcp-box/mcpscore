"""Tell the SDK giving up on a request apart from a server's own JSON-RPC error with the same code."""

from __future__ import annotations

import re

from mcp.shared.exceptions import MCPError
from mcp_types import REQUEST_TIMEOUT

_SDK_TIMEOUT_MESSAGE = re.compile(r"Request .+ timed out|Timed out after \S+s waiting for .+", re.DOTALL)
"""The messages the SDK's JSON-RPC and in-process dispatchers raise when a request's deadline passes."""


def is_sdk_timeout(exc: BaseException) -> bool:
    """Whether *exc* is the SDK's request timeout, not a server answering with code -32001.

    -32001 is in the implementation-defined server-error range (JSON-RPC 2.0 §5.1), and servers use it for their own
    errors ("Unauthorized", "UCP discovery failed"). Only the SDK's own message, with no ``data`` and no HTTP status,
    marks a request that got no answer.
    """
    return (
        isinstance(exc, MCPError)
        and exc.code == REQUEST_TIMEOUT
        and exc.data is None
        and getattr(exc, "http_status", None) is None
        and _SDK_TIMEOUT_MESSAGE.fullmatch(exc.message) is not None
    )
