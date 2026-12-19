"""Errors shaped exactly as the MCP SDK raises them, for fakes that stand in for a session."""

from mcp.shared.exceptions import ConnectionClosedError, RequestTimeoutError
from mcp_types import CONNECTION_CLOSED, REQUEST_TIMEOUT


def sdk_timeout(method: str = "tools/call") -> RequestTimeoutError:
    """Return the error the SDK raises when *method* gets no answer before its deadline."""
    return RequestTimeoutError(code=REQUEST_TIMEOUT, message=f"Request {method!r} timed out")


def sdk_connection_closed() -> ConnectionClosedError:
    """Return the error the SDK raises when the connection closes before an answer."""
    return ConnectionClosedError(code=CONNECTION_CLOSED, message="Connection closed")
