"""Errors shaped exactly as the MCP SDK raises them, for fakes that stand in for a session."""

from mcp.shared.exceptions import MCPError
from mcp_types import REQUEST_TIMEOUT


def sdk_timeout(method: str = "tools/call") -> MCPError:
    """Return the error the SDK raises when *method* gets no answer before its deadline."""
    return MCPError(code=REQUEST_TIMEOUT, message=f"Request {method!r} timed out")
