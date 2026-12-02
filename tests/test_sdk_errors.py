"""The SDK's request timeout and a server's own -32001 error share a code; only the SDK's shape is a timeout."""

from mcp.shared.exceptions import MCPError
from mcp_types import REQUEST_TIMEOUT
import pytest

from mcpscore.sdk_errors import is_sdk_timeout
from mcpscore.skills import HTTPRefusedCallError


@pytest.mark.parametrize(
    "error",
    [
        MCPError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"),
        MCPError(REQUEST_TIMEOUT, "Timed out after 0.5s waiting for 'tools/call'"),
        MCPError(REQUEST_TIMEOUT, "Timed out after Nones waiting for 'tools/call'"),
        MCPError(REQUEST_TIMEOUT, """Request "it's" timed out"""),
    ],
    ids=["jsonrpc-dispatcher", "direct-dispatcher", "direct-dispatcher-no-timeout", "method-with-quote"],
)
def test_the_sdks_timeouts_are_timeouts(error: MCPError) -> None:
    assert is_sdk_timeout(error)


@pytest.mark.parametrize(
    "error",
    [
        MCPError(REQUEST_TIMEOUT, "Unauthorized"),
        MCPError(REQUEST_TIMEOUT, "Request to upstream timed out"),
        MCPError(REQUEST_TIMEOUT, "Timed out after a while waiting for the upstream"),
        MCPError(REQUEST_TIMEOUT, "Request 'tools/list' timed out", {"code": "upstream"}),
        HTTPRefusedCallError(MCPError(REQUEST_TIMEOUT, "Request 'tools/list' timed out"), 504),
        MCPError(-32603, "Request 'tools/list' timed out"),
        TimeoutError(),
    ],
    ids=[
        "server-message",
        "server-prose",
        "server-prose-2",
        "with-data",
        "with-http-status",
        "other-code",
        "not-an-mcp-error",
    ],
)
def test_anything_else_is_not_the_sdks_timeout(error: BaseException) -> None:
    assert not is_sdk_timeout(error)
