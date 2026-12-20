import logging
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from mcpscore import MCPAuditor, MCPClient
from mcpscore.mcp_auditor import has_authorization_credential
from mcpscore.probes import (
    PROBE_AUTH_METADATA,
    PROBE_PROMPTS_INVALID_CURSOR,
    PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
    PROBE_RESOURCES_INVALID_CURSOR,
    PROBE_TOOLS_INVALID_CURSOR,
    ProbeOutcome,
    ProbeResult,
)
from mcpscore.rules import AuditData, BaseRule, RuleResult, RuleSeverity


def test_has_authorization_credential():
    """Only a non-blank Authorization value counts as a credential."""
    assert has_authorization_credential({"Authorization": "Bearer tok"}) is True
    assert has_authorization_credential({"authorization": "Basic abc"}) is True
    # Blank or whitespace values are not credentials (e.g. --header 'Authorization:').
    assert has_authorization_credential({"Authorization": ""}) is False
    assert has_authorization_credential({"Authorization": "   "}) is False
    assert has_authorization_credential({"X-Trace-Id": "abc"}) is False
    assert has_authorization_credential({}) is False
    assert has_authorization_credential(None) is False


class DummyClient(MCPClient):
    def __init__(
        self,
        init_result: Any | None,
        tools: list[Any] | None = None,
        resources: list[Any] | None = None,
        resource_templates: list[Any] | None = None,
        prompts: list[Any] | None = None,
        url: str | None = None,
        transport_type: str = "streamable-http",
    ) -> None:
        super().__init__()
        self._init_result = init_result
        self._tools = tools
        self._resources = resources
        self._resource_templates = resource_templates
        self._prompts = prompts
        self.url = url
        self.transport_type = transport_type  # type: ignore[assignment]
        self.connection_time_ms = 100

    async def initialize(self):
        return self._init_result

    async def list_tools(self):
        return self._tools

    async def list_resources(self):
        return self._resources

    async def list_resource_templates(self):
        return self._resource_templates

    async def list_prompts(self):
        return self._prompts


class DummyRule(BaseRule):
    rule_id = "dummy_rule"
    group_order = 0
    rule_order = 0

    def __init__(self, passed: bool, severity: RuleSeverity) -> None:
        super().__init__()
        self._passed = passed
        self._severity = severity

    @property
    def rule_name(self) -> str:
        return "dummy"

    @property
    def severity(self) -> RuleSeverity:
        return self._severity

    def check(self, audit_data: AuditData) -> RuleResult:
        return RuleResult(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=self._passed,
            message="msg",
        )


async def test_auditor_collects_data_and_scores():
    """Test that the auditor properly collects server data and calculates audit scores.

    This test verifies that:
    - The auditor can process initialization results from MCP servers
    - Rule execution affects the final audit score correctly
    - Passed rules add points, failed rules subtract points
    - The audit summary provides accurate counts of passed/failed rules
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = type(
                "Caps",
                (),
                {"tools": None, "resources": None, "prompts": None, "logging": None, "sampling": None},
            )()
            self.instructions = "instr"

    auditor = MCPAuditor()
    auditor.rules = [
        DummyRule(passed=True, severity=RuleSeverity.HIGH),
        DummyRule(passed=False, severity=RuleSeverity.MEDIUM),
    ]

    score, max_score = await auditor.audit(DummyClient(InitResult()))
    # Score is sum of passed rules' severity values
    assert score == RuleSeverity.HIGH
    assert auditor.audit_data.session_protocol_version == "2025-06-18"
    assert auditor.get_audit_report()["server_info"] == {"name": "n", "version": "1"}
    # Max score is sum of all rules' severity values
    assert max_score == (RuleSeverity.HIGH + RuleSeverity.MEDIUM)

    summary = auditor.get_audit_summary()
    assert summary["total"] == 2
    assert summary["passed"] == 1
    assert summary["failed"] == 1


async def test_auditor_with_tools_capability():
    """Test that auditor collects tools when tools capability is present.

    Verifies that:
    - When capabilities.tools is not None, _collect_tools() is called
    - Tools data is collected and stored in audit_data
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            # Tools capability is present (empty dict signals capability exists)
            self.capabilities = type(
                "Caps",
                (),
                {"tools": {}, "resources": None, "prompts": None, "logging": None, "sampling": None},
            )()
            self.instructions = "instr"

    class Tool:
        def __init__(self) -> None:
            super().__init__()
            self.name = "test_tool"
            self.description = "A test tool"

    tools = [Tool()]
    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), tools=tools))

    assert auditor.audit_data.tools == tools


async def test_auditor_with_resources_capability():
    """Test that auditor collects resources when resources capability is present.

    Verifies that:
    - When capabilities.resources is not None, _collect_resources() is called
    - Resources data is collected and stored in audit_data
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            # Resources capability is present
            self.capabilities = type(
                "Caps",
                (),
                {"tools": None, "resources": {}, "prompts": None, "logging": None, "sampling": None},
            )()
            self.instructions = "instr"

    class Resource:
        def __init__(self) -> None:
            super().__init__()
            self.uri = "test://resource"
            self.name = "Test Resource"

    resources = [Resource()]
    resource_templates = [object()]
    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), resources=resources, resource_templates=resource_templates))

    assert auditor.audit_data.resources == resources
    assert auditor.audit_data.resource_templates == resource_templates


async def test_auditor_with_prompts_capability():
    """Test that auditor collects prompts when prompts capability is present.

    Verifies that:
    - When capabilities.prompts is not None, _collect_prompts() is called
    - Prompts data is collected and stored in audit_data
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            # Prompts capability is present
            self.capabilities = type(
                "Caps",
                (),
                {"tools": None, "resources": None, "prompts": {}, "logging": None, "sampling": None},
            )()
            self.instructions = "instr"

    class Prompt:
        def __init__(self) -> None:
            super().__init__()
            self.name = "test_prompt"
            self.description = "A test prompt"

    prompts = [Prompt()]
    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), prompts=prompts))

    assert auditor.audit_data.prompts == prompts


async def test_auditor_with_all_capabilities():
    """Test that auditor collects all data when all capabilities are present.

    Verifies that:
    - All collection methods are called when all capabilities are present
    - All data types are properly collected and stored
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            # All capabilities present
            self.capabilities = type(
                "Caps",
                (),
                {"tools": {}, "resources": {}, "prompts": {}, "logging": None, "sampling": None},
            )()
            self.instructions = "instr"

    class Tool:
        def __init__(self) -> None:
            super().__init__()
            self.name = "test_tool"

    class Resource:
        def __init__(self) -> None:
            super().__init__()
            self.uri = "test://resource"

    class Prompt:
        def __init__(self) -> None:
            super().__init__()
            self.name = "test_prompt"

    tools = [Tool()]
    resources = [Resource()]
    prompts = [Prompt()]

    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), tools=tools, resources=resources, prompts=prompts))

    assert auditor.audit_data.tools == tools
    assert auditor.audit_data.resources == resources
    assert auditor.audit_data.prompts == prompts


async def test_auditor_with_no_capabilities():
    """Test that auditor handles minimal server with no capabilities.

    Verifies that:
    - auditor works with servers that have None capabilities
    - No collection methods are called
    - Audit completes successfully
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = None  # No capabilities
            self.instructions = None

    auditor = MCPAuditor()
    auditor.rules = []

    score, max_score = await auditor.audit(DummyClient(InitResult()))

    assert score == 0
    assert max_score == 0
    # When capabilities is None, collection methods are not called, so fields remain None
    assert auditor.audit_data.tools is None
    assert auditor.audit_data.resources is None
    assert auditor.audit_data.resource_templates is None
    assert auditor.audit_data.prompts is None


async def test_auditor_https_tls_detection():
    """Test that auditor properly detects TLS for HTTPS URLs.

    Verifies that:
    - HTTPS URLs are detected
    - TLS verification is marked as True
    - TLS version is probed and populated
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = None
            self.instructions = None

    auditor = MCPAuditor()
    auditor.rules = []

    with patch.object(MCPAuditor, "_probe_tls_version", AsyncMock(return_value="TLSv1.3")) as mock_probe:
        await auditor.audit(DummyClient(InitResult(), url="https://example.com/mcp"))

    mock_probe.assert_awaited_once_with("https://example.com/mcp")
    assert auditor.audit_data.tls_verified is True
    assert auditor.audit_data.tls_version == "TLSv1.3"


async def test_auditor_http_no_tls():
    """Test that auditor properly handles HTTP URLs without TLS.

    Verifies that:
    - HTTP URLs are detected
    - TLS verification is marked as False
    - TLS version is None
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = None
            self.instructions = None

    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), url="http://example.com/mcp"))

    assert auditor.audit_data.tls_verified is False
    assert auditor.audit_data.tls_version is None


async def test_auditor_stdio_no_tls_detection():
    """Test that auditor handles STDIO transport without TLS detection.

    Verifies that:
    - STDIO transport (no URL) is handled correctly
    - TLS fields remain at default values
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = None
            self.instructions = None

    auditor = MCPAuditor()
    auditor.rules = []

    await auditor.audit(DummyClient(InitResult(), url=None, transport_type="stdio"))

    # TLS fields should remain None for STDIO transport
    assert auditor.audit_data.tls_verified is None
    assert auditor.audit_data.tls_version is None


async def test_collect_init_result_with_none_client(caplog):
    """Test error handling when client is None in _collect_init_result.

    Verifies that:
    - Error is logged when mcp_client is None
    - Method returns early without crashing
    """
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_init_result()

    assert "No MCP client to audit" in caplog.text


async def test_collect_init_result_with_none_result(caplog):
    """Test error handling when initialize() returns None.

    Verifies that:
    - Error is logged when init_result is None
    - Method returns early without populating audit data
    """

    class NoneClient(MCPClient):
        async def initialize(self):
            return None

    auditor = MCPAuditor()
    auditor.mcp_client = NoneClient()

    await auditor._collect_init_result()

    assert "No Init Result to audit" in caplog.text
    assert auditor.audit_data.protocol_version is None


async def test_collect_tools_with_none_client(caplog):
    """Test error handling when client is None in _collect_tools.

    Verifies that:
    - Error is logged when mcp_client is None
    - Method returns early without crashing
    """
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_tools()

    assert "No MCP client to audit" in caplog.text


async def test_collect_tools_with_none_response(caplog):
    """Test error handling when list_tools() returns None.

    Verifies that:
    - Error is logged when tools response is None
    - Method returns early without populating tools data
    """

    class NoneToolsClient(MCPClient):
        async def list_tools(self):
            return None

    auditor = MCPAuditor()
    auditor.mcp_client = NoneToolsClient()

    await auditor._collect_tools()

    assert "No Tools to audit" in caplog.text
    # When list_tools() returns None, the field remains None (default value)
    assert auditor.audit_data.tools is None


async def test_collect_resources_with_none_client(caplog):
    """Test error handling when client is None in _collect_resources.

    Verifies that:
    - Error is logged when mcp_client is None
    - Method returns early without crashing
    """
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_resources()

    assert "No MCP client to audit" in caplog.text


async def test_collect_resources_with_none_response(caplog):
    """Test error handling when list_resources() returns None.

    Verifies that:
    - Error is logged when resources response is None
    - Method returns early without populating resources data
    """

    class NoneResourcesClient(MCPClient):
        async def list_resources(self):
            return None

    auditor = MCPAuditor()
    auditor.mcp_client = NoneResourcesClient()

    await auditor._collect_resources()

    assert "No Resources to audit" in caplog.text
    # When list_resources() returns None, the field remains None (default value)
    assert auditor.audit_data.resources is None


async def test_collect_prompts_with_none_client(caplog):
    """Test error handling when client is None in _collect_prompts.

    Verifies that:
    - Error is logged when mcp_client is None
    - Method returns early without crashing
    """
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_prompts()

    assert "No MCP client to audit" in caplog.text


async def test_collect_prompts_with_none_response(caplog):
    """Test error handling when list_prompts() returns None.

    Verifies that:
    - Error is logged when prompts response is None
    - Method returns early without populating prompts data
    """

    class NonePromptsClient(MCPClient):
        async def list_prompts(self):
            return None

    auditor = MCPAuditor()
    auditor.mcp_client = NonePromptsClient()

    await auditor._collect_prompts()

    assert "No prompts to audit" in caplog.text
    # When list_prompts() returns None, the field remains None (default value)
    assert auditor.audit_data.prompts is None


async def test_collect_resource_templates_with_none_client(caplog):
    """Template collection returns safely when no client is configured."""
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_resource_templates()

    assert "No MCP client to audit" in caplog.text


async def test_collect_resource_templates_with_incomplete_none_response(caplog):
    """A failed first template page remains unavailable and explicitly incomplete."""

    class NoneResourceTemplatesClient(MCPClient):
        async def list_resource_templates(self):
            self.incomplete_listings.add("resource_templates")

    auditor = MCPAuditor()
    auditor.mcp_client = NoneResourceTemplatesClient()

    await auditor._collect_resource_templates()

    assert "No resource templates to audit" in caplog.text
    assert auditor.audit_data.resource_templates is None
    assert auditor.audit_data.incomplete_listings == {"resource_templates"}


async def test_get_audit_summary_with_mixed_results():
    """Test audit summary generation with mixed pass/fail results.

    Verifies that:
    - Summary correctly counts total, passed, and failed rules
    - By-severity breakdown is accurate
    """
    auditor = MCPAuditor()
    auditor.results = [
        RuleResult(rule_name="rule1", severity=RuleSeverity.CRITICAL, passed=True, message="pass"),
        RuleResult(rule_name="rule2", severity=RuleSeverity.HIGH, passed=False, message="fail"),
        RuleResult(rule_name="rule3", severity=RuleSeverity.MEDIUM, passed=True, message="pass"),
        RuleResult(rule_name="rule4", severity=RuleSeverity.LOW, passed=False, message="fail"),
    ]

    summary = auditor.get_audit_summary()

    assert summary["total"] == 4
    assert summary["passed"] == 2
    assert summary["failed"] == 2
    assert summary["by_severity"][RuleSeverity.CRITICAL.name]["passed"] == 1
    assert summary["by_severity"][RuleSeverity.HIGH.name]["failed"] == 1
    assert summary["by_severity"][RuleSeverity.MEDIUM.name]["passed"] == 1
    assert summary["by_severity"][RuleSeverity.LOW.name]["failed"] == 1


async def test_get_audit_summary_all_passed():
    """Test audit summary when all rules pass.

    Verifies that:
    - All rules are counted as passed
    - Failed count is zero
    """
    auditor = MCPAuditor()
    auditor.results = [
        RuleResult(rule_name="rule1", severity=RuleSeverity.HIGH, passed=True, message="pass"),
        RuleResult(rule_name="rule2", severity=RuleSeverity.MEDIUM, passed=True, message="pass"),
    ]

    summary = auditor.get_audit_summary()

    assert summary["total"] == 2
    assert summary["passed"] == 2
    assert summary["failed"] == 0


async def test_get_audit_summary_all_failed():
    """Test audit summary when all rules fail.

    Verifies that:
    - All rules are counted as failed
    - Passed count is zero
    """
    auditor = MCPAuditor()
    auditor.results = [
        RuleResult(rule_name="rule1", severity=RuleSeverity.HIGH, passed=False, message="fail"),
        RuleResult(rule_name="rule2", severity=RuleSeverity.MEDIUM, passed=False, message="fail"),
    ]

    summary = auditor.get_audit_summary()

    assert summary["total"] == 2
    assert summary["passed"] == 0
    assert summary["failed"] == 2


async def test_collect_transport_metadata_with_none_client(caplog):
    """Test error handling when client is None in _collect_transport_metadata.

    Verifies that:
    - Error is logged when mcp_client is None
    - Method returns early without crashing
    """
    auditor = MCPAuditor()
    auditor.mcp_client = None

    await auditor._collect_transport_metadata()

    assert "No MCP client to audit" in caplog.text


async def test_auditor_transport_metadata_collection():
    """Test that transport metadata is properly collected.

    Verifies that:
    - Transport type is collected from client
    - URL is collected
    - Connection time is collected
    """

    class InitResult:
        def __init__(self) -> None:
            super().__init__()
            self.protocol_version = "2025-06-18"
            self.server_info = type("Impl", (), {"name": "n", "title": "t", "version": "1"})()
            self.capabilities = None
            self.instructions = None

    auditor = MCPAuditor()
    auditor.rules = []

    with patch.object(MCPAuditor, "_probe_tls_version", AsyncMock(return_value="TLSv1.3")):
        await auditor.audit(DummyClient(InitResult(), url="https://example.com/mcp", transport_type="sse"))

    assert auditor.audit_data.transport_type == "sse"
    assert auditor.audit_data.url == "https://example.com/mcp"
    assert auditor.audit_data.connection_time_ms == 100


async def test_probe_tls_version_returns_negotiated_version():
    """Probe returns the version negotiated on the TLS connection."""
    ssl_object = MagicMock()
    ssl_object.version.return_value = "TLSv1.3"
    writer = MagicMock()
    writer.get_extra_info.return_value = ssl_object

    with patch("mcpscore.mcp_auditor.asyncio.open_connection", AsyncMock(return_value=(MagicMock(), writer))):
        version = await MCPAuditor._probe_tls_version("https://example.com/mcp")

    assert version == "TLSv1.3"
    writer.get_extra_info.assert_called_once_with("ssl_object")
    writer.close.assert_called_once()


async def test_probe_tls_version_no_ssl_object():
    """Probe returns None when the transport exposes no ssl_object."""
    writer = MagicMock()
    writer.get_extra_info.return_value = None

    with patch("mcpscore.mcp_auditor.asyncio.open_connection", AsyncMock(return_value=(MagicMock(), writer))):
        version = await MCPAuditor._probe_tls_version("https://example.com/mcp")

    assert version is None
    writer.close.assert_called_once()


async def test_probe_tls_version_connection_error_returns_none(caplog):
    """Probe failures are logged and yield None instead of raising."""
    with (
        caplog.at_level(logging.INFO),
        patch("mcpscore.mcp_auditor.asyncio.open_connection", AsyncMock(side_effect=OSError("refused"))),
    ):
        version = await MCPAuditor._probe_tls_version("https://example.com/mcp")

    assert version is None
    assert "Could not probe TLS version" in caplog.text


async def test_probe_tls_version_invalid_url_returns_none():
    """Probe returns None for URLs without a hostname."""
    version = await MCPAuditor._probe_tls_version("https://")
    assert version is None


async def test_auditor_stamps_rule_id_on_results():
    """Every result carries the stable rule_id of the rule that produced it.

    Rules construct RuleResult without a rule_id; the auditor stamps it so
    machine consumers (JSON reports, acceptance snapshots) can key on it.
    """
    auditor = MCPAuditor()
    auditor.rules = [DummyRule(passed=True, severity=RuleSeverity.HIGH)]

    await auditor.audit(DummyClient(None))

    assert len(auditor.results) == 1
    assert auditor.results[0].rule_id == "dummy_rule"


def test_rule_result_to_dict():
    """RuleResult.to_dict() serializes all fields with severity name and value."""
    result = RuleResult(
        rule_name="dummy",
        severity=RuleSeverity.MEDIUM,
        passed=False,
        message="msg",
        details={"key": "value"},
        rule_id="dummy_rule",
    )

    assert result.to_dict() == {
        "rule_id": "dummy_rule",
        "rule_name": "dummy",
        "severity": "MEDIUM",
        "severity_value": 2,
        "passed": False,
        "message": "msg",
        "details": {"key": "value"},
    }


async def test_get_audit_report():
    """get_audit_report() bundles score, summary, and per-rule results."""
    auditor = MCPAuditor()
    auditor.rules = [
        DummyRule(passed=True, severity=RuleSeverity.HIGH),
        DummyRule(passed=False, severity=RuleSeverity.MEDIUM),
    ]

    score, max_score = await auditor.audit(DummyClient(None))
    report = auditor.get_audit_report()

    assert report["score"] == score
    assert report["max_score"] == max_score
    assert report["summary"] == auditor.get_audit_summary()
    assert len(report["results"]) == 2
    assert all(res["rule_id"] == "dummy_rule" for res in report["results"])
    assert report["results"][0]["passed"] is True
    assert report["results"][1]["passed"] is False
    assert report["incomplete_listings"] == []
    assert report["server_info"] is None


async def test_stale_client_markers_do_not_leak_into_unattempted_listings():
    """A reused client's leftover incomplete markers must not indict listings this audit never fetched.

    MCPClient.incomplete_listings accumulates for the client's lifetime; only
    the listing a collect step just attempted may be read from it. (PR #63
    Bugbot finding: capability-absent listings inherited stale markers.)
    """
    auditor = MCPAuditor()
    client = DummyClient(None, tools=[])
    client.incomplete_listings = {"resources"}  # stale marker from a previous audit on this client
    auditor.mcp_client = client

    await auditor._collect_tools()

    assert "resources" not in auditor.audit_data.incomplete_listings


async def test_session_cursor_probes_replace_stateless_evidence_for_declared_capabilities():
    """The initialized session is authoritative for stateful pagination checks."""
    auditor = MCPAuditor()
    auditor.audit_data.capabilities = type(
        "Caps",
        (),
        {"tools": {}, "resources": {}, "prompts": None},
    )()
    auditor.audit_data.probes = {
        PROBE_TOOLS_INVALID_CURSOR: ProbeResult(
            PROBE_TOOLS_INVALID_CURSOR,
            ProbeOutcome.UNSUPPORTED,
        ),
    }
    client = MagicMock()
    client.probe_invalid_cursors = AsyncMock(
        return_value={
            PROBE_TOOLS_INVALID_CURSOR: ProbeResult(
                PROBE_TOOLS_INVALID_CURSOR,
                ProbeOutcome.SUPPORTED,
                {"error_code": -32602},
            )
        }
    )
    auditor.mcp_client = client

    await auditor._collect_session_cursor_probes()

    client.probe_invalid_cursors.assert_awaited_once_with(
        {
            "tools": PROBE_TOOLS_INVALID_CURSOR,
            "resources": PROBE_RESOURCES_INVALID_CURSOR,
            "resource_templates": PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
        }
    )
    assert auditor.audit_data.probes[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.SUPPORTED


async def test_session_cursor_probes_need_capabilities_evidence_and_runner():
    """Missing audit evidence or an older injected client leaves raw probes untouched."""
    auditor = MCPAuditor()
    original = {
        PROBE_PROMPTS_INVALID_CURSOR: ProbeResult(
            PROBE_PROMPTS_INVALID_CURSOR,
            ProbeOutcome.UNSUPPORTED,
        )
    }
    auditor.audit_data.probes = original
    auditor.mcp_client = object()  # type: ignore[assignment]

    await auditor._collect_session_cursor_probes()

    assert auditor.audit_data.probes == original


async def test_report_surfaces_incomplete_listings():
    """A broken pagination is explicit report evidence, not just a skip reason."""
    auditor = MCPAuditor()
    auditor.rules = [DummyRule(passed=True, severity=RuleSeverity.HIGH)]

    await auditor.audit(DummyClient(None))
    auditor.audit_data.incomplete_listings = frozenset({"tools", "prompts"})
    report = auditor.get_audit_report()

    assert report["incomplete_listings"] == ["prompts", "tools"]


def _auth_metadata_probe(**details: Any) -> dict[str, ProbeResult]:
    return {PROBE_AUTH_METADATA: ProbeResult(PROBE_AUTH_METADATA, ProbeOutcome.SUPPORTED, details=details)}


@pytest.mark.parametrize(
    ("profile", "jwt_bearer", "has_issue"),
    [(True, True, False), (True, False, True), (False, True, False), (False, False, False)],
    ids=["advertised", "profile-without-grant", "grant-only", "neither"],
)
async def test_report_enterprise_managed_auth(profile: bool, jwt_bearer: bool, has_issue: bool):
    """The ID-JAG facts come from the authorization server metadata and never touch the score."""
    auditor = MCPAuditor()
    auditor.rules = [DummyRule(passed=True, severity=RuleSeverity.HIGH)]
    await auditor.audit(DummyClient(None))
    score = (auditor.score, auditor.max_score)
    auditor.audit_data.probes = _auth_metadata_probe(
        auth_server_issuer="https://auth.example",
        auth_server_metadata_present=True,
        auth_server_id_jag_profile=profile,
        auth_server_jwt_bearer_grant=jwt_bearer,
    )

    facts = auditor.get_audit_report()["enterprise_managed_auth"]

    assert facts["authorization_server"] == "https://auth.example"
    assert facts["id_jag_advertised"] is profile
    assert facts["jwt_bearer_grant"] is jwt_bearer
    assert (facts["issue"] is not None) is has_issue
    assert "§7.2" in facts["basis"]
    assert (auditor.score, auditor.max_score) == score


@pytest.mark.parametrize(
    "probes",
    [None, {}, _auth_metadata_probe(auth_server_issuer="https://auth.example", auth_server_metadata_present=False)],
    ids=["no-probes", "no-auth-probe", "metadata-missing"],
)
async def test_report_enterprise_managed_auth_absent(probes: dict | None):
    """Without authorization server metadata there is nothing to report."""
    auditor = MCPAuditor()
    auditor.rules = [DummyRule(passed=True, severity=RuleSeverity.HIGH)]
    await auditor.audit(DummyClient(None))
    auditor.audit_data.probes = probes

    assert auditor.get_audit_report()["enterprise_managed_auth"] is None


class CitedRule(DummyRule):
    """Dummy rule with a class-level basis, optionally self-citing in details."""

    rule_id = "cited_rule"
    basis = "MCP 2025-11-25 Example §Section (test citation)"

    def __init__(self, *, inline_basis: str | None = None) -> None:
        super().__init__(passed=True, severity=RuleSeverity.LOW)
        self._inline_basis = inline_basis

    def check(self, audit_data: AuditData) -> RuleResult:
        details = {"basis": self._inline_basis} if self._inline_basis else None
        return RuleResult(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=True,
            message="msg",
            details=details,
        )


async def test_basis_is_injected_into_result_details():
    """The class-level citation reaches the report even when a check sets no details."""
    auditor = MCPAuditor()
    auditor.rules = [CitedRule()]

    await auditor.audit(DummyClient(None))

    details = auditor.results[0].details
    assert details is not None
    assert details["basis"] == "MCP 2025-11-25 Example §Section (test citation)"


async def test_inline_basis_is_never_overridden():
    """A check's own details["basis"] (the auth-rule pattern) wins over the class attribute."""
    auditor = MCPAuditor()
    auditor.rules = [CitedRule(inline_basis="RFC 0000 §1 (inline)")]

    await auditor.audit(DummyClient(None))

    assert auditor.results[0].details["basis"] == "RFC 0000 §1 (inline)"


def test_fresh_auditor_report_before_any_audit():
    """get_audit_report() on a never-run auditor must not raise.

    Regression: readiness_promoted was set only in _reset_run_state, which
    __init__ does not call — a fresh auditor raised AttributeError.
    """
    report = MCPAuditor().get_audit_report()
    assert report["score"] == 0
    assert report["readiness"]["counted_in_main"] is False


class TestThrottledReport:
    """The report says, at the top, what the server's throttling left unobserved."""

    async def test_an_audit_keeps_its_interruptions_after_its_task_returns(self) -> None:
        import asyncio

        from mcpscore import pacing

        auditor = MCPAuditor()
        auditor.rules = []

        async def probes_cut_off_mid_retry() -> None:
            pacer = pacing._current_pacer.get()
            assert pacer is not None
            pacer.note_interrupted(429)

        async def paced_audit() -> None:
            pacing.start_throttle_pacing()
            await auditor.audit(DummyClient(None))

        with patch.object(auditor, "_collect_probes", probes_cut_off_mid_retry):
            await asyncio.create_task(paced_audit())

        assert pacing._current_pacer.get() is None
        report = auditor.throttled_report()
        assert report is not None
        assert report["interrupted"] == 1

    def test_counts_requests_cut_off_while_retrying(self) -> None:
        auditor = MCPAuditor()
        assert auditor.throttled_report() is None

        auditor.throttle_interruptions = [429, 503]

        assert auditor.throttled_report() == {
            "probes": 0,
            "listings": [],
            "calls": 0,
            "interrupted": 2,
            "statuses": [429, 503],
        }

    def test_counts_throttled_probes_and_listings_with_their_statuses(self) -> None:
        from mcpscore.probes import ProbeOutcome, ProbeResult, throttled_result
        from mcpscore.skills import SkillsEvidence

        auditor = MCPAuditor()
        auditor.audit_data.probes = {
            "a": throttled_result("a", 429),
            "b": throttled_result("b", 503),
            "c": ProbeResult("c", ProbeOutcome.ERROR, {"exception": "TimeoutError"}),
            "d": ProbeResult("d", ProbeOutcome.SUPPORTED, {"http_status": 429}),
        }
        auditor.audit_data.listing_errors = {
            "tools": {"outcome": "rpc_error", "error_code": -32603, "http_status": 429},
            "prompts": {"outcome": "timeout"},
        }
        auditor.audit_data.skills = SkillsEvidence(list_error={"outcome": "throttled", "http_status": 408})

        assert auditor.throttled_report() == {
            "probes": 2,
            "listings": ["skills", "tools"],
            "calls": 0,
            "interrupted": 0,
            "statuses": [408, 429, 503],
        }
        assert auditor.get_audit_report()["throttled"] == auditor.throttled_report()

    @pytest.mark.parametrize(
        "evidence",
        [
            {"list_page_error": {"outcome": "throttled", "http_status": 429}},
            {"stateless_list": {"error": {"outcome": "throttled", "http_status": 429}}},
            {
                "list_error": {"outcome": "throttled", "http_status": 429},
                "stateless_list": {"error": {"outcome": "throttled", "http_status": 429}},
            },
        ],
        ids=["later-page", "stateless-first-page", "both-recorded"],
    )
    def test_a_throttled_skills_listing_is_counted_once_wherever_it_was_recorded(self, evidence) -> None:
        from mcpscore.skills import SkillsEvidence

        auditor = MCPAuditor()
        auditor.audit_data.skills = SkillsEvidence(**evidence)

        assert auditor.throttled_report() == {
            "probes": 0,
            "listings": ["skills"],
            "calls": 0,
            "interrupted": 0,
            "statuses": [429],
        }

    def test_counts_throttled_skills_and_apps_calls(self) -> None:
        from mcpscore.apps import AppsEvidence, UiRead
        from mcpscore.skills import DirectoryRead, SkillFile, SkillGet, SkillsEvidence

        throttled = {"outcome": "throttled", "http_status": 429}
        auditor = MCPAuditor()
        auditor.audit_data.skills = SkillsEvidence(
            entries=[],
            gets=[SkillGet("skill://a", error=throttled), SkillGet("skill://b", error={"outcome": "rpc_error"})],
            directory_reads=[
                DirectoryRead("skill://a/", "skill_root", error={"outcome": "throttled", "http_status": 503})
            ],
            files={"skill://a/SKILL.md": SkillFile("skill://a/SKILL.md", error="throttled", http_status=429)},
        )
        auditor.audit_data.apps = AppsEvidence(reads={"ui://x": UiRead("ui://x", error=throttled)})

        assert auditor.throttled_report() == {
            "probes": 0,
            "listings": [],
            "calls": 4,
            "interrupted": 0,
            "statuses": [429, 503],
        }

    def test_counts_the_unknown_skill_get_and_later_directory_pages(self) -> None:
        from mcpscore.skills import DirectoryRead, SkillGet, SkillsEvidence

        throttled = {"outcome": "throttled", "http_status": 429}
        auditor = MCPAuditor()
        auditor.audit_data.skills = SkillsEvidence(
            entries=[],
            unknown_get=SkillGet("skill://nope", error=throttled),
            directory_reads=[DirectoryRead("skill://a/", "skill_root", resources=[], page_error=throttled)],
        )

        assert auditor.throttled_report() == {
            "probes": 0,
            "listings": [],
            "calls": 2,
            "interrupted": 0,
            "statuses": [429],
        }

    def test_an_unthrottled_audit_reports_none(self) -> None:
        from mcpscore.probes import ProbeOutcome, ProbeResult

        auditor = MCPAuditor()
        auditor.audit_data.probes = {"a": ProbeResult("a", ProbeOutcome.ERROR, {"http_status": 500})}
        assert auditor.throttled_report() is None
