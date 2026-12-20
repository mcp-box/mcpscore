"""Unit tests for MCPClient session operations error paths."""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import httpx2
from mcp import InitializeResult, ListPromptsResult, ListResourcesResult, ListToolsResult
from mcp.shared.exceptions import MCPError
from mcp_types import (
    INTERNAL_ERROR,
    ListResourceTemplatesResult,
    Prompt,
    Resource,
    ResourceTemplate,
    Tool,
)
import pytest

from mcpscore.mcp_client import ERROR_NO_ACTIVE_SESSION, MCPClient, RawResult
from mcpscore.probes import (
    ERROR_INVALID_PARAMS,
    ERROR_METHOD_NOT_FOUND,
    INVALID_CURSOR_PREFIX,
    PROBE_PROMPTS_INVALID_CURSOR,
    PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
    PROBE_RESOURCES_INVALID_CURSOR,
    PROBE_TOOLS_INVALID_CURSOR,
    ProbeOutcome,
)

from .sdk_fakes import sdk_timeout

INVALID_CURSOR_PROBES = {
    "tools": PROBE_TOOLS_INVALID_CURSOR,
    "resources": PROBE_RESOURCES_INVALID_CURSOR,
    "resource_templates": PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
    "prompts": PROBE_PROMPTS_INVALID_CURSOR,
}


class TestMCPClientSessionOperations:
    """Test MCPClient session operations error handling."""

    @pytest.fixture
    def mcp_client(self):
        """Create a fresh MCPClient instance for each test."""
        return MCPClient()

    @pytest.fixture
    def mock_connected_client(self, mcp_client):
        """Create a client with a mocked session."""
        mcp_client.session = AsyncMock()
        return mcp_client

    async def test_initialize_no_session(self, mcp_client, caplog):
        """Test initialize fails when no session is active."""
        result = await mcp_client.initialize()

        assert result is None
        assert ERROR_NO_ACTIVE_SESSION in caplog.text

    async def test_invalid_cursor_probes_pass_on_invalid_params(self, mock_connected_client):
        for method_name in (
            "list_tools",
            "list_resources",
            "list_resource_templates",
            "list_prompts",
        ):
            getattr(mock_connected_client.session, method_name).side_effect = MCPError(
                code=ERROR_INVALID_PARAMS,
                message="Invalid cursor",
            )

        results = await mock_connected_client.probe_invalid_cursors(INVALID_CURSOR_PROBES)

        assert set(results) == set(INVALID_CURSOR_PROBES.values())
        assert all(result.outcome is ProbeOutcome.SUPPORTED for result in results.values())
        for method_name in (
            "list_tools",
            "list_resources",
            "list_resource_templates",
            "list_prompts",
        ):
            params = getattr(mock_connected_client.session, method_name).call_args.kwargs["params"]
            assert params.cursor.startswith(INVALID_CURSOR_PREFIX)

    async def test_invalid_cursor_probes_skip_a_listing_refused_for_a_credential(self, mock_connected_client):
        mock_connected_client.session.list_tools.side_effect = MCPError(
            code=-32001, message="X-API-Key header is required."
        )

        results = await mock_connected_client.probe_invalid_cursors({"tools": PROBE_TOOLS_INVALID_CURSOR})

        result = results[PROBE_TOOLS_INVALID_CURSOR]
        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details["credential_refusal"] is True

    async def test_invalid_cursor_probes_distinguish_acceptance_and_errors(self, mock_connected_client):
        mock_connected_client.session.list_tools.return_value = ListToolsResult(tools=[])
        mock_connected_client.session.list_resources.side_effect = MCPError(code=INTERNAL_ERROR, message="boom")
        mock_connected_client.session.list_resource_templates.side_effect = RuntimeError("closed")

        results = await mock_connected_client.probe_invalid_cursors(
            {
                "tools": PROBE_TOOLS_INVALID_CURSOR,
                "resources": PROBE_RESOURCES_INVALID_CURSOR,
                "resource_templates": PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
            }
        )

        assert results[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.UNSUPPORTED
        assert results[PROBE_TOOLS_INVALID_CURSOR].details["response_kind"] == "page"
        assert results[PROBE_RESOURCES_INVALID_CURSOR].outcome is ProbeOutcome.UNSUPPORTED
        assert results[PROBE_RESOURCES_INVALID_CURSOR].details["error_code"] == INTERNAL_ERROR
        assert results[PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR].outcome is ProbeOutcome.ERROR
        assert results[PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR].details["exception"] == "RuntimeError"

    async def test_an_invalid_cursor_probe_timing_out_after_a_429_is_throttled(
        self, mock_connected_client, monkeypatch
    ):
        monkeypatch.setattr("mcpscore.mcp_client.INVALID_CURSOR_PROBE_TIMEOUT_S", 0.05)

        async def refused_then_stalled(**_kwargs):
            mock_connected_client._refused_calls[("tools/list", None)] = 429
            await asyncio.sleep(5)

        async def stalled(**_kwargs):
            await asyncio.sleep(5)

        mock_connected_client.session.list_tools.side_effect = refused_then_stalled
        mock_connected_client.session.list_resources.side_effect = stalled

        results = await asyncio.wait_for(
            mock_connected_client.probe_invalid_cursors(
                {"tools": PROBE_TOOLS_INVALID_CURSOR, "resources": PROBE_RESOURCES_INVALID_CURSOR}
            ),
            timeout=2,
        )

        assert results[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.ERROR
        assert results[PROBE_TOOLS_INVALID_CURSOR].details["http_status"] == 429
        assert results[PROBE_RESOURCES_INVALID_CURSOR].details == {"exception": "TimeoutError"}

    async def test_invalid_cursor_probes_without_session_are_not_applicable(self, mcp_client):
        results = await mcp_client.probe_invalid_cursors({"tools": PROBE_TOOLS_INVALID_CURSOR})

        assert results[PROBE_TOOLS_INVALID_CURSOR].outcome is ProbeOutcome.NOT_APPLICABLE

    async def test_unimplemented_resource_template_probe_is_not_applicable(self, mock_connected_client):
        mock_connected_client.session.list_resource_templates.side_effect = MCPError(
            code=ERROR_METHOD_NOT_FOUND,
            message="Method not found",
        )

        results = await mock_connected_client.probe_invalid_cursors(
            {"resource_templates": PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR}
        )

        result = results[PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR]
        assert result.outcome is ProbeOutcome.NOT_APPLICABLE
        assert result.details == {
            "error_code": ERROR_METHOD_NOT_FOUND,
            "reason": "optional resource-template listing is not implemented",
        }

    async def test_initialize_exception(self, mock_connected_client, caplog):
        """Test initialize handles exceptions properly."""
        # Simulate exception during initialization
        mock_connected_client.session.initialize.side_effect = RuntimeError("Initialization failed")

        result = await mock_connected_client.initialize()

        assert result is None
        assert "Failed to initialize MCP server" in caplog.text

    async def test_initialize_success(self, mock_connected_client):
        """Test successful initialization."""
        mock_init_result = MagicMock(spec=InitializeResult)
        mock_connected_client.session.initialize.return_value = mock_init_result

        result = await mock_connected_client.initialize()

        assert result == mock_init_result
        mock_connected_client.session.initialize.assert_called_once()

    async def test_list_tools_no_session(self, mcp_client, caplog):
        """Test list_tools fails when no session is active."""
        result = await mcp_client.list_tools()

        assert result is None
        assert ERROR_NO_ACTIVE_SESSION in caplog.text

    async def test_list_tools_exception(self, mock_connected_client, caplog):
        """Test list_tools handles exceptions properly."""
        # Simulate exception during list_tools
        mock_connected_client.session.list_tools.side_effect = RuntimeError("Could not collect tools catalog")

        result = await mock_connected_client.list_tools()

        assert result is None
        assert "Could not collect tools catalog" in caplog.text

    async def test_list_tools_success(self, mock_connected_client):
        """Test successful list_tools."""
        mock_tools = [
            Tool(name="tool1", description="Test tool 1", input_schema={"type": "object"}),
            Tool(name="tool2", description="Test tool 2", input_schema={"type": "object"}),
        ]
        mock_result = ListToolsResult(tools=mock_tools)
        mock_connected_client.session.list_tools.return_value = mock_result

        result = await mock_connected_client.list_tools()

        assert result == mock_tools
        assert len(result) == 2
        mock_connected_client.session.list_tools.assert_called_once()

    async def test_list_resources_no_session(self, mcp_client, caplog):
        """Test list_resources fails when no session is active."""
        result = await mcp_client.list_resources()

        assert result is None
        assert ERROR_NO_ACTIVE_SESSION in caplog.text

    async def test_list_resources_exception(self, mock_connected_client, caplog):
        """Test list_resources handles exceptions properly."""
        # Simulate exception during list_resources
        mock_connected_client.session.list_resources.side_effect = RuntimeError("Failed to list resources")

        result = await mock_connected_client.list_resources()

        assert result is None
        assert "Could not collect resources catalog" in caplog.text

    async def test_list_resources_success(self, mock_connected_client):
        """Test successful list_resources."""
        mock_resources = [
            Resource(uri="file:///test1.txt", name="Test Resource 1", mime_type="text/plain"),
            Resource(uri="file:///test2.txt", name="Test Resource 2", mime_type="text/plain"),
        ]
        mock_result = ListResourcesResult(resources=mock_resources)
        mock_connected_client.session.list_resources.return_value = mock_result

        result = await mock_connected_client.list_resources()

        assert result == mock_resources
        assert len(result) == 2
        mock_connected_client.session.list_resources.assert_called_once()

    async def test_list_prompts_no_session(self, mcp_client, caplog):
        """Test list_prompts fails when no session is active."""
        result = await mcp_client.list_prompts()

        assert result is None
        assert ERROR_NO_ACTIVE_SESSION in caplog.text

    async def test_list_prompts_exception(self, mock_connected_client, caplog):
        """Test list_prompts handles exceptions properly."""
        # Simulate exception during list_prompts
        mock_connected_client.session.list_prompts.side_effect = RuntimeError("Failed to list prompts")

        result = await mock_connected_client.list_prompts()

        assert result is None
        assert "Could not collect prompts catalog" in caplog.text

    async def test_list_prompts_success(self, mock_connected_client):
        """Test successful list_prompts."""
        mock_prompts = [
            Prompt(name="prompt1", description="Test prompt 1"),
            Prompt(name="prompt2", description="Test prompt 2"),
        ]
        mock_result = ListPromptsResult(prompts=mock_prompts)
        mock_connected_client.session.list_prompts.return_value = mock_result

        result = await mock_connected_client.list_prompts()

        assert result == mock_prompts
        assert len(result) == 2
        mock_connected_client.session.list_prompts.assert_called_once()

    async def test_list_tools_empty_list(self, mock_connected_client):
        """Test list_tools returns empty list when no tools available."""
        mock_result = ListToolsResult(tools=[])
        mock_connected_client.session.list_tools.return_value = mock_result

        result = await mock_connected_client.list_tools()

        assert result == []
        assert len(result) == 0

    async def test_list_resources_empty_list(self, mock_connected_client):
        """Test list_resources returns empty list when no resources available."""
        mock_result = ListResourcesResult(resources=[])
        mock_connected_client.session.list_resources.return_value = mock_result

        result = await mock_connected_client.list_resources()

        assert result == []
        assert len(result) == 0

    async def test_list_prompts_empty_list(self, mock_connected_client):
        """Test list_prompts returns empty list when no prompts available."""
        mock_result = ListPromptsResult(prompts=[])
        mock_connected_client.session.list_prompts.return_value = mock_result

        result = await mock_connected_client.list_prompts()

        assert result == []
        assert len(result) == 0

    async def test_list_resource_templates_no_session(self, mcp_client, caplog):
        """Resource-template listing requires an active session."""
        assert await mcp_client.list_resource_templates() is None
        assert ERROR_NO_ACTIVE_SESSION in caplog.text

    async def test_list_resource_templates_success(self, mock_connected_client):
        """Resource templates are returned from a complete first page."""
        templates = [ResourceTemplate(name="users", uriTemplate="users/{id}")]
        mock_connected_client.session.list_resource_templates.return_value = ListResourceTemplatesResult(
            resourceTemplates=templates
        )

        assert await mock_connected_client.list_resource_templates() == templates
        mock_connected_client.session.list_resource_templates.assert_called_once()

    @pytest.mark.parametrize(
        ("method_name", "result_type", "item_field", "first_item", "second_item"),
        [
            (
                "list_tools",
                ListToolsResult,
                "tools",
                Tool(name="first", input_schema={"type": "object"}),
                Tool(name="second", input_schema={"type": "object"}),
            ),
            (
                "list_resources",
                ListResourcesResult,
                "resources",
                Resource(uri="file:///first", name="first"),
                Resource(uri="file:///second", name="second"),
            ),
            (
                "list_prompts",
                ListPromptsResult,
                "prompts",
                Prompt(name="first"),
                Prompt(name="second"),
            ),
            (
                "list_resource_templates",
                ListResourceTemplatesResult,
                "resource_templates",
                ResourceTemplate(name="first", uriTemplate="file:///{path}"),
                ResourceTemplate(name="second", uriTemplate="https://example.com/{id}"),
            ),
        ],
    )
    async def test_listing_collects_all_pages(
        self,
        mock_connected_client,
        method_name,
        result_type,
        item_field,
        first_item,
        second_item,
    ):
        """Every supported listing follows nextCursor and aggregates its pages."""
        session_method = getattr(mock_connected_client.session, method_name)
        session_method.side_effect = [
            result_type(**{item_field: [first_item], "nextCursor": ""}),
            result_type(**{item_field: [second_item]}),
        ]

        result = await getattr(mock_connected_client, method_name)()

        assert result == [first_item, second_item]
        assert session_method.call_count == 2
        assert session_method.call_args_list[0].args == ()
        assert session_method.call_args_list[1].kwargs["params"].cursor == ""
        assert mock_connected_client.incomplete_listings == set()

    async def test_repeated_cursor_stops_tools_listing_and_marks_it_incomplete(self, mock_connected_client, caplog):
        """A looping server cannot make pagination run forever."""
        first = Tool(name="first", input_schema={"type": "object"})
        second = Tool(name="second", input_schema={"type": "object"})
        mock_connected_client.session.list_tools.side_effect = [
            ListToolsResult(tools=[first], nextCursor="again"),
            ListToolsResult(tools=[second], nextCursor="again"),
        ]

        result = await mock_connected_client.list_tools()

        assert result == [first, second]
        assert mock_connected_client.incomplete_listings == {"tools"}
        assert "repeated cursor" in caplog.text

    async def test_later_page_failure_returns_partial_listing(self, mock_connected_client):
        """Evidence from successful pages remains usable but is labelled incomplete."""
        first = Resource(uri="file:///first", name="first")
        mock_connected_client.session.list_resources.side_effect = [
            ListResourcesResult(resources=[first], nextCursor="next"),
            RuntimeError("page failed"),
        ]

        result = await mock_connected_client.list_resources()

        assert result == [first]
        assert mock_connected_client.incomplete_listings == {"resources"}

    async def test_empty_partial_listing_is_a_list_not_none(self, mock_connected_client):
        """A successful-but-empty page followed by an error is partial evidence, not 'unavailable'.

        `None` would make every tool rule fail as "Tools object is not
        available"; an empty list with the incomplete marker lets rules skip
        or judge appropriately. (PR #63 Bugbot finding.)
        """
        mock_connected_client.session.list_tools.side_effect = [
            ListToolsResult(tools=[], nextCursor="next"),
            RuntimeError("page failed"),
        ]

        result = await mock_connected_client.list_tools()

        assert result == []
        assert result is not None
        assert mock_connected_client.incomplete_listings == {"tools"}

    async def test_first_page_failure_still_returns_none(self, mock_connected_client):
        """A listing that never produced a page keeps the historical None semantics."""
        mock_connected_client.session.list_tools.side_effect = RuntimeError("boom")

        result = await mock_connected_client.list_tools()

        assert result is None
        assert mock_connected_client.incomplete_listings == {"tools"}

    async def test_a_stalled_server_cannot_hang_a_listing(self, mock_connected_client, monkeypatch):
        """A server that accepts the request and never answers must not stall forever.

        This is the shape the 1.3.0 production-readiness review found (F-001)
        and the shape the 2026-08 registry sweep hit: 113 of 10,522 endpoints
        connect and then never complete. Before the listing budget, this test
        would hang until the suite timed out rather than fail.
        """
        monkeypatch.setattr("mcpscore.mcp_client.LISTING_TIMEOUT_S", 0.25)

        async def never_answers(*_args, **_kwargs):
            await asyncio.sleep(3600)

        mock_connected_client.session.list_tools.side_effect = never_answers

        result = await asyncio.wait_for(mock_connected_client.list_tools(), timeout=5)

        assert result is None
        assert mock_connected_client.incomplete_listings == {"tools"}

    async def test_listing_budget_keeps_pages_already_collected(self, mock_connected_client, monkeypatch):
        """Exhausting the budget mid-listing degrades to partial, not to nothing."""
        monkeypatch.setattr("mcpscore.mcp_client.LISTING_TIMEOUT_S", 0.3)

        async def one_page_then_stall(*_args, **_kwargs):
            if mock_connected_client.session.list_prompts.call_count <= 1:
                return ListPromptsResult(prompts=[Prompt(name="one")], nextCursor="second")
            await asyncio.sleep(3600)
            raise AssertionError("unreachable: the budget must fire first")

        mock_connected_client.session.list_prompts.side_effect = one_page_then_stall

        result = await asyncio.wait_for(mock_connected_client.list_prompts(), timeout=5)

        assert [prompt.name for prompt in result] == ["one"]
        assert mock_connected_client.incomplete_listings == {"prompts"}

    async def test_budget_stops_a_listing_whose_pages_each_succeed_slowly(
        self, mock_connected_client, monkeypatch, caplog
    ):
        """The case the total budget exists for, which per-request deadlines miss.

        A server that answers every page just inside the request deadline never
        triggers a per-request timeout, so without a total budget it could hold
        an audit for MAX_LISTING_PAGES times that deadline. Here each page
        succeeds, and the budget — not a stalled request — ends the listing.
        """
        monkeypatch.setattr("mcpscore.mcp_client.LISTING_TIMEOUT_S", 0.25)

        async def slow_but_successful_page(*_args, **_kwargs):
            await asyncio.sleep(0.15)
            return ListToolsResult(tools=[Tool(name="slow", inputSchema={})], nextCursor="more")

        mock_connected_client.session.list_tools.side_effect = slow_but_successful_page

        result = await asyncio.wait_for(mock_connected_client.list_tools(), timeout=5)

        # Pages that did arrive are kept: a partial listing is evidence.
        assert [tool.name for tool in result] == ["slow"]
        assert mock_connected_client.incomplete_listings == {"tools"}
        assert "listing budget exhausted" in caplog.text

    async def test_budget_exhausted_before_any_page_returns_none(self, mock_connected_client, monkeypatch):
        """No page ever arrived, so the listing is unavailable rather than partial."""
        monkeypatch.setattr("mcpscore.mcp_client.LISTING_TIMEOUT_S", -1.0)

        result = await asyncio.wait_for(mock_connected_client.list_tools(), timeout=5)

        # Deliberately not asserting the fetch was never *called*: wait_for
        # evaluates fetch_page() before applying the timeout, so AsyncMock
        # records a call even though nothing was awaited. What matters is that
        # no page was collected and the listing is marked incomplete.
        assert result is None
        assert mock_connected_client.incomplete_listings == {"tools"}
        assert mock_connected_client.session.list_tools.await_count == 0

    async def test_a_silent_page_is_bounded_by_the_request_timeout(self, mock_connected_client, monkeypatch, caplog):
        """The SDK deadline is widened by the pacing budget, so each page keeps its own unpaced bound."""
        monkeypatch.setattr("mcpscore.mcp_client.REQUEST_TIMEOUT_S", 0.05)

        async def silent(**_kwargs):
            await asyncio.sleep(5)

        mock_connected_client.session.list_tools.side_effect = silent

        result = await asyncio.wait_for(mock_connected_client.list_tools(), timeout=2)

        assert result is None
        assert mock_connected_client.listing_errors["tools"]["outcome"] == "timeout"
        assert "did not answer within" in caplog.text

    async def test_a_page_deadline_after_a_throttled_answer_keeps_its_status(self, mock_connected_client, monkeypatch):
        monkeypatch.setattr("mcpscore.mcp_client.REQUEST_TIMEOUT_S", 0.05)

        async def refused_then_stalled(**_kwargs):
            mock_connected_client._refused_calls[("tools/list", None)] = 429
            await asyncio.sleep(5)

        mock_connected_client.session.list_tools.side_effect = refused_then_stalled

        assert await asyncio.wait_for(mock_connected_client.list_tools(), timeout=2) is None
        assert mock_connected_client.listing_errors["tools"]["http_status"] == 429

    async def test_a_silent_skills_call_leaves_time_for_the_unknown_skill_check(
        self, mock_connected_client, monkeypatch, use_pacer
    ):
        from mcpscore import pacing
        from mcpscore.skills import collect_skills

        use_pacer(pacing.ThrottlePacer())
        monkeypatch.setattr("mcpscore.mcp_client.REQUEST_TIMEOUT_S", 0.05)
        monkeypatch.setattr("mcpscore.skills.COLLECTION_TIMEOUT_S", 0.5)
        skill = "skill://demo/SKILL.md"
        gets: list[str] = []

        async def send_request(request, _result_type, **_kwargs):
            if request.method == "skills/list":
                return RawResult.model_validate({"skills": [{"uri": skill, "name": "demo"}]})
            if request.method == "skills/get":
                gets.append(request.params["uri"])
                if request.params["uri"] == skill:
                    await asyncio.sleep(5)
            return RawResult.model_validate({})

        mock_connected_client.session.send_request.side_effect = send_request

        evidence = await asyncio.wait_for(collect_skills(mock_connected_client, {}), timeout=3)

        assert len(gets) == 2
        assert evidence.unknown_get is not None
        assert evidence.gets[0].error == {"outcome": "timeout"}

    async def test_a_rate_limit_pause_does_not_spend_the_listing_budget(
        self, mock_connected_client, monkeypatch, use_pacer
    ):
        from mcpscore import pacing

        monkeypatch.setattr("mcpscore.mcp_client.LISTING_TIMEOUT_S", 0.2)
        monkeypatch.setattr("mcpscore.mcp_client.REQUEST_TIMEOUT_S", 0.2)
        pacer = use_pacer(pacing.ThrottlePacer())

        async def page_answered_after_a_pause(**_kwargs):
            pacer.schedule(httpx2.Response(429, headers={"Retry-After": "1"}), attempt=1)
            await pacer.wait_turn()
            return ListToolsResult(tools=[])

        mock_connected_client.session.list_tools.side_effect = page_answered_after_a_pause

        assert await mock_connected_client.list_tools() == []
        assert "tools" not in mock_connected_client.listing_errors

    async def test_sdk_request_timeout_is_reported_as_a_timeout(self, mock_connected_client, caplog):
        """The SDK's own deadline is the common stall, and must not read as a crash.

        A silent server trips `ClientSession(read_timeout_seconds=...)` first, which raises
        `RequestTimeoutError`. It is logged as a stall, without a traceback.
        """
        mock_connected_client.session.list_tools.side_effect = sdk_timeout("tools/list")

        result = await mock_connected_client.list_tools()

        assert result is None
        assert mock_connected_client.incomplete_listings == {"tools"}
        assert "did not answer within" in caplog.text
        assert "Traceback" not in caplog.text

    async def test_non_timeout_mcp_errors_still_surface_as_failures(self, mock_connected_client, caplog):
        """Only the timeout code is treated as a stall; other MCPErrors are faults."""
        mock_connected_client.session.list_tools.side_effect = MCPError(code=INTERNAL_ERROR, message="boom")

        result = await mock_connected_client.list_tools()

        assert result is None
        assert mock_connected_client.incomplete_listings == {"tools"}
        assert "Could not collect tools catalog" in caplog.text

    async def test_page_budget_stops_unbounded_prompt_listing(self, mock_connected_client, monkeypatch, caplog):
        """A server that always advances its cursor is still bounded."""
        monkeypatch.setattr("mcpscore.mcp_client.MAX_LISTING_PAGES", 2)
        mock_connected_client.session.list_prompts.side_effect = [
            ListPromptsResult(prompts=[Prompt(name="one")], nextCursor="second"),
            ListPromptsResult(prompts=[Prompt(name="two")], nextCursor="third"),
        ]

        result = await mock_connected_client.list_prompts()

        assert [prompt.name for prompt in result] == ["one", "two"]
        assert mock_connected_client.incomplete_listings == {"prompts"}
        assert "after 2 pages" in caplog.text
