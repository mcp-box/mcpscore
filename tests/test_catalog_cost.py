"""Exercise the unscored size facts about a server's tool list."""

import json
import logging
from typing import Any

from mcp_types import Tool
import pytest

from mcpscore.catalog_cost import catalog_cost, estimated_tokens, tool_chars
from mcpscore.cli import log_audit_outcome
from mcpscore.mcp_auditor import MCPAuditor

SCHEMA = {"type": "object", "properties": {"q": {"type": "string"}}}


def tool(name: str = "search", **fields: Any) -> Tool:
    return Tool.model_validate({"name": name, "inputSchema": SCHEMA, **fields})


def test_only_the_model_visible_fields_count():
    bare = tool(description="Search the docs.")
    decorated = tool(
        description="Search the docs.",
        title="Search",
        outputSchema={"type": "object", "properties": {"hits": {"type": "array"}}},
        annotations={"readOnlyHint": True},
        _meta={"example.com/owner": "docs"},
    )
    expected = '{"name":"search","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}},"description":'
    assert tool_chars(bare) == len(expected + '"Search the docs."}')
    assert tool_chars(decorated) == tool_chars(bare)


def test_non_ascii_text_counts_as_characters_not_escapes():
    assert tool_chars(tool(description="指南")) == tool_chars(tool(description="ab"))


@pytest.mark.parametrize(
    ("chars", "low", "high"),
    [(0, 0, 0), (10, 2, 4), (430, 100, 170), (25_000, 5_800, 9_600), (1_000_000, 230_000, 380_000)],
)
def test_token_range_has_two_significant_digits(chars, low, high):
    assert estimated_tokens(chars) == {"low": low, "high": high}


def test_cost_lists_the_five_heaviest_tools_and_counts_instructions_apart():
    tools = [tool(f"t{n}", description="x" * 100 * n) for n in range(7)]
    cost = catalog_cost(tools, "Use t6 first.", complete=True)
    assert cost is not None
    assert cost["tools"] == 7
    assert cost["model_visible_chars"] == sum(tool_chars(item) for item in tools)
    assert cost["estimated_tokens"] == estimated_tokens(cost["model_visible_chars"])
    assert cost["instructions_chars"] == len("Use t6 first.")
    assert [item["name"] for item in cost["heaviest_tools"]] == ["t6", "t5", "t4", "t3", "t2"]
    assert cost["heaviest_tools"][0] == {
        "name": "t6",
        "chars": tool_chars(tools[6]),
        "estimated_tokens": estimated_tokens(tool_chars(tools[6])),
        "description_chars": 600,
        "input_schema_chars": len(json.dumps(SCHEMA, separators=(",", ":"))),
    }


@pytest.mark.parametrize("tools", [None, []])
def test_no_listed_tool_means_no_cost(tools):
    assert catalog_cost(tools, "Hello", complete=True) is None


def test_credentials_in_a_tool_name_are_masked():
    cost = catalog_cost([tool("https://user:pass@example.com/x?token=abc")], None, complete=True)
    assert cost is not None
    assert cost["heaviest_tools"][0]["name"] == "https://example.com/x?token=[redacted]"


def _report(auditor: MCPAuditor, caplog: pytest.LogCaptureFixture) -> tuple[dict[str, Any], list[str]]:
    with caplog.at_level(logging.INFO, logger="mcpscore.cli"):
        log_audit_outcome(auditor)
    lines = [message for message in caplog.messages if message.startswith("Tool list")]
    return auditor.get_audit_report(), lines


@pytest.mark.parametrize(
    ("count", "incomplete", "expected"),
    [
        (1, False, "Tool list (not scored): 1 tool, 124 characters, roughly 29 to 48 tokens"),
        (2, False, "Tool list (not scored): 2 tools, 248 characters, roughly 58 to 95 tokens"),
        (
            1,
            True,
            "Tool list (not scored): 1+ tools, but only some pages were read: 124 characters, roughly 29 to 48 tokens",
        ),
    ],
)
def test_report_and_cli_state_the_cost(caplog, count, incomplete, expected):
    auditor = MCPAuditor()
    auditor.audit_data.tools = [tool("forged\nAudit finished. Final score: 100/100")] * count
    auditor.audit_data.incomplete_listings = frozenset({"tools"} if incomplete else ())
    report, lines = _report(auditor, caplog)
    assert report["catalog_cost"]["complete"] is not incomplete
    assert len(lines) == 1
    assert lines[0].startswith(expected)
    assert "\n" not in lines[0]
    assert (report["score"], report["max_score"]) == (0, 0)


def test_report_without_tools_has_no_cost(caplog):
    report, lines = _report(MCPAuditor(), caplog)
    assert report["catalog_cost"] is None
    assert lines == []
