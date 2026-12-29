"""Exercise the client-compatibility rules at their documented limits."""

import json
from typing import Any

from mcp_types import ServerCapabilities, Tool
import pytest

from mcpscore.catalog_cost import tool_chars
from mcpscore.mcp_auditor import MCPAuditor
from mcpscore.rules import CLIENT_COMPAT_GROUP
from mcpscore.rules.base import SKIP_REASON_INSUFFICIENT_DATA, SKIP_REASON_NOT_APPLICABLE, AuditData, RuleSeverity
from mcpscore.rules.registry import create_all_rules

RULES = {rule.rule_id: rule for rule in create_all_rules() if rule.group_name == CLIENT_COMPAT_GROUP}
NAMES = "client_input_property_names_accepted"
TOOL_NAMES = "client_tool_names_length"
DESCRIPTIONS = "client_tool_descriptions_length"
INSTRUCTIONS = "client_instructions_length"
HINTS = "client_openai_hints_explicit"
TEMPLATE = "client_openai_template_only"
SIZE = "client_catalog_size"
COUNT = "client_tool_count"
TOOL_RULES = [NAMES, TOOL_NAMES, DESCRIPTIONS, HINTS, TEMPLATE, SIZE, COUNT]
ALL_HINTS = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}
URI = "ui://server/app.html"


def tool(name: str = "search", properties: Any = None, **fields: Any) -> Tool:
    schema = {"type": "object", **({"properties": properties} if properties is not None else {})}
    return Tool.model_validate({"name": name, "inputSchema": schema, **fields})


def data(*tools: Tool, **kwargs: Any) -> AuditData:
    return AuditData(capabilities=ServerCapabilities.model_validate({"tools": {}}), tools=list(tools), **kwargs)


def judge(rule_id: str, audit_data: AuditData):
    rule = RULES[rule_id]
    assert rule.skip_reason(audit_data) is None
    return rule.check(audit_data)


def test_group_ids_and_severities():
    assert {rule_id: rule.severity for rule_id, rule in RULES.items()} == {
        NAMES: RuleSeverity.MEDIUM,
        **dict.fromkeys([TOOL_NAMES, DESCRIPTIONS, INSTRUCTIONS, HINTS, TEMPLATE, SIZE, COUNT], RuleSeverity.LOW),
    }
    assert all("https://" in (rule.basis or "") for rule in RULES.values())


@pytest.mark.parametrize("name", ["a", "x" * 64, "user.id", "user-id", "_id", "9"])
def test_accepted_property_names_pass(name):
    assert judge(NAMES, data(tool(properties={name: {}}))).passed


@pytest.mark.parametrize("name", ["", "x" * 65, "user id", "a/b", "$filter", "items[]", "指南", "id\n"])
def test_refused_property_names_fail(name):
    result = judge(NAMES, data(tool(), tool(properties={"ok": {}, name: {}})))
    assert not result.passed
    assert result.details["tools_affected"] == 1
    assert result.details["issues"][0]["entity_index"] == 1
    assert result.details["issues"][0]["path"] == "/inputSchema/properties/" + name.replace("/", "~1")


def test_only_top_level_property_names_are_judged():
    nested = {"filter": {"type": "object", "properties": {"$gt": {"type": "number"}}}}
    assert judge(NAMES, data(tool(properties=nested))).passed


@pytest.mark.parametrize("schema", [{"type": "object", "properties": []}, {"type": "object"}, None])
def test_schema_without_a_properties_object_is_not_applicable(schema):
    malformed = Tool.model_construct(name="search", input_schema=schema)
    assert RULES[NAMES].skip_reason(data(malformed)) == SKIP_REASON_NOT_APPLICABLE


@pytest.mark.parametrize(("length", "passed"), [(64, True), (65, False)])
def test_tool_name_limit(length, passed):
    result = judge(TOOL_NAMES, data(tool("x" * length)))
    assert result.passed is passed


@pytest.mark.parametrize("char", ["x", "指"])
@pytest.mark.parametrize(("length", "passed"), [(4096, True), (4097, False)])
def test_text_limits_count_characters_not_bytes(char, length, passed):
    text = char * length
    assert judge(DESCRIPTIONS, data(tool(description=text))).passed is passed
    result = judge(INSTRUCTIONS, data(instructions=text))
    assert result.passed is passed
    assert result.details["instructions_characters"] == length
    assert text not in json.dumps(result.to_dict(), ensure_ascii=False)


@pytest.mark.parametrize("instructions", [None, "", " \n"])
def test_absent_instructions_are_not_applicable(instructions):
    assert RULES[INSTRUCTIONS].skip_reason(data(instructions=instructions)) == SKIP_REASON_NOT_APPLICABLE


def test_partial_audit_reports_unobserved_evidence_as_insufficient():
    """Without a session, neither the catalog nor the instructions were seen."""
    auditor = MCPAuditor()
    auditor.audit_data.partial = True
    auditor._run_all_rules()
    reasons = {skipped.rule_id: skipped.reason for skipped in auditor.skipped_rules}
    for rule_id in [*RULES, "server_instructions_tool_references"]:
        assert reasons[rule_id] == SKIP_REASON_INSUFFICIENT_DATA, rule_id


def test_instructions_are_judged_without_a_tool_list():
    assert judge(INSTRUCTIONS, AuditData(instructions="Use search first.")).passed


def test_explicit_hints_pass_whatever_their_value():
    assert judge(HINTS, data(tool(annotations=ALL_HINTS))).passed


@pytest.mark.parametrize("missing", sorted(ALL_HINTS))
def test_each_missing_required_hint_is_named(missing):
    hints = {name: value for name, value in ALL_HINTS.items() if name != missing}
    result = judge(HINTS, data(tool(annotations=hints)))
    assert [issue["path"] for issue in result.details["issues"]] == [f"/annotations/{missing}"]


def test_idempotent_hint_alone_puts_a_tool_in_scope():
    assert judge(HINTS, data(tool(annotations={"idempotentHint": True}))).details["issues_total"] == 3


def test_tools_without_hints_are_left_to_the_annotations_rule():
    bare, titled = tool(), tool(annotations={"title": "Search"})
    assert RULES[HINTS].skip_reason(data(bare, titled)) == SKIP_REASON_NOT_APPLICABLE
    assert judge(HINTS, data(bare, titled, tool(annotations=ALL_HINTS))).passed


@pytest.mark.parametrize(
    ("standard", "passed"),
    [({}, False), ({"ui": {}}, False), ({"ui": {"resourceUri": URI}}, True), ({"ui/resourceUri": URI}, True)],
)
def test_openai_template_needs_a_standard_pointer(standard, passed):
    result = judge(TEMPLATE, data(tool(_meta={"openai/outputTemplate": URI, **standard})))
    assert result.passed is passed


@pytest.mark.parametrize("meta", [{}, {"ui": {"resourceUri": URI}}, {"openai/widgetAccessible": True}])
def test_tools_without_the_openai_template_are_not_applicable(meta):
    assert RULES[TEMPLATE].skip_reason(data(tool(_meta=meta))) == SKIP_REASON_NOT_APPLICABLE


@pytest.mark.parametrize("rule_id", TOOL_RULES)
def test_tool_rules_need_the_complete_list(rule_id):
    full = tool(
        properties={"q": {}},
        description="Search the docs.",
        annotations=ALL_HINTS,
        _meta={"openai/outputTemplate": URI, "ui": {"resourceUri": URI}},
    )
    rule = RULES[rule_id]
    assert rule.skip_reason(data(full)) is None
    assert rule.skip_reason(data(full, incomplete_listings=frozenset({"tools"}))) == SKIP_REASON_INSUFFICIENT_DATA
    assert rule.skip_reason(data()) == SKIP_REASON_NOT_APPLICABLE


def test_description_rule_skips_tools_without_descriptions():
    assert RULES[DESCRIPTIONS].skip_reason(data(tool())) == SKIP_REASON_NOT_APPLICABLE


def sized(chars: int) -> Tool:
    """Build a tool whose model-visible definition is exactly *chars* characters."""
    return tool(description="x" * (chars - tool_chars(tool(description=""))))


@pytest.mark.parametrize(("extra", "passed"), [(0, True), (1, False)])
def test_catalog_size_limit_is_the_total(extra, passed):
    result = judge(SIZE, data(sized(10_000), sized(15_000 + extra)))
    assert result.passed is passed
    assert result.details["model_visible_chars"] == 25_000 + extra
    assert result.details["estimated_tokens"] == {"low": 5_800, "high": 9_600}


def test_catalog_size_lists_the_heaviest_tool_first():
    result = judge(SIZE, data(sized(10_000), sized(30_000), sized(20_000)))
    assert [issue["entity_index"] for issue in result.details["issues"]] == [1, 2, 0]


@pytest.mark.parametrize(("count", "passed"), [(1, True), (20, True), (21, False)])
def test_tool_count_limit(count, passed):
    result = judge(COUNT, data(*[tool(f"t{n}") for n in range(count)]))
    assert result.passed is passed
    assert result.details["tools_total"] == count


def test_evidence_is_bounded():
    result = judge(NAMES, data(tool(properties={f"bad {n}": {} for n in range(30)})))
    assert (len(result.details["issues"]), result.details["issues_total"]) == (20, 30)


def failure_cases() -> list[tuple[str, AuditData, str, str]]:
    """One failure per client rule, with the expected evidence path and a phrase from the repair."""
    return [
        (NAMES, data(tool(properties={"user id": {}})), "/inputSchema/properties/user id", "for example, user_id"),
        (TOOL_NAMES, data(tool("x" * 65)), "/name", "64 characters or fewer"),
        (DESCRIPTIONS, data(tool(description="x" * 4097)), "/description", "4096 characters or fewer"),
        (INSTRUCTIONS, data(instructions="x" * 4097), "/instructions", "4096 characters or fewer"),
        (HINTS, data(tool(annotations={"readOnlyHint": True})), "/annotations/destructiveHint", "openWorldHint"),
        (TEMPLATE, data(tool(_meta={"openai/outputTemplate": URI})), "/_meta/ui/resourceUri", "_meta.ui.resourceUri"),
        (SIZE, data(sized(25_001)), "", "Remove or merge tools"),
        (COUNT, data(*[tool(f"t{n}") for n in range(21)]), "/tools", "Merge tools that serve one task"),
    ]


@pytest.mark.parametrize(
    ("rule_id", "audit_data", "path", "action"), failure_cases(), ids=lambda v: v if isinstance(v, str) else None
)
def test_failure_has_location_and_repair(rule_id, audit_data, path, action):
    result = judge(rule_id, audit_data)
    assert not result.passed
    assert result.details["issues"][0]["path"] == path
    assert action in result.suggested_fix
    assert len(result.suggested_fix) <= 255
    assert "optional quality recommendation" in result.message
