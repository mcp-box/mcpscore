"""Client-compatibility rules: documented limits that popular MCP clients put on a server's catalog.

These are client vendors' limits and advice, not MCP requirements, so each ``basis`` names the vendor and the page. The
vendors change them; re-read the page before changing a threshold.
"""

from abc import abstractmethod
from collections.abc import Iterable
import re
from typing import Any

from mcp_types import Tool

from mcpscore.apps import pointer, tool_meta
from mcpscore.catalog_cost import estimated_tokens, tool_chars

from .base import (
    SKIP_REASON_INSUFFICIENT_DATA,
    SKIP_REASON_NOT_APPLICABLE,
    AuditData,
    BaseRule,
    RuleResult,
    RuleSeverity,
    requires_fields,
)
from .catalog_diagnostics import catalog_result, field_issue, pointer_token
from .registry import register_rule
from .tools import ToolsBaseRule

CLIENT_COMPAT_GROUP = "client-compat"
CLIENT_COMPAT_ORDER = 13

CLAUDE_CODE_DOCS = "https://code.claude.com/docs/en/mcp"
CLAUDE_CONNECTOR_DOCS = "https://claude.com/docs/connectors/building/review-criteria"
OPENAI_GUIDELINES = "https://developers.openai.com/plugins/plugin-guidelines"
OPENAI_REFERENCE = "https://developers.openai.com/plugins/reference"
OPENAI_FUNCTION_DOCS = "https://developers.openai.com/api/docs/guides/function-calling"
CLAUDE_TOOL_SEARCH_DOCS = "https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-search-tool"

MAX_TOOL_NAME_CHARS = 64
MAX_TEXT_CHARS = 4096
"""Claude Code's limit for server instructions and for the description of a tool it loads upfront."""

MAX_CATALOG_CHARS = 25_000
"""About 10,000 tokens, the size Anthropic names, on current Claude models."""

MAX_TOOLS = 20

OPENAI_TEMPLATE_KEY = "openai/outputTemplate"

_PROPERTY_NAME = re.compile(r"[A-Za-z0-9_.\-]{1,64}")
_REQUIRED_HINTS = {
    "read_only_hint": "readOnlyHint",
    "destructive_hint": "destructiveHint",
    "open_world_hint": "openWorldHint",
}
_BEHAVIOR_HINTS = (*_REQUIRED_HINTS, "idempotent_hint")


def _property_names(tool: Tool) -> list[str]:
    schema: Any = tool.input_schema
    properties = schema.get("properties") if isinstance(schema, dict) else None
    return list(properties) if isinstance(properties, dict) else []


def _has_hint(tool: Tool, hints: Iterable[str]) -> bool:
    return any(getattr(tool.annotations, hint, None) is not None for hint in hints)


class ClientCompatCatalogRule(ToolsBaseRule):
    """Base for client limits judged on a complete ``tools/list``."""

    group_name = CLIENT_COMPAT_GROUP
    group_order = CLIENT_COMPAT_ORDER

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip a listing whose pages were not all read."""
        if reason := super().skip_reason(audit_data):
            return reason
        return SKIP_REASON_INSUFFICIENT_DATA if "tools" in audit_data.incomplete_listings else None


class ClientCompatToolsRule(ClientCompatCatalogRule):
    """Base for client limits judged on each tool."""

    @abstractmethod
    def _in_scope(self, tool: Tool) -> bool:
        """Whether *tool* has anything this rule judges."""

    @abstractmethod
    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        """Return one issue per breach of the limit on *tool*."""

    @abstractmethod
    def _messages(self, failed_tools: int) -> tuple[str, str]:
        """Return the pass and the fail message."""

    @property
    @abstractmethod
    def _fix(self) -> str:
        """The repair shown when the rule fails."""

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip a partial listing, and a catalog where no tool has anything to judge."""
        if reason := super().skip_reason(audit_data):
            return reason
        if not any(self._in_scope(tool) for tool in audit_data.tools or []):
            return SKIP_REASON_NOT_APPLICABLE
        return None

    def _check_tools(self, tools: list[Tool]) -> RuleResult:
        issues: list[dict[str, Any]] = []
        failed_tools = 0
        for index, tool in enumerate(tools):
            found = self._issues(index, tool) if self._in_scope(tool) else []
            issues.extend(found)
            failed_tools += bool(found)
        passed = not issues
        good, bad = self._messages(failed_tools)
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=f"✅ {good}" if passed else f"❌ {bad}",
            details={"tools_affected": failed_tools},
            suggested_fix=self._fix,
            issues=issues,
            recommendation=True,
        )


@register_rule
class ClientInputPropertyNamesRule(ClientCompatToolsRule):
    """Medium check: Claude Code excludes a tool with an input property name the Claude API refuses."""

    rule_id = "client_input_property_names_accepted"
    basis = f"Claude Code documentation, MCP §Tools with invalid input schemas ({CLAUDE_CODE_DOCS})"
    rule_order = 1

    @property
    def rule_name(self) -> str:
        return "Clients - Input property names accepted by Claude"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def _in_scope(self, tool: Tool) -> bool:
        return bool(_property_names(tool))

    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        return [
            field_issue(
                "tool",
                index,
                f"/inputSchema/properties/{pointer_token(name)}",
                "unsupported_property_name",
                "1-64 ASCII letters, digits, underscores, dots or hyphens",
            )
            for name in _property_names(tool)
            if not _PROPERTY_NAME.fullmatch(name)
        ]

    def _messages(self, failed_tools: int) -> tuple[str, str]:
        return (
            "Claude accepts every top-level input property name",
            f"Number of tools Claude Code excludes for an input property name: {failed_tools}",
        )

    @property
    def _fix(self) -> str:
        return (
            "Rename each reported top-level input property to 1-64 ASCII letters, digits, underscores, dots or "
            "hyphens; for example, user_id. Accept the old name too while clients migrate."
        )


@register_rule
class ClientToolNamesLengthRule(ClientCompatToolsRule):
    """Low check: Claude connectors need tool names of 64 characters or fewer."""

    rule_id = "client_tool_names_length"
    basis = f"Claude connector review criteria §Keep tool names short ({CLAUDE_CONNECTOR_DOCS})"
    rule_order = 2

    @property
    def rule_name(self) -> str:
        return "Clients - Tool names within Claude's 64 characters"

    def _in_scope(self, tool: Tool) -> bool:
        return bool(tool.name)

    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        if len(tool.name) <= MAX_TOOL_NAME_CHARS:
            return []
        return [field_issue("tool", index, "/name", "name_too_long", f"at most {MAX_TOOL_NAME_CHARS} characters")]

    def _messages(self, failed_tools: int) -> tuple[str, str]:
        return (
            f"Every tool name fits Claude's {MAX_TOOL_NAME_CHARS}-character connector limit",
            f"Number of tool names over Claude's {MAX_TOOL_NAME_CHARS}-character connector limit: {failed_tools}",
        )

    @property
    def _fix(self) -> str:
        return (
            f"Shorten each reported tool name to {MAX_TOOL_NAME_CHARS} characters or fewer, and update "
            "references to the renamed tools."
        )


@register_rule
class ClientToolDescriptionsLengthRule(ClientCompatToolsRule):
    """Low check: Claude Code cuts a long tool description, and searches only its first part."""

    rule_id = "client_tool_descriptions_length"
    basis = f"Claude Code documentation, MCP §Tool search for MCP server authors ({CLAUDE_CODE_DOCS})"
    rule_order = 3

    @property
    def rule_name(self) -> str:
        return "Clients - Tool descriptions within Claude Code's limit"

    def _in_scope(self, tool: Tool) -> bool:
        return bool(tool.description)

    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        if len(tool.description or "") <= MAX_TEXT_CHARS:
            return []
        return [
            field_issue("tool", index, "/description", "description_too_long", f"at most {MAX_TEXT_CHARS} characters")
        ]

    def _messages(self, failed_tools: int) -> tuple[str, str]:
        return (
            f"Every tool description fits Claude Code's {MAX_TEXT_CHARS}-character limit",
            f"Number of tool descriptions over Claude Code's {MAX_TEXT_CHARS}-character limit: {failed_tools}",
        )

    @property
    def _fix(self) -> str:
        return (
            f"Shorten each reported description to {MAX_TEXT_CHARS} characters or fewer and put what the tool does "
            "first. Move long reference material to a resource or a skill."
        )


@register_rule
class ClientInstructionsLengthRule(BaseRule):
    """Low check: Claude Code cuts server instructions past its limit."""

    group_name = CLIENT_COMPAT_GROUP
    group_order = CLIENT_COMPAT_ORDER
    rule_id = "client_instructions_length"
    basis = f"Claude Code documentation, MCP §Tool search for MCP server authors ({CLAUDE_CODE_DOCS})"
    rule_order = 4

    @property
    def rule_name(self) -> str:
        return "Clients - Instructions within Claude Code's limit"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip a server that sends no instructions."""
        return None if (audit_data.instructions or "").strip() else SKIP_REASON_NOT_APPLICABLE

    @requires_fields("instructions")
    def check(self, instructions: str | None) -> RuleResult:  # type: ignore[override]
        """Low check: Compare the length of the instructions with the limit."""
        length = len(instructions or "")
        passed = length <= MAX_TEXT_CHARS
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=f"✅ Server instructions fit Claude Code's {MAX_TEXT_CHARS}-character limit"
            if passed
            else f"❌ Claude Code cuts server instructions at {MAX_TEXT_CHARS} characters; these have {length}",
            details={"instructions_characters": length},
            suggested_fix=(
                f"Shorten the instructions to {MAX_TEXT_CHARS} characters or fewer, with what the server is for and "
                "when to use its tools first. Move tool details to the tool descriptions."
            ),
            issues=[
                field_issue(
                    "server", None, "/instructions", "instructions_too_long", f"at most {MAX_TEXT_CHARS} characters"
                )
            ],
            recommendation=True,
        )


@register_rule
class ClientOpenAIHintsExplicitRule(ClientCompatToolsRule):
    """Low check: ChatGPT asks for three explicit hints on every tool.

    A tool without any hint is out of scope: ``tools_annotations_present`` reports it.
    """

    rule_id = "client_openai_hints_explicit"
    basis = f"OpenAI plugin guidelines §6.3 Correct annotation ({OPENAI_GUIDELINES})"
    rule_order = 5

    @property
    def rule_name(self) -> str:
        return "Clients - Behavior hints ChatGPT requires are explicit"

    def _in_scope(self, tool: Tool) -> bool:
        return _has_hint(tool, _BEHAVIOR_HINTS)

    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        return [
            field_issue("tool", index, f"/annotations/{wire_name}", "missing_hint", "an explicit true or false")
            for hint, wire_name in _REQUIRED_HINTS.items()
            if not _has_hint(tool, (hint,))
        ]

    def _messages(self, failed_tools: int) -> tuple[str, str]:
        return (
            "Every annotated tool sets the three behavior hints ChatGPT requires",
            f"Number of annotated tools missing a behavior hint ChatGPT requires: {failed_tools}",
        )

    @property
    def _fix(self) -> str:
        return (
            "Set readOnlyHint, destructiveHint and openWorldHint to true or false on each reported tool, matching "
            "what the tool actually does."
        )


@register_rule
class ClientOpenAITemplateOnlyRule(ClientCompatToolsRule):
    """Low check: a tool UI declared only with ChatGPT's key is invisible to other MCP Apps clients."""

    rule_id = "client_openai_template_only"
    basis = (
        f"OpenAI plugin reference §Tool descriptor parameters ({OPENAI_REFERENCE}); "
        "MCP Apps extension (ext-apps specification 2026-01-26) §Resource Discovery"
    )
    rule_order = 6

    @property
    def rule_name(self) -> str:
        return "Clients - Tool UI not declared only for ChatGPT"

    def _in_scope(self, tool: Tool) -> bool:
        return tool_meta(tool).get(OPENAI_TEMPLATE_KEY) is not None

    def _issues(self, index: int, tool: Tool) -> list[dict[str, Any]]:
        if pointer(tool) is not None:
            return []
        return [
            field_issue("tool", index, "/_meta/ui/resourceUri", "missing_standard_ui_pointer", "the tool's ui:// URI")
        ]

    def _messages(self, failed_tools: int) -> tuple[str, str]:
        return (
            "Every tool UI declared for ChatGPT is also declared for other MCP Apps clients",
            f"Number of tools whose UI only ChatGPT can find: {failed_tools}",
        )

    @property
    def _fix(self) -> str:
        return (
            'Add _meta.ui.resourceUri with the same ui:// URI as _meta["openai/outputTemplate"] to each reported '
            "tool. You can keep the OpenAI key next to it."
        )


@register_rule
class ClientCatalogSizeRule(ClientCompatCatalogRule):
    """Low check: Anthropic suggests loading tools on demand once their definitions pass 10,000 tokens."""

    rule_id = "client_catalog_size"
    basis = f"Claude API documentation, Tool search tool §When to use tool search ({CLAUDE_TOOL_SEARCH_DOCS})"
    rule_order = 7

    @property
    def rule_name(self) -> str:
        return f"Clients - Tool list within {MAX_CATALOG_CHARS:,} characters"

    def _check_tools(self, tools: list[Tool]) -> RuleResult:
        sizes = [tool_chars(tool) for tool in tools]
        total = sum(sizes)
        passed = total <= MAX_CATALOG_CHARS
        heaviest = sorted(range(len(tools)), key=lambda index: -sizes[index])
        tokens = estimated_tokens(total)
        size = f"{total:,} characters, roughly {tokens['low']:,} to {tokens['high']:,} tokens depending on the model"
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=f"✅ The tool list takes {size}"
            if passed
            else f"❌ The tool list takes {size}, in a client that loads all tools upfront; "
            f"the suggested maximum is {MAX_CATALOG_CHARS:,} characters",
            details={"model_visible_chars": total, "estimated_tokens": tokens},
            suggested_fix=(
                "Remove or merge tools agents rarely need, then shorten the heaviest descriptions and input schemas "
                "(listed first here). Keep the details an agent needs to pick and call a tool."
            ),
            issues=(
                field_issue("tool", index, "", "large_tool_list", f"at most {MAX_CATALOG_CHARS} characters in total")
                for index in heaviest
            ),
            recommendation=True,
        )


@register_rule
class ClientToolCountRule(ClientCompatCatalogRule):
    """Low check: OpenAI suggests that a model starts a turn with about 20 functions at most."""

    rule_id = "client_tool_count"
    basis = f"OpenAI function calling guide §Best practices for defining functions ({OPENAI_FUNCTION_DOCS})"
    rule_order = 8

    @property
    def rule_name(self) -> str:
        return f"Clients - At most {MAX_TOOLS} tools"

    def _check_tools(self, tools: list[Tool]) -> RuleResult:
        passed = len(tools) <= MAX_TOOLS
        listed = f"{len(tools):,} {'tool' if len(tools) == 1 else 'tools'}"
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=f"✅ The server lists {listed}"
            if passed
            else f"❌ The server lists {listed}; the suggested maximum is {MAX_TOOLS}, "
            "because models pick the right tool less often from a long list",
            details={"tools_total": len(tools)},
            suggested_fix=(
                "Merge tools that serve one task and remove those agents rarely need, or let users choose which "
                "groups of tools the server lists."
            ),
            issues=[field_issue("server", None, "/tools", "too_many_tools", f"at most {MAX_TOOLS} tools")],
            recommendation=True,
        )
