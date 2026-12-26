"""Tests for the --smoke check module.

Covers the deterministic argument synthesis, the verdict logic of each check
against a scripted fake session (every pass/fail/skip branch), and the
report/serialization shapes. The CLI wiring (flags, exit code 4, the smoke
report section) is tested in test_cli.py; the real-process integration runs
in test_smoke_stdio_e2e.py against a fixture server.
"""

from __future__ import annotations

import gc
import logging
from typing import Any
import weakref

import anyio
from mcp import ClientSession
from mcp.shared.exceptions import MCPError
from mcp_types import REQUEST_TIMEOUT, CallToolResult, TextContent, Tool, ToolAnnotations
import pytest

from mcpscore import smoke
from mcpscore.cli import log_smoke_outcome
from mcpscore.skills import HTTPRefusedCallError, UnreadAnswerError
from mcpscore.smoke import (
    CHECK_INVALID_ARGUMENTS,
    CHECK_SAMPLE_ARGUMENTS,
    CHECK_STRUCTURED_CONTENT,
    CHECK_UNKNOWN_TOOL,
    SMOKE_CALL_TIMEOUT_S,
    UNKNOWN_TOOL_NAME,
    SmokeCheckResult,
    SmokeReport,
    SmokeVerdict,
    derive_unknown_tool_name,
    run_smoke_checks,
    synthesize_arguments,
    synthesize_invalid_arguments,
    synthesize_value,
)

from .sdk_fakes import sdk_connection_closed, sdk_timeout

ERROR_INVALID_PARAMS = -32602
ERROR_METHOD_NOT_FOUND = -32601
ERROR_INTERNAL = -32603
ERROR_CONNECTION_CLOSED = -32000  # the SDK's code for a dead transport


class FakeSession:
    """Scripted stand-in for mcp.ClientSession.call_tool.

    ``behaviors`` maps a tool name to either an exception instance (raised) or
    a return value. Records every call for assertions on order, arguments,
    and the safety default.
    """

    def __init__(self, behaviors: dict[str, Any] | None = None, default: Any = None) -> None:
        self.behaviors = behaviors or {}
        self.default = default if default is not None else CallToolResult(content=[])
        self.calls: list[tuple[str, dict[str, Any] | None]] = []

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        read_timeout_seconds: float | None = None,
        **kwargs: Any,
    ) -> Any:
        assert read_timeout_seconds == SMOKE_CALL_TIMEOUT_S
        assert kwargs == {"allow_input_required": True, "allow_claimed": True}
        self.calls.append((name, arguments))
        behavior = self.behaviors.get(name, self.default)
        if isinstance(behavior, BaseException):
            raise behavior
        return behavior


def read_only_tool(
    name: str = "reader",
    *,
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
) -> Tool:
    return Tool(
        name=name,
        input_schema=input_schema or {"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]},
        output_schema=output_schema,
        annotations=ToolAnnotations(read_only_hint=True),
    )


OUTPUT_SCHEMA = {"type": "object", "properties": {"result": {"type": "string"}}, "required": ["result"]}


async def single_check(session: FakeSession, tool: Tool, check_id: str, *, call_all: bool = False) -> SmokeCheckResult:
    """Run the smoke suite for one tool and return its result for one check."""
    report = await run_smoke_checks(session, [tool], call_all=call_all, catalog_complete=True)  # type: ignore[arg-type]
    matches = [check for check in report.checks if check.check_id == check_id]
    assert len(matches) == 1
    return matches[0]


class TestSynthesizeValue:
    """The deterministic sample-value derivation, hint by hint."""

    @pytest.mark.parametrize(
        ("schema", "expected"),
        [
            ({"type": "integer", "default": 7}, 7),
            ({"type": "string", "const": "fixed"}, "fixed"),
            ({"type": "string", "examples": ["first", "second"]}, "first"),
            ({"type": "string", "enum": ["red", "green"]}, "red"),
            ({"anyOf": [{"type": "integer"}, {"type": "string"}]}, 0),
            ({"oneOf": [{"type": "boolean"}]}, False),
            ({"type": "string"}, ""),
            ({"type": "number"}, 0),
            ({"type": "integer"}, 0),
            ({"type": "boolean"}, False),
            ({"type": "array"}, []),
            ({"type": "null"}, None),
            ({"type": ["string", "integer"]}, ""),
            ({"type": []}, None),
            ({}, None),
            ("not-a-schema", None),
        ],
    )
    def test_hint_preference_and_zero_values(self, schema: Any, expected: Any) -> None:
        assert synthesize_value(schema) == expected

    def test_default_wins_over_every_other_hint(self) -> None:
        schema = {"default": "d", "const": "c", "examples": ["e"], "enum": ["n"], "type": "string"}
        assert synthesize_value(schema) == "d"

    def test_empty_examples_and_enum_fall_through_to_type(self) -> None:
        assert synthesize_value({"type": "integer", "examples": [], "enum": []}) == 0

    def test_nested_object_recurses_required_properties_only(self) -> None:
        schema = {
            "type": "object",
            "properties": {"inner": {"type": "string"}, "optional": {"type": "integer"}},
            "required": ["inner"],
        }
        assert synthesize_value(schema) == {"inner": ""}

    def test_recursion_depth_is_bounded(self) -> None:
        schema: dict[str, Any] = {"type": "string"}
        for _ in range(10):
            schema = {"type": "object", "properties": {"n": schema}, "required": ["n"]}
        value = synthesize_value(schema)
        # The bound truncates the nesting to None instead of recursing forever.
        depth = 0
        while isinstance(value, dict):
            value = value.get("n")
            depth += 1
        assert value is None
        assert depth < 10


class TestSynthesizeArguments:
    def test_object_schema_yields_required_arguments(self) -> None:
        schema = {
            "type": "object",
            "properties": {"name": {"type": "string"}, "count": {"type": "integer", "default": 3}},
            "required": ["name", "count"],
        }
        assert synthesize_arguments(schema) == {"name": "", "count": 3}

    @pytest.mark.parametrize("schema", [None, "x", {"type": "object"}, {"type": "object", "properties": {}}])
    def test_unconstrained_or_invalid_schemas_yield_empty_arguments(self, schema: Any) -> None:
        assert synthesize_arguments(schema) == {}

    def test_required_name_without_a_property_schema_is_omitted(self) -> None:
        schema = {"type": "object", "properties": {"a": {"type": "string"}, "b": True}, "required": ["a", "b", "c"]}
        assert synthesize_arguments(schema) == {"a": ""}

    def test_malformed_required_entries_are_ignored(self) -> None:
        """Non-string required entries must not abort synthesis with TypeError.

        A model-accepted schema can still carry garbage in ``required`` (e.g.
        nested lists). Dict lookup would raise; smoke mode must keep going.
        """
        schema = {"type": "object", "properties": {"q": {"type": "string"}}, "required": [[], {"not": "a-name"}, "q"]}
        assert synthesize_arguments(schema) == {"q": ""}
        assert synthesize_arguments({"properties": {"q": {"type": "string"}}, "required": [[]]}) == {}


class TestSynthesizeInvalidArguments:
    @pytest.mark.parametrize(
        ("declared", "wrong"),
        [
            ("string", 42),
            ("number", "not-a-number"),
            ("integer", "not-an-integer"),
            ("boolean", "not-a-boolean"),
            ("array", {"invalid": True}),
            ("object", "not-an-object"),
            ("null", 0),
        ],
    )
    def test_first_typed_property_gets_a_wrong_typed_value(self, declared: str, wrong: Any) -> None:
        schema = {"type": "object", "properties": {"p": {"type": declared}}, "required": ["p"]}
        assert synthesize_invalid_arguments(schema) == {"p": wrong}

    def test_other_required_properties_stay_valid(self) -> None:
        schema = {
            "type": "object",
            "properties": {"first": {"type": "string"}, "second": {"type": "integer"}},
            "required": ["first", "second"],
        }
        assert synthesize_invalid_arguments(schema) == {"first": 42, "second": 0}

    @pytest.mark.parametrize(
        "schema",
        [
            None,
            {"type": "object"},
            {"type": "object", "properties": {}},
            {"type": "object", "properties": {"untyped": {}}},
            {"type": "object", "properties": {"union": {"type": ["string", "integer"]}}},
            {"type": "object", "properties": {"bool_schema": True}},
        ],
    )
    def test_nothing_violable_yields_none(self, schema: Any) -> None:
        assert synthesize_invalid_arguments(schema) is None

    def test_malformed_required_does_not_abort_invalid_synthesis(self) -> None:
        """Wrong-typed violation still works when required is garbage."""
        schema = {"type": "object", "properties": {"q": {"type": "string"}}, "required": [[]]}
        assert synthesize_invalid_arguments(schema) == {"q": 42}

    def test_required_without_properties_omits_the_required_property(self) -> None:
        """A schema whose only constraint is `required` is violated by {}."""
        schema = {"type": "object", "required": ["token"]}
        assert synthesize_invalid_arguments(schema) == {}

    def test_required_untyped_property_is_omitted(self) -> None:
        schema = {"type": "object", "properties": {"token": {}}, "required": ["token"]}
        assert synthesize_invalid_arguments(schema) == {}

    def test_enum_only_property_gets_a_value_outside_the_enum(self) -> None:
        schema = {"type": "object", "properties": {"color": {"enum": ["red", "green"]}}}
        assert synthesize_invalid_arguments(schema) == {"color": "mcpscore-smoke-invalid-value"}

    def test_enum_containing_the_first_candidate_uses_the_next(self) -> None:
        schema = {"type": "object", "properties": {"color": {"enum": ["mcpscore-smoke-invalid-value"]}}}
        assert synthesize_invalid_arguments(schema) == {"color": 42}

    def test_const_only_property_gets_a_different_value(self) -> None:
        schema = {"type": "object", "properties": {"mode": {"const": "fast"}}}
        assert synthesize_invalid_arguments(schema) == {"mode": "mcpscore-smoke-invalid-value"}

    def test_enum_allowing_every_candidate_is_not_violated(self) -> None:
        """Exhaust the candidate ladder without inventing a violation.

        A pathological enum containing every ladder value cannot be violated
        through that property; with nothing else to violate, synthesis skips.
        """
        every_candidate = ["mcpscore-smoke-invalid-value", 42, False, [], {"mcpscore": "invalid"}]
        schema = {"type": "object", "properties": {"p": {"enum": every_candidate}}}
        assert synthesize_invalid_arguments(schema) is None

    def test_additional_properties_false_gets_an_unexpected_property(self) -> None:
        schema = {"type": "object", "additionalProperties": False}
        assert synthesize_invalid_arguments(schema) == {"mcpscore_smoke_unexpected_property": True}

    def test_unexpected_property_name_dodges_a_declared_collision(self) -> None:
        schema = {
            "type": "object",
            "properties": {"mcpscore_smoke_unexpected_property": True},
            "additionalProperties": False,
        }
        assert synthesize_invalid_arguments(schema) == {"mcpscore_smoke_unexpected_property_x": True}

    def test_violation_strategies_apply_in_a_fixed_order(self) -> None:
        """One deterministic violation per schema, in fixed strategy order.

        Wrong type beats enum, enum beats missing-required, and
        missing-required beats additionalProperties.
        """
        typed_and_enum = {
            "type": "object",
            "properties": {"color": {"enum": ["red"]}, "q": {"type": "string"}},
            "required": ["q"],
            "additionalProperties": False,
        }
        assert synthesize_invalid_arguments(typed_and_enum) == {"q": 42}

        enum_and_required = {
            "type": "object",
            "properties": {"color": {"enum": ["red"]}},
            "required": ["token"],
            "additionalProperties": False,
        }
        assert synthesize_invalid_arguments(enum_and_required) == {"color": "mcpscore-smoke-invalid-value"}

        required_and_additional = {"type": "object", "required": ["token"], "additionalProperties": False}
        assert synthesize_invalid_arguments(required_and_additional) == {}


class TestStructuredContentCheck:
    async def test_conforming_result_passes(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": CallToolResult(content=[], structured_content={"result": "ok"})})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.PASS
        assert check.tool_name == "reader"

    async def test_sdk_validation_error_fails(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": RuntimeError("Invalid structured content returned by tool reader")})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.FAIL
        assert "not honored" in check.message

    async def test_no_output_schema_skips(self) -> None:
        session = FakeSession()
        check = await single_check(session, read_only_tool(), CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.SKIP
        assert "no outputSchema" in check.message
        # The tool is never called with valid arguments: only the
        # invalid-arguments check (wrong-typed q) touched it.
        assert ("reader", {"q": ""}) not in session.calls

    async def test_error_result_skips_as_possible_outage(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": CallToolResult(content=[], is_error=True)})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.SKIP
        assert "outage" in check.message

    async def test_jsonrpc_error_skips_with_code(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": MCPError(code=ERROR_INVALID_PARAMS, message="bad args")})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.SKIP
        assert check.details["error_code"] == ERROR_INVALID_PARAMS

    async def test_transport_exception_skips(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": ConnectionError("boom")})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.SKIP
        assert "ConnectionError" in check.message

    async def test_interactive_result_skips(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": object()})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.SKIP
        assert "interactive" in check.message

    async def test_synthesized_arguments_are_sent(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": CallToolResult(content=[], structured_content={"result": "ok"})})
        await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert ("reader", {"q": ""}) in session.calls

    async def test_empty_output_schema_is_still_exercised(self) -> None:
        """{} is a declared schema anything conforms to — but structuredContent must be PRESENT."""
        tool = read_only_tool(output_schema={})
        session = FakeSession(
            {"reader": RuntimeError("Tool reader has an output schema but did not return structured content")}
        )
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.FAIL
        assert "not honored" in check.message

    async def test_empty_output_schema_with_structured_content_passes(self) -> None:
        tool = read_only_tool(output_schema={})
        session = FakeSession({"reader": CallToolResult(content=[], structured_content={"anything": True})})
        check = await single_check(session, tool, CHECK_STRUCTURED_CONTENT)
        assert check.verdict is SmokeVerdict.PASS


class TestInvalidArgumentsCheck:
    async def test_jsonrpc_rejection_passes(self) -> None:
        session = FakeSession({"reader": MCPError(code=ERROR_INVALID_PARAMS, message="bad args")})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.PASS
        assert check.details["error_code"] == ERROR_INVALID_PARAMS

    async def test_is_error_rejection_passes(self) -> None:
        session = FakeSession({"reader": CallToolResult(content=[], is_error=True)})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.PASS
        assert "isError" in check.message

    async def test_success_result_fails(self) -> None:
        session = FakeSession({"reader": CallToolResult(content=[])})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "accepted schema-invalid arguments" in check.message

    async def test_timeout_fails_as_hang(self) -> None:
        session = FakeSession({"reader": sdk_timeout()})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "hang" in check.message

    @pytest.mark.parametrize(
        ("code", "message"),
        [(ERROR_CONNECTION_CLOSED, "Connection closed"), (REQUEST_TIMEOUT, "Request 'tools/call' timed out")],
        ids=["connection-closed-code", "timeout-code"],
    )
    async def test_servers_own_error_with_an_sdk_code_is_a_rejection(self, code: int, message: str) -> None:
        session = FakeSession({"reader": MCPError(code=code, message=message)})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.PASS
        assert check.details["error_code"] == code
        assert check.details["called"] is True

    async def test_connection_closed_fails_as_crash_not_rejection(self) -> None:
        session = FakeSession({"reader": sdk_connection_closed()})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "crash" in check.message

    async def test_internal_error_fails_as_crash_not_rejection(self) -> None:
        """Fail -32603 like the unknown-tool check does.

        An internal error means the server ran the schema-invalid call and
        broke — not that it rejected it.
        """
        session = FakeSession({"reader": MCPError(code=ERROR_INTERNAL, message="boom")})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "crash" in check.message
        assert check.details["error_code"] == ERROR_INTERNAL

    async def test_sdk_validation_error_fails_as_acceptance(self) -> None:
        # The server produced a (schema-violating) success result for invalid
        # input — the defect is the acceptance, not the content.
        session = FakeSession({"reader": RuntimeError("Invalid structured content")})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "accepted schema-invalid arguments" in check.message

    async def test_transport_crash_fails(self) -> None:
        session = FakeSession({"reader": ConnectionError("boom")})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "crashed" in check.message

    async def test_interactive_result_fails(self) -> None:
        session = FakeSession({"reader": object()})
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.FAIL
        assert "further input" in check.message

    async def test_unconstrained_schema_skips(self) -> None:
        tool = read_only_tool(input_schema={"type": "object"})
        session = FakeSession()
        check = await single_check(session, tool, CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.SKIP
        assert "nothing invalid to send" in check.message

    async def test_malformed_required_does_not_abort_the_run(self) -> None:
        """A broken required array must yield a verdict, never raise out of run_smoke_checks."""
        tool = read_only_tool(
            input_schema={"type": "object", "properties": {"q": {"type": "string"}}, "required": [[]]}
        )
        session = FakeSession({"reader": MCPError(code=ERROR_INVALID_PARAMS, message="bad args")})
        report = await run_smoke_checks(session, [tool], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        invalid = next(check for check in report.checks if check.check_id == CHECK_INVALID_ARGUMENTS)
        assert invalid.verdict is SmokeVerdict.PASS
        assert ("reader", {"q": 42}) in session.calls

    async def test_synthesis_exception_skips_instead_of_aborting(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Defense in depth: any unexpected synthesis raise becomes a skip verdict."""

        def boom(_schema: object) -> dict[str, Any] | None:
            raise RuntimeError("synthetic boom")

        monkeypatch.setattr(smoke, "synthesize_invalid_arguments", boom)
        session = FakeSession()
        check = await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert check.verdict is SmokeVerdict.SKIP
        assert "could not derive" in check.message
        assert all(name != "reader" or args != {"q": 42} for name, args in session.calls)

    async def test_wrong_typed_value_is_sent(self) -> None:
        session = FakeSession({"reader": MCPError(code=ERROR_INVALID_PARAMS, message="bad args")})
        await single_check(session, read_only_tool(), CHECK_INVALID_ARGUMENTS)
        assert ("reader", {"q": 42}) in session.calls


class TestUnknownToolCheck:
    # -32050 stands in for a server-defined rejection code: the spec's
    # unknown-tool -32602 is exemplary, so any JSON-RPC error is a rejection
    # (except the SDK's own timeout and closed connection, and internal errors).
    # A server's own -32000 and -32001 are rejections: only the SDK's error types mean no answer.
    @pytest.mark.parametrize(
        "code", [ERROR_INVALID_PARAMS, ERROR_METHOD_NOT_FOUND, -32050, ERROR_CONNECTION_CLOSED, REQUEST_TIMEOUT]
    )
    async def test_any_rejection_error_passes(self, code: int) -> None:
        session = FakeSession(default=MCPError(code=code, message="Unknown tool"))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        (check,) = report.checks
        assert check.check_id == CHECK_UNKNOWN_TOOL
        assert check.verdict is SmokeVerdict.PASS
        assert check.tool_name is None
        assert session.calls == [(UNKNOWN_TOOL_NAME, {})]

    async def test_internal_error_fails_as_server_crash(self) -> None:
        session = FakeSession(default=MCPError(code=ERROR_INTERNAL, message="oops"))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert str(ERROR_INTERNAL) in report.checks[0].message
        assert "crash" in report.checks[0].message

    @pytest.mark.parametrize(
        ("code", "message"),
        [
            (-32600, "server answered a request with 202 Accepted"),
            (-32600, "Unexpected content type: text/html"),
            (-32700, "Failed to parse JSON response: not JSON"),
        ],
        ids=["202-accepted", "content-type", "unparsable-json"],
    )
    async def test_an_sdk_built_error_is_not_a_rejection(self, code: int, message: str) -> None:
        session = FakeSession(default=MCPError(code=code, message=message))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert report.checks[0].message.startswith("no JSON-RPC answer on a nonexistent tool call — not a rejection")

    async def test_connection_closed_fails_as_crash(self) -> None:
        """Treat the SDK's ConnectionClosedError as a crash.

        Accepting it as a 'rejection' would let a crashed server pass.
        """
        session = FakeSession(default=sdk_connection_closed())
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert "crash" in report.checks[0].message

    async def test_timeout_fails_as_hang(self) -> None:
        session = FakeSession(default=sdk_timeout())
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert "hang" in report.checks[0].message

    async def test_success_result_fails(self) -> None:
        session = FakeSession(default=CallToolResult(content=[]))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert "instead of rejecting" in report.checks[0].message

    async def test_is_error_result_fails(self) -> None:
        session = FakeSession(default=CallToolResult(content=[], is_error=True))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert "isError" in report.checks[0].message

    async def test_transport_crash_fails(self) -> None:
        session = FakeSession(default=ConnectionError("boom"))
        report = await run_smoke_checks(session, [], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.checks[0].verdict is SmokeVerdict.FAIL
        assert "crashed" in report.checks[0].message


class TestUnknownToolNameSafety:
    """A nonexistent name must be proven nonexistent, never assumed."""

    def test_derivation_is_deterministic_and_collision_free(self) -> None:
        assert derive_unknown_tool_name([]) == UNKNOWN_TOOL_NAME
        colliding = [read_only_tool(UNKNOWN_TOOL_NAME), read_only_tool(f"{UNKNOWN_TOOL_NAME}_2")]
        assert derive_unknown_tool_name(colliding) == f"{UNKNOWN_TOOL_NAME}_3"

    async def test_a_real_tool_with_the_base_name_is_never_called(self) -> None:
        """Dodge a real tool that legally uses the base name.

        Calling it would invoke an unannotated tool past the safety default.
        """
        real_tool = Tool(name=UNKNOWN_TOOL_NAME, input_schema={"type": "object"})
        session = FakeSession(default=MCPError(code=ERROR_INVALID_PARAMS, message="Unknown tool"))
        report = await run_smoke_checks(session, [real_tool], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        unknown = next(check for check in report.checks if check.check_id == CHECK_UNKNOWN_TOOL)
        assert unknown.verdict is SmokeVerdict.PASS
        assert unknown.details["requested_tool"] == f"{UNKNOWN_TOOL_NAME}_2"
        assert session.calls == [(f"{UNKNOWN_TOOL_NAME}_2", {})]

    async def test_missing_catalog_skips_the_check(self) -> None:
        session = FakeSession()
        report = await run_smoke_checks(session, None, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        (check,) = report.checks
        assert check.check_id == CHECK_UNKNOWN_TOOL
        assert check.verdict is SmokeVerdict.SKIP
        assert "safety default" in check.message
        assert session.calls == []

    async def test_incomplete_catalog_skips_the_check(self) -> None:
        session = FakeSession({"reader": MCPError(code=ERROR_INVALID_PARAMS, message="bad")})
        report = await run_smoke_checks(session, [read_only_tool()], call_all=False, catalog_complete=False)  # type: ignore[arg-type]
        unknown = next(check for check in report.checks if check.check_id == CHECK_UNKNOWN_TOOL)
        assert unknown.verdict is SmokeVerdict.SKIP
        assert "incomplete" in unknown.message
        # The listed tool is still exercised; only the unknown-name probe is off.
        assert all(name == "reader" for name, _ in session.calls)


class TestSafetyDefault:
    """Only readOnlyHint: true tools are called unless --call-all lifts it."""

    @pytest.mark.parametrize(
        "annotations",
        [None, ToolAnnotations(), ToolAnnotations(read_only_hint=False), ToolAnnotations(destructive_hint=False)],
    )
    async def test_tools_without_the_hint_are_skipped_not_called(self, annotations: ToolAnnotations | None) -> None:
        tool = Tool(
            name="writer", input_schema={"type": "object"}, output_schema=OUTPUT_SCHEMA, annotations=annotations
        )
        session = FakeSession()
        report = await run_smoke_checks(session, [tool], call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        per_tool = [check for check in report.checks if check.tool_name == "writer"]
        assert len(per_tool) == 2
        assert all(check.verdict is SmokeVerdict.SKIP for check in per_tool)
        assert all("--call-all" in check.message for check in per_tool)
        assert session.calls == [(UNKNOWN_TOOL_NAME, {})]  # only the server-level check called anything

    async def test_call_all_lifts_the_default(self) -> None:
        tool = Tool(
            name="writer",
            input_schema={"type": "object", "properties": {"q": {"type": "string"}}, "required": ["q"]},
            output_schema=OUTPUT_SCHEMA,
        )
        session = FakeSession({"writer": CallToolResult(content=[], structured_content={"result": "ok"})})
        report = await run_smoke_checks(session, [tool], call_all=True, catalog_complete=True)  # type: ignore[arg-type]
        assert report.call_all is True
        called_tools = {name for name, _ in session.calls}
        assert "writer" in called_tools


class TestRunSmokeChecks:
    async def test_checks_are_grouped_and_ordered(self) -> None:
        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA), read_only_tool("beta")]
        session = FakeSession(
            {
                "alpha": CallToolResult(content=[], structured_content={"result": "ok"}),
                "beta": MCPError(code=ERROR_INVALID_PARAMS, message="bad"),
            },
            default=MCPError(code=ERROR_INVALID_PARAMS, message="Unknown tool"),
        )
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert [(check.check_id, check.tool_name) for check in report.checks] == [
            (CHECK_STRUCTURED_CONTENT, "alpha"),
            (CHECK_STRUCTURED_CONTENT, "beta"),
            (CHECK_INVALID_ARGUMENTS, "alpha"),
            (CHECK_INVALID_ARGUMENTS, "beta"),
            (CHECK_UNKNOWN_TOOL, None),
        ]
        assert report.executed is True
        assert report.reason is None

    async def test_counts_and_to_dict(self) -> None:
        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA)]
        session = FakeSession(
            {"alpha": CallToolResult(content=[], structured_content={"result": "ok"})},
            default=MCPError(code=ERROR_INVALID_PARAMS, message="Unknown tool"),
        )
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        # alpha: structured-content pass; invalid-arguments... alpha returns a
        # success result for the invalid call → fail. Unknown tool → pass.
        assert (report.passed, report.failed, report.skipped) == (2, 1, 0)

        payload = report.to_dict()
        assert payload["executed"] is True
        assert payload["call_all"] is False
        assert payload["summary"] == {"passed": 2, "failed": 1, "skipped": 0}
        assert len(payload["checks"]) == 3
        first = payload["checks"][0]
        assert first == {
            "check_id": CHECK_STRUCTURED_CONTENT,
            "tool_name": "alpha",
            "verdict": "pass",
            "message": first["message"],
            "details": first["details"],
        }
        assert "basis" in first["details"]

    async def test_not_executed_report(self) -> None:
        report = SmokeReport.not_executed("no session")
        assert report.executed is False
        assert report.reason == "no session"
        assert (report.passed, report.failed, report.skipped) == (0, 0, 0)
        payload = report.to_dict()
        assert payload["executed"] is False
        assert payload["reason"] == "no session"
        assert payload["checks"] == []


class TestWhatCameBack:
    """A reader must be able to see that a tool was called and what it returned."""

    async def test_pass_records_a_bounded_response_summary(self) -> None:
        from mcp_types import TextContent

        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA)]
        session = FakeSession(
            {
                "alpha": CallToolResult(
                    content=[TextContent(type="text", text="x" * 200)],
                    structured_content={"result": "ok"},
                )
            },
            default=MCPError(code=ERROR_INVALID_PARAMS, message="Unknown tool"),
        )
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        check = report.checks[0]
        assert check.check_id == CHECK_STRUCTURED_CONTENT
        assert check.verdict is SmokeVerdict.PASS
        assert check.details["called"] is True
        response = check.details["response"]
        assert response["content_blocks"] == 1
        assert response["content_types"] == ["text"]
        assert response["structured_content"] is True
        assert response["is_error"] is False
        assert response["first_text"] == '"' + "x" * 80 + '" [truncated]'

    async def test_error_result_skip_still_shows_what_came_back(self) -> None:
        from mcp_types import TextContent

        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA)]
        session = FakeSession(
            {"alpha": CallToolResult(content=[TextContent(type="text", text="upstream down")], is_error=True)},
        )
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        check = report.checks[0]
        assert check.verdict is SmokeVerdict.SKIP
        assert check.details["called"] is True
        assert check.details["response"]["is_error"] is True
        assert check.details["response"]["first_text"] == '"upstream down"'

    async def test_no_output_schema_skip_says_the_tool_was_not_called(self) -> None:
        tools = [read_only_tool("alpha")]
        session = FakeSession()
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        check = report.checks[0]
        assert check.verdict is SmokeVerdict.SKIP
        assert "the tool was not called for this check" in check.message
        assert "called" not in check.details
        assert "response" not in check.details

    async def test_coverage_counts_tools_the_server_answered(self) -> None:
        # alpha: no outputSchema, but the invalid-arguments call is answered → called.
        # beta: skipped under the safety default (never called).
        # gamma: read-only, times out on every call → not called.
        tools = [
            read_only_tool("alpha", input_schema={"type": "object", "properties": {"q": {"type": "string"}}}),
            Tool(name="beta", input_schema={"type": "object"}, annotations=ToolAnnotations(read_only_hint=False)),
            read_only_tool("gamma", input_schema={"type": "object", "properties": {"q": {"type": "string"}}}),
        ]
        session = FakeSession(
            {
                "alpha": MCPError(code=ERROR_INVALID_PARAMS, message="bad"),
                "gamma": sdk_timeout(),
            },
            default=MCPError(code=ERROR_INVALID_PARAMS, message="Unknown tool"),
        )
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        assert report.tools_total == 3
        assert report.tools_called == 1
        assert report.to_dict()["coverage"] == {"tools_called": 1, "tools_total": 3}
        assert [name for name, _ in session.calls] == ["alpha", "gamma", UNKNOWN_TOOL_NAME]

    async def test_a_servers_own_32001_is_an_answer(self) -> None:
        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA)]
        session = FakeSession({"alpha": MCPError(code=REQUEST_TIMEOUT, message="Unauthorized")})
        report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
        check = report.checks[0]
        assert check.details["called"] is True
        assert "did not answer" not in check.message
        assert report.tools_called == 1

    async def test_timeouts_and_dead_transports_are_not_answers(self) -> None:
        tools = [read_only_tool("alpha", output_schema=OUTPUT_SCHEMA)]
        for code, error in (
            (REQUEST_TIMEOUT, sdk_timeout()),
            (ERROR_CONNECTION_CLOSED, sdk_connection_closed()),
        ):
            session = FakeSession({"alpha": error})
            report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
            check = report.checks[0]
            assert check.check_id == CHECK_STRUCTURED_CONTENT
            assert check.details["called"] is False
            assert check.verdict is SmokeVerdict.SKIP
            # The message must not claim the server answered.
            assert "answered" not in check.message
            assert ("did not answer" if code == REQUEST_TIMEOUT else "connection closed") in check.message
            assert report.tools_called == 0, code

    async def test_invalid_arguments_call_shows_what_came_back(self) -> None:
        from mcp_types import TextContent

        # No outputSchema: the invalid-arguments call is the only one that can
        # return this tool's output, so its result must not disappear.
        tools = [read_only_tool("alpha", input_schema={"type": "object", "properties": {"q": {"type": "string"}}})]
        for is_error, verdict in ((True, SmokeVerdict.PASS), (False, SmokeVerdict.FAIL)):
            session = FakeSession(
                {"alpha": CallToolResult(content=[TextContent(type="text", text="answered")], is_error=is_error)}
            )
            report = await run_smoke_checks(session, tools, call_all=False, catalog_complete=True)  # type: ignore[arg-type]
            check = next(c for c in report.checks if c.check_id == CHECK_INVALID_ARGUMENTS)
            assert check.verdict is verdict
            assert check.details["called"] is True
            assert check.details["response"]["is_error"] is is_error
            assert check.details["response"]["first_text"] == '"answered"'
        assert report.tools_called == 1

    def test_coverage_of_an_empty_report_is_zero(self) -> None:
        assert SmokeReport(executed=True).to_dict()["coverage"] == {"tools_called": 0, "tools_total": 0}


def _text_result(text: str, *, is_error: bool = False, structured: dict[str, Any] | None = None) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=text)], is_error=is_error, structured_content=structured
    )


class TestSampleArguments:
    """[smoke.arguments]: the call the server's author expects to work."""

    async def _run(
        self,
        session: FakeSession,
        tool: Tool,
        samples: dict[str, dict[str, Any]],
        *,
        annotate_error: Any = None,
        call_all: bool = False,
    ) -> dict[tuple[str, str | None], SmokeCheckResult]:
        report = await run_smoke_checks(
            session,  # type: ignore[arg-type]
            [tool],
            call_all=call_all,
            catalog_complete=True,
            sample_arguments=samples,
            annotate_error=annotate_error,
        )
        return {(check.check_id, check.tool_name): check for check in report.checks}

    async def test_one_call_with_the_exact_arguments_feeds_both_checks(self) -> None:
        session = FakeSession({"reader": _text_result("ok", structured={"result": "ok"})})
        arguments = {"q": "ord_123", "extra": [1, {"deep": True}]}

        checks = await self._run(session, read_only_tool(output_schema=OUTPUT_SCHEMA), {"reader": arguments})

        assert checks[(CHECK_SAMPLE_ARGUMENTS, "reader")].verdict is SmokeVerdict.PASS
        assert checks[(CHECK_SAMPLE_ARGUMENTS, "reader")].details["response"]["first_text"] == '"ok"'
        structured = checks[(CHECK_STRUCTURED_CONTENT, "reader")]
        assert structured.verdict is SmokeVerdict.PASS
        assert "response" not in structured.details
        assert [args for name, args in session.calls if name == "reader"] == [arguments, {"q": 42}]

    async def test_a_tool_without_an_output_schema_is_called_too(self) -> None:
        session = FakeSession({"reader": _text_result("ok")})

        checks = await self._run(session, read_only_tool(), {"reader": {}})

        assert checks[(CHECK_SAMPLE_ARGUMENTS, "reader")].verdict is SmokeVerdict.PASS
        structured = checks[(CHECK_STRUCTURED_CONTENT, "reader")]
        assert structured.verdict is SmokeVerdict.SKIP
        assert "not called" not in structured.message
        assert session.calls[0] == ("reader", {})

    @pytest.mark.parametrize("call_all", [False, True])
    async def test_a_write_tool_gets_invalid_arguments_only_with_call_all(self, call_all: bool) -> None:
        writer = Tool(name="writer", input_schema=read_only_tool().input_schema)
        session = FakeSession({"writer": _text_result("ok")})

        checks = await self._run(session, writer, {"writer": {"q": "x"}}, call_all=call_all)

        sent = [args for name, args in session.calls if name == "writer"]
        assert sent == ([{"q": "x"}, {"q": 42}] if call_all else [{"q": "x"}])
        invalid = checks[(CHECK_INVALID_ARGUMENTS, "writer")]
        assert ("[smoke.arguments] allows only the call" in invalid.message) is not call_all

    @pytest.mark.parametrize(
        ("answer", "message"),
        [
            (_text_result("no such order", is_error=True), "returned an isError tool result"),
            (MCPError(ERROR_INVALID_PARAMS, "no such order"), 'JSON-RPC error -32602 to the configured arguments: "no'),
            (MCPError(ERROR_INTERNAL, "boom"), "JSON-RPC error -32603"),
        ],
    )
    async def test_an_error_answer_fails(self, answer: Any, message: str) -> None:
        session = FakeSession({"reader": answer})

        checks = await self._run(session, read_only_tool(output_schema=OUTPUT_SCHEMA), {"reader": {"q": "x"}})

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "reader")]
        assert sample.verdict is SmokeVerdict.FAIL
        assert message in sample.message
        assert sample.details["called"] is True
        structured = checks[(CHECK_STRUCTURED_CONTENT, "reader")]
        assert structured.verdict is SmokeVerdict.SKIP
        assert CHECK_SAMPLE_ARGUMENTS in structured.message

    @pytest.mark.parametrize(
        ("answer", "message"),
        [
            (sdk_timeout(), "did not answer within 30s"),
            (sdk_connection_closed(), "connection closed"),
            (OSError("pipe"), "raised OSError"),
            (object(), "requested interactive input"),
        ],
    )
    async def test_no_answer_skips(self, answer: Any, message: str) -> None:
        checks = await self._run(FakeSession({"reader": answer}), read_only_tool(), {"reader": {"q": "x"}})

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "reader")]
        assert sample.verdict is SmokeVerdict.SKIP
        assert message in sample.message

    @pytest.mark.parametrize(
        ("status", "verdict"), [(429, SmokeVerdict.SKIP), (503, SmokeVerdict.SKIP), (500, SmokeVerdict.FAIL)]
    )
    async def test_the_http_status_separates_throttling_from_an_error(self, status: int, verdict: SmokeVerdict) -> None:
        session = FakeSession({"reader": MCPError(ERROR_INTERNAL, "Server returned an error response")})

        checks = await self._run(
            session,
            read_only_tool(),
            {"reader": {"q": "x"}},
            annotate_error=lambda exc, tool: HTTPRefusedCallError(exc, status) if tool == "reader" else exc,
        )

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "reader")]
        assert sample.verdict is verdict
        assert sample.details["http_status"] == status

    async def test_an_answer_too_large_to_read_skips(self) -> None:
        checks = await self._run(
            FakeSession({"reader": MCPError(ERROR_CONNECTION_CLOSED, "Connection closed")}),
            read_only_tool(),
            {"reader": {"q": "x"}},
            annotate_error=lambda exc, _tool: UnreadAnswerError(exc),
        )

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "reader")]
        assert sample.verdict is SmokeVerdict.SKIP
        assert "over the read limit" in sample.message

    async def test_a_result_that_breaks_the_output_schema_fails_only_the_schema_check(self) -> None:
        session = FakeSession({"reader": RuntimeError("Invalid structured content returned by tool reader")})

        checks = await self._run(session, read_only_tool(output_schema=OUTPUT_SCHEMA), {"reader": {"q": "x"}})

        assert checks[(CHECK_SAMPLE_ARGUMENTS, "reader")].verdict is SmokeVerdict.PASS
        assert checks[(CHECK_STRUCTURED_CONTENT, "reader")].verdict is SmokeVerdict.FAIL

    @pytest.mark.parametrize("output_schema", [None, OUTPUT_SCHEMA])
    async def test_a_transport_runtime_error_is_not_an_answer(self, output_schema: dict[str, Any] | None) -> None:
        session = FakeSession({"reader": RuntimeError("Cannot send a request, as the client has been closed.")})

        checks = await self._run(session, read_only_tool(output_schema=output_schema), {"reader": {"q": "x"}})

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "reader")]
        assert (sample.verdict, sample.message) == (SmokeVerdict.SKIP, "tools/call raised RuntimeError")
        assert "called" not in sample.details
        assert checks[(CHECK_STRUCTURED_CONTENT, "reader")].verdict is SmokeVerdict.SKIP
        assert "crashed: RuntimeError" in checks[(CHECK_INVALID_ARGUMENTS, "reader")].message

    async def test_an_unknown_tool_name_is_reported_and_never_called(self) -> None:
        session = FakeSession()

        checks = await self._run(session, read_only_tool(), {"raeder": {"q": "x"}})

        sample = checks[(CHECK_SAMPLE_ARGUMENTS, "raeder")]
        assert sample.verdict is SmokeVerdict.SKIP
        assert "not in the server's tool catalog" in sample.message
        assert "raeder" not in [name for name, _ in session.calls]

    async def test_a_name_listed_twice_is_called_once_and_both_entries_judge_that_answer(self) -> None:
        tool = read_only_tool(output_schema=OUTPUT_SCHEMA)
        session = FakeSession({"reader": _text_result("ok", structured={"result": "ok"})})

        report = await run_smoke_checks(
            session,  # type: ignore[arg-type]
            [tool, tool],
            call_all=False,
            catalog_complete=True,
            sample_arguments={"reader": {"q": "x"}},
        )

        assert [args for name, args in session.calls if name == "reader"] == [{"q": "x"}, {"q": 42}, {"q": 42}]
        assert len([c for c in report.checks if c.check_id == CHECK_SAMPLE_ARGUMENTS]) == 1
        structured = [c.verdict for c in report.checks if c.check_id == CHECK_STRUCTURED_CONTENT]
        assert structured == [SmokeVerdict.PASS, SmokeVerdict.PASS]

    async def test_an_answer_is_released_once_its_tool_is_judged(self) -> None:
        first: list[weakref.ref[CallToolResult]] = []
        alive: list[bool] = []

        class Session(FakeSession):
            async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, **kwargs: Any) -> Any:
                if name == "second" and arguments == {"q": "x"}:
                    gc.collect()
                    alive.append(first[0]() is not None)
                result = _text_result("ok")
                if name == "first" and not first:
                    first.append(weakref.ref(result))
                return result

        tools = [read_only_tool("first"), read_only_tool("second")]
        await run_smoke_checks(
            Session(),  # type: ignore[arg-type]
            tools,
            call_all=False,
            catalog_complete=True,
            sample_arguments={"first": {"q": "x"}, "second": {"q": "x"}},
        )

        assert alive == [False]

    async def test_a_misspelled_name_does_not_count_as_a_tool(self, caplog: pytest.LogCaptureFixture) -> None:
        report = await run_smoke_checks(
            FakeSession(),  # type: ignore[arg-type]
            [read_only_tool()],
            call_all=False,
            catalog_complete=True,
            sample_arguments={"raeder": {}},
        )
        report.checks.append(SmokeCheckResult("smoke_network_boundary", SmokeVerdict.SKIP, "not listed", "fecth"))

        with caplog.at_level(logging.INFO):
            log_smoke_outcome(report)

        assert (report.tools_called, report.tools_total) == (1, 1)
        assert "plus the" not in caplog.text


@pytest.mark.parametrize(
    ("schema", "answer"),
    [
        (OUTPUT_SCHEMA, {}),
        (OUTPUT_SCHEMA, {"structured_content": {"wrong_key": 1}}),
        ({"$ref": "#/$defs/missing"}, {"structured_content": {}}),
        ({"type": "no-such-type"}, {"structured_content": {}}),
    ],
)
async def test_the_sdk_words_its_output_schema_errors_as_expected(schema: dict[str, Any], answer: Any) -> None:
    """The SDK has no type for these errors, so the checks recognize its text."""
    send, receive = anyio.create_memory_object_stream[Any](1)
    async with send, receive:
        session = ClientSession(receive, send)
        session._tool_output_schemas["reader"] = schema

        with pytest.raises(RuntimeError) as raised:
            await session.validate_tool_result("reader", CallToolResult(content=[], **answer))

    assert smoke._breaks_output_schema(raised.value)


def test_a_result_is_not_formatted_to_look_for_a_schema_error() -> None:
    class Result:
        def __str__(self) -> str:
            raise AssertionError("a tool result can be large")

    assert not smoke._breaks_output_schema(Result())
