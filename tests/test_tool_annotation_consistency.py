"""Tests for the tool-annotation consistency rules and the intent reader behind them."""

from typing import Any

from mcp_types import Tool, ToolAnnotations
import pytest

from mcpscore.rules import AuditData, RuleSeverity
from mcpscore.rules.base import SKIP_REASON_NOT_APPLICABLE
from mcpscore.rules.tool_intent import ToolIntent, moves_money, sends_outbound, tool_intent
from mcpscore.rules.tools import (
    ToolsAnnotationsDestructiveDeclaredRule,
    ToolsAnnotationsHintsConsistentRule,
    ToolsAnnotationsIdempotencyKeyRule,
    ToolsAnnotationsMoneyDeclaredRule,
    ToolsAnnotationsReadOnlyDeclaredRule,
)


def tool(name: str, description: str | None = None, **hints: Any) -> Tool:
    return Tool(
        name=name,
        description=description,
        inputSchema={"type": "object"},
        annotations=ToolAnnotations(**hints) if hints else None,
    )


@pytest.mark.parametrize(
    ("name", "description", "intent"),
    [
        ("delete_file", None, ToolIntent.DESTRUCTIVE),
        ("deleteFile", None, ToolIntent.DESTRUCTIVE),
        ("github_delete_repo", None, ToolIntent.DESTRUCTIVE),
        ("drop_table", None, ToolIntent.DESTRUCTIVE),
        ("chart_remove_indicator", "Delete an indicator instance from the chart.", ToolIntent.DESTRUCTIVE),
        ("purge_cache", "Permanently deletes every cached page.", ToolIntent.DESTRUCTIVE),
        ("get_user", "Get a user by ID.", ToolIntent.READ),
        ("list-channels", None, ToolIntent.READ),
        ("slack.search_messages", None, ToolIntent.READ),
        ("searchIcons", "Search 20,000 icons.", ToolIntent.READ),
        # Ambiguous words are left alone rather than guessed.
        ("truncate_to_tokens", "Truncate text to at most N tokens.", ToolIntent.UNKNOWN),
        ("text_purge_v1", "Removes invisible Unicode characters from a text string.", ToolIntent.UNKNOWN),
        ("ship_spec", "Drop a spec file in .specs/ so the autopilot picks it up.", ToolIntent.UNKNOWN),
        ("remove_background", "Remove the background from an image.", ToolIntent.UNKNOWN),
        # The description's own verb decides over the name.
        ("delete_person_preview", "Create a durable, non-mutating snapshot first.", ToolIntent.UNKNOWN),
        ("delete_accounting_run", "Hide one run from normal lists; its data is kept.", ToolIntent.UNKNOWN),
        ("restore_drop", "Bring back an expired drop.", ToolIntent.UNKNOWN),
        ("clear_filters", "Wipe every predicate applied to a layer.", ToolIntent.UNKNOWN),
        ("wipe_disk", None, ToolIntent.DESTRUCTIVE),
        # A description repeating the name's verb keeps a name-only verb's evidence.
        ("drop_table", "Drop a database table.", ToolIntent.DESTRUCTIVE),
        ("wipe_disk", "Wipe all data on the disk.", ToolIntent.DESTRUCTIVE),
        # Previews and dry runs of a delete do not delete.
        ("delete_file_preview", "Preview the effects of deleting a file without changing it.", ToolIntent.UNKNOWN),
        ("delete_repo", "Preview what deleting the repository would remove.", ToolIntent.UNKNOWN),
        ("dry_run_delete", None, ToolIntent.UNKNOWN),
        # A description that joins a changing action is not a read.
        ("get_user", "Get or create a user by ID.", ToolIntent.UNKNOWN),
        ("list_jobs", "List jobs and cancel the stale ones.", ToolIntent.UNKNOWN),
        ("search_docs", "Search the docs and return the best matches.", ToolIntent.READ),
        # An explicit delete description wins over a qualifier that names the object.
        ("delete_plan", "Delete a subscription plan permanently.", ToolIntent.DESTRUCTIVE),
        ("delete_estimate", "Delete an estimate permanently.", ToolIntent.DESTRUCTIVE),
        # A changing action anywhere in the description, conditional or late, makes a read unknown.
        ("get_user", "Get the current user from the database and delete it.", ToolIntent.UNKNOWN),
        ("get_user", "Get a user and, if absent, create it.", ToolIntent.UNKNOWN),
        # A read verb with a change in the name or the description is not a read.
        ("get_or_create_user", None, ToolIntent.UNKNOWN),
        ("get_api_key", "Create a free API key for an email address.", ToolIntent.UNKNOWN),
        ("weather", "Current weather for a city.", ToolIntent.UNKNOWN),
        ("forget_everything_now", None, ToolIntent.UNKNOWN),
    ],
)
def test_tool_intent(name: str, description: str | None, intent: ToolIntent):
    assert tool_intent(tool(name, description)) is intent


class TestToolsAnnotationsDestructiveDeclaredRule:
    def test_metadata(self):
        rule = ToolsAnnotationsDestructiveDeclaredRule()
        assert rule.rule_id == "tools_annotations_destructive_declared"
        assert rule.severity is RuleSeverity.HIGH
        assert "ToolAnnotations" in rule.basis

    @pytest.mark.parametrize("hints", [{"destructiveHint": False}, {"readOnlyHint": True}])
    def test_fails_a_delete_tool_declared_safe(self, hints: dict[str, bool]):
        result = ToolsAnnotationsDestructiveDeclaredRule().check(
            AuditData(tools=[tool("delete_file", **hints), tool("get_file", readOnlyHint=True)])
        )
        assert not result.passed
        assert result.details["understated_tools"] == ["delete_file"]
        assert result.details["issues"][0]["entity_index"] == 0

    @pytest.mark.parametrize("hints", [{}, {"destructiveHint": True}, {"readOnlyHint": False, "idempotentHint": True}])
    def test_passes_a_delete_tool_left_destructive(self, hints: dict[str, bool]):
        result = ToolsAnnotationsDestructiveDeclaredRule().check(AuditData(tools=[tool("delete_file", **hints)]))
        assert result.passed

    def test_skips_a_catalog_without_delete_tools(self):
        rule = ToolsAnnotationsDestructiveDeclaredRule()
        assert (
            rule.skip_reason(AuditData(tools=[tool("get_file", destructiveHint=False)])) == SKIP_REASON_NOT_APPLICABLE
        )
        assert rule.skip_reason(AuditData(tools=[tool("delete_file")])) is None


class TestToolsAnnotationsReadOnlyDeclaredRule:
    def test_metadata(self):
        rule = ToolsAnnotationsReadOnlyDeclaredRule()
        assert rule.rule_id == "tools_annotations_read_only_declared"
        assert rule.severity is RuleSeverity.LOW

    def test_fails_an_annotated_read_tool_without_read_only_hint(self):
        result = ToolsAnnotationsReadOnlyDeclaredRule().check(
            AuditData(tools=[tool("list_users", openWorldHint=False), tool("get_user", readOnlyHint=True)])
        )
        assert not result.passed
        assert result.details["tools_without_read_only_hint"] == ["list_users"]

    def test_accepts_an_explicit_false(self):
        # A read-named tool may still change state (charging, minting a key); its explicit choice stands.
        result = ToolsAnnotationsReadOnlyDeclaredRule().check(AuditData(tools=[tool("get_report", readOnlyHint=False)]))
        assert result.passed

    def test_skips_read_tools_without_any_hint(self):
        # Missing annotations altogether are tools_annotations_present's finding, not this rule's.
        rule = ToolsAnnotationsReadOnlyDeclaredRule()
        assert rule.skip_reason(AuditData(tools=[tool("get_user")])) == SKIP_REASON_NOT_APPLICABLE
        assert rule.skip_reason(AuditData(tools=[tool("get_user", title="User")])) == SKIP_REASON_NOT_APPLICABLE


class TestToolsAnnotationsHintsConsistentRule:
    def test_metadata(self):
        rule = ToolsAnnotationsHintsConsistentRule()
        assert rule.rule_id == "tools_annotations_hints_consistent"
        assert rule.severity is RuleSeverity.LOW

    def test_fails_read_only_and_destructive(self):
        result = ToolsAnnotationsHintsConsistentRule().check(
            AuditData(tools=[tool("find_curriculum", readOnlyHint=True, destructiveHint=True)])
        )
        assert not result.passed
        assert result.details["contradictory_tools"] == ["find_curriculum"]

    @pytest.mark.parametrize("hints", [{"readOnlyHint": True}, {"readOnlyHint": True, "destructiveHint": False}])
    def test_passes_a_consistent_read_only_tool(self, hints: dict[str, bool]):
        assert ToolsAnnotationsHintsConsistentRule().check(AuditData(tools=[tool("find", **hints)])).passed

    def test_skips_without_read_only_tools(self):
        rule = ToolsAnnotationsHintsConsistentRule()
        assert rule.skip_reason(AuditData(tools=[tool("x", readOnlyHint=False, destructiveHint=True)])) == (
            SKIP_REASON_NOT_APPLICABLE
        )


def test_rules_defer_to_the_catalog_checks_when_tools_are_missing():
    for rule in (
        ToolsAnnotationsDestructiveDeclaredRule(),
        ToolsAnnotationsReadOnlyDeclaredRule(),
        ToolsAnnotationsHintsConsistentRule(),
    ):
        assert rule.skip_reason(AuditData(tools=[])) == SKIP_REASON_NOT_APPLICABLE


MONEY_MOVING = [
    "charge_card",
    "refund_payment",
    "create_payout",
    "transfer_funds",
    "pay_invoice",
    "create_payment",
    "capture_payment",
    "send_money",
    "release_payment",
    "approve_payment",
    "submit_payment_order",
    "refund",
    "stripe_create_refund",
    "createCharge",
    "execute_wire",
    "charge_card_with_payment_method",
    "pay_invoice_with_payment_method",
    "send_money_to_user",
    "create_payout_batch",
    "create_instant_payout",
    "send_bulk_payments",
]
NOT_MONEY_MOVING = [
    # A money word as a noun phrase, or a non-money object.
    "pay_period",
    "charge_history",
    "refund_policy",
    "transfer_status",
    "transfer_ownership",
    "capture_screenshot",
    "withdraw_application",
    "create_payment_link",
    "create_payment_receipt",
    "create_cash_account",
    "create_payment_request",
    "create_report_for_payments",
    "create_receipt_for_payment",
    "create_new_report",
    # Reading money data.
    "list_charges",
    "get_refund",
    "get_payment_draft",
    "list_account_payment_details",
    "search_bills",
    "get_transaction_totals",
    "list_invoice_match_candidates",
    # Preparing a payment moves nothing; releasing it is a separate step.
    "draft_payment",
    "prepare_transfer",
    "quote_payment",
    "preview_charge",
    # Changes that move no money.
    "cancel_subscription",
    "revoke_mandate",
    "match_invoice",
    "create_invoice",
    "update_invoice",
    "create_card",
    "update_card_limit",
]


@pytest.mark.parametrize("name", MONEY_MOVING)
def test_money_moving_names(name: str):
    assert moves_money(tool(name))


@pytest.mark.parametrize("name", NOT_MONEY_MOVING)
def test_names_that_do_not_move_money(name: str):
    assert not moves_money(tool(name))


@pytest.mark.parametrize(
    ("name", "sends"),
    [
        ("send_message", True),
        ("reply", True),
        ("forward", True),
        ("forward_email", True),
        ("gmail_forward_message", True),
        ("forward_geocode", False),
        ("forward_pass", False),
        ("forward_port", False),
        ("messages_reply", True),
        ("send_document", True),
        ("publish_post", True),
        ("create_signature_request", True),
        ("request_signature", True),
        ("create_draft", False),
        ("draft_reply", False),
        ("get_sent_message", False),
        ("list_sent", False),
        ("create_signature_template", False),
        ("send_draft", True),
        ("publish_draft", True),
        ("gmail_send_draft", True),
        ("send_draft_preview", False),
        ("create_draft_signature_request", False),
        ("create_signature_request_draft", False),
        ("create_signature_request_template", False),
        ("send_quote", True),
        ("send_estimate", True),
        ("send_quote_preview", False),
        ("create_quote", False),
        ("request_signature_template", False),
        ("create_signature_request_for_contract", True),
        ("weather_forecast", False),
        ("get_signature_request", False),
        ("list_signature_requests", False),
        ("delete_signature_request", False),
        ("cancel_signature_request", False),
    ],
)
def test_outbound_send_names(name: str, sends: bool):
    assert sends_outbound(tool(name)) is sends


class TestToolsAnnotationsMoneyDeclaredRule:
    rule = ToolsAnnotationsMoneyDeclaredRule()

    def test_metadata(self):
        assert self.rule.rule_id == "tools_annotations_money_declared"
        assert self.rule.severity is RuleSeverity.MEDIUM
        assert self.rule.group_name == "tools"
        assert "§ToolAnnotations" in self.rule.basis

    def test_fails_a_charge_tool_declared_read_only(self):
        tools = [tool("get_balance", read_only_hint=True), tool("charge_card", read_only_hint=True)]
        result = self.rule.check(AuditData(tools=tools))
        assert not result.passed
        assert result.details["understated_tools"] == ["charge_card"]
        assert result.details["issues"][0]["entity_index"] == 1
        assert result.details["issues"][0]["path"] == "/annotations/readOnlyHint"

    @pytest.mark.parametrize("hints", [{}, {"read_only_hint": False}, {"idempotent_hint": True}])
    def test_passes_a_charge_tool_not_declared_read_only(self, hints: dict[str, bool]):
        assert self.rule.check(AuditData(tools=[tool("charge_card", **hints)])).passed

    def test_skips_a_catalog_without_money_moving_tools(self):
        data = AuditData(tools=[tool("draft_payment", read_only_hint=True), tool("get_refund", read_only_hint=True)])
        assert self.rule.skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


def keyed(name: str, *keys: str, nested: bool = False, **hints: Any) -> Tool:
    properties: dict[str, Any] = {key: {"type": "string"} for key in keys}
    if nested:
        properties = {"options": {"type": "object", "properties": properties}}
    return Tool(
        name=name,
        inputSchema={"type": "object", "properties": {"amount": {"type": "integer"}, **properties}},
        annotations=ToolAnnotations(**hints),
    )


class TestToolsAnnotationsIdempotencyKeyRule:
    rule = ToolsAnnotationsIdempotencyKeyRule()

    def test_metadata(self):
        assert self.rule.rule_id == "tools_annotations_idempotency_key"
        assert self.rule.severity is RuleSeverity.LOW

    @pytest.mark.parametrize("name", ["charge_card", "send_message"])
    def test_fails_an_idempotent_payment_or_send_without_a_key(self, name: str):
        result = self.rule.check(AuditData(tools=[keyed(name, idempotent_hint=True)]))
        assert not result.passed
        assert result.details["tools_without_idempotency_key"] == [name]
        assert "optional quality recommendation" in result.message

    @pytest.mark.parametrize(
        ("keys", "nested"),
        [
            (("idempotency_key",), False),
            (("idempotencyKey",), False),
            (("Idempotency-Key",), False),
            (("request_id",), False),
            (("clientToken",), False),
            (("idempotency_key",), True),
        ],
    )
    def test_passes_with_a_key(self, keys: tuple[str, ...], nested: bool):
        data = AuditData(tools=[keyed("send_document", *keys, nested=nested, idempotent_hint=True)])
        assert self.rule.check(data).passed

    @pytest.mark.parametrize(
        "candidate",
        [
            keyed("send_message", idempotent_hint=False, open_world_hint=True),
            keyed("charge_card", read_only_hint=True, idempotent_hint=True),
            keyed("get_sent_message", idempotent_hint=True),
            Tool(name="send_message", inputSchema={"type": "object"}),
        ],
    )
    def test_out_of_scope_tools_skip(self, candidate: Tool):
        assert self.rule.skip_reason(AuditData(tools=[candidate])) == SKIP_REASON_NOT_APPLICABLE

    def test_an_input_schema_without_properties_has_no_key(self):
        result = self.rule.check(
            AuditData(
                tools=[
                    Tool(
                        name="send_message",
                        inputSchema={"type": "object"},
                        annotations=ToolAnnotations(idempotent_hint=True),
                    )
                ]
            )
        )
        assert not result.passed


def schema_tool(name: str, input_schema: dict[str, Any]) -> Tool:
    return Tool(name=name, inputSchema=input_schema, annotations=ToolAnnotations(idempotent_hint=True))


@pytest.mark.parametrize("control", ["disable_idempotency", "idempotency_ttl", "idempotent"])
def test_idempotency_controls_are_not_keys(control: str):
    result = ToolsAnnotationsIdempotencyKeyRule().check(
        AuditData(tools=[keyed("send_message", control, idempotent_hint=True)])
    )
    assert not result.passed


OPTIONS_WITH_KEY = {"type": "object", "properties": {"idempotency_key": {"type": "string"}}}


@pytest.mark.parametrize(
    "input_schema",
    [
        {"type": "object", "allOf": [{"properties": {"idempotency_key": {"type": "string"}}}]},
        {"type": "object", "anyOf": [{"properties": {"amount": {"type": "integer"}}}, True]},
        {"type": "object", "$ref": "#/$defs/base", "$defs": {"base": {"properties": {"request_id": {}}}}},
        {"type": "object", "$ref": "https://example.com/schemas/charge.json"},
        {
            "type": "object",
            "properties": {"options": {"$ref": "#/$defs/options"}},
            "$defs": {"options": OPTIONS_WITH_KEY},
        },
        {"type": "object", "if": {"required": ["fast"]}, "then": {"properties": {"idempotency_key": {}}}},
        {"type": "object", "dependentSchemas": {"amount": {"properties": {"request_id": {"type": "string"}}}}},
        {"type": "object", "$dynamicRef": "#meta"},
        {
            "type": "object",
            "patternProperties": {"^idempotency_key$": {"type": "string"}},
            "additionalProperties": False,
        },
        {"type": "object", "properties": {"options": {"type": "object", "patternProperties": {"^request_id$": {}}}}},
        {"type": "object", "properties": {"options": {"$id": "https://example.com/options", "$ref": "#/$defs/base"}}},
        {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {"options": {"$ref": "#/definitions/closed", "properties": {"idempotency_key": {}}}},
            "definitions": {"closed": {"type": "object", "additionalProperties": False}},
        },
    ],
)
def test_schemas_with_references_composition_or_patterns_are_not_judged(input_schema: dict[str, Any]):
    data = AuditData(tools=[schema_tool("charge_card", input_schema)])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


def test_a_key_next_to_an_unread_property_still_counts():
    input_schema = {
        "type": "object",
        "properties": {"options": {"$ref": "#/$defs/options"}, "idempotency_key": {"type": "string"}},
    }
    assert (
        ToolsAnnotationsIdempotencyKeyRule().check(AuditData(tools=[schema_tool("charge_card", input_schema)])).passed
    )


def test_a_plain_schema_without_a_key_fails():
    input_schema = {
        "type": "object",
        "properties": {
            "amount": {"type": "integer"},
            "memo": True,
            "options": OPTIONS_WITH_KEY | {"properties": {"note": {}}},
        },
    }
    result = ToolsAnnotationsIdempotencyKeyRule().check(AuditData(tools=[schema_tool("charge_card", input_schema)]))
    assert not result.passed


@pytest.mark.parametrize(
    "properties",
    [
        {"idempotency_key": False},
        {"idempotency_key": {"type": "null"}},
        {"options": {"type": "object", "properties": {"request_id": {"type": ["null"]}}}},
        {"options": {"type": "object", "properties": {"request_id": False}}},
    ],
)
def test_a_key_no_caller_can_supply_does_not_count(properties: dict[str, Any]):
    input_schema = {"type": "object", "properties": properties}
    result = ToolsAnnotationsIdempotencyKeyRule().check(AuditData(tools=[schema_tool("charge_card", input_schema)]))
    assert not result.passed


@pytest.mark.parametrize("declared", ["string", ["string", "null"]])
def test_nested_keys_on_a_non_object_property_do_not_count(declared: Any):
    options = {"type": declared, "properties": {"idempotency_key": {"type": "string"}}}
    input_schema = {"type": "object", "properties": {"options": options}}
    result = ToolsAnnotationsIdempotencyKeyRule().check(AuditData(tools=[schema_tool("charge_card", input_schema)]))
    assert not result.passed


def test_nested_keys_on_an_object_or_null_property_count():
    options = {"type": ["object", "null"], "properties": {"idempotency_key": {"type": "string"}}}
    input_schema = {"type": "object", "properties": {"options": options}}
    assert (
        ToolsAnnotationsIdempotencyKeyRule().check(AuditData(tools=[schema_tool("charge_card", input_schema)])).passed
    )


@pytest.mark.parametrize(
    "properties",
    [
        {"idempotency_key": {"not": {}}},
        {"idempotency_key": {"$ref": "#/$defs/never"}},
        {"options": {"type": "object", "properties": {"request_id": {"enum": []}}}},
        {"options": {"type": ["object", "null"], "const": None, "properties": {"idempotency_key": {}}}},
        {"options": {"type": ["object", "null"], "enum": [None], "properties": {"idempotency_key": {}}}},
        {"options": {"type": "object", "maxProperties": 0, "properties": {"idempotency_key": {}}}},
        {
            "options": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"idempotency_key": {}},
                "dependentRequired": {"idempotency_key": ["missing"]},
            }
        },
    ],
)
def test_keys_behind_unread_constraints_are_not_judged(properties: dict[str, Any]):
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": properties})])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


def test_a_readable_key_wins_over_an_unread_one():
    properties = {"request_id": {"not": {}}, "idempotency_key": {"type": "string"}}
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": properties})])
    assert ToolsAnnotationsIdempotencyKeyRule().check(data).passed


def test_a_key_below_the_inspected_levels_is_not_judged():
    retry = {"type": "object", "properties": {"idempotency_key": {"type": "string"}}}
    options = {"type": "object", "properties": {"retry": retry}}
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": {"options": options}})])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


@pytest.mark.parametrize(
    "properties",
    [
        {"payments": {"type": "array", "items": {"properties": {"idempotency_key": {"type": "string"}}}}},
        {
            "options": {
                "type": "object",
                "properties": {"lines": {"type": "array", "items": {"properties": {"id": {}}}}},
            }
        },
        {"lines": {"type": "array", "prefixItems": [{"type": "string"}, {"properties": {"request_id": {}}}]}},
        {"payouts": {"type": "object", "additionalProperties": {"properties": {"idempotency_key": {}}}}},
        {"batches": {"type": "object", "additionalProperties": {"type": "array", "items": {"properties": {"id": {}}}}}},
        {"payouts": {"type": "object", "unevaluatedProperties": {"properties": {"idempotency_key": {}}}}},
        {"payments": {"type": "array", "unevaluatedItems": {"properties": {"idempotency_key": {}}}}},
        {"options": {"$ref": "#/definitions/options", "type": "string"}},
    ],
)
def test_keys_inside_array_items_are_not_judged(properties: dict[str, Any]):
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": properties})])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


def test_a_map_at_the_root_is_not_judged():
    input_schema = {
        "type": "object",
        "properties": {"amount": {"type": "integer"}},
        "additionalProperties": {"properties": {"idempotency_key": {}}},
    }
    data = AuditData(tools=[schema_tool("charge_card", input_schema)])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE


def test_a_map_of_strings_still_fails():
    properties = {"metadata": {"type": "object", "additionalProperties": {"type": "string"}}}
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": properties})])
    assert not ToolsAnnotationsIdempotencyKeyRule().check(data).passed


@pytest.mark.parametrize(
    "properties",
    [
        {"recipients": {"type": "array", "items": {"type": "string"}}},
        {"tags": {"type": "array", "prefixItems": [{"type": "string"}, {"type": "integer"}]}},
        {"options": {"type": "object", "properties": {"cc": {"type": "array", "items": {"type": "string"}}}}},
        {"headers": {"type": "object", "additionalProperties": {"type": "array", "items": {"type": "string"}}}},
        {"body": {"type": "string", "items": {"properties": {"request_id": {"type": "string"}}}}},
        {"count": {"type": "integer", "additionalProperties": {"properties": {"request_id": {}}}}},
        {"currency": {"type": "string", "enum": ["usd", "eur"]}},
        {"options": {"type": "object", "properties": {"priority": {"type": "integer", "const": 1}}}},
    ],
)
def test_arrays_and_maps_of_scalars_still_fail(properties: dict[str, Any]):
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": properties})])
    assert not ToolsAnnotationsIdempotencyKeyRule().check(data).passed


def test_deeply_nested_arrays_are_bounded_and_not_judged():
    nested: dict[str, Any] = {"type": "string"}
    for _ in range(5000):
        nested = {"type": "array", "items": nested}
    data = AuditData(tools=[schema_tool("charge_card", {"type": "object", "properties": {"rows": nested}})])
    assert ToolsAnnotationsIdempotencyKeyRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE
