from dataclasses import replace

from mcp import Client
from mcp.server import MCPServer
from mcp_types import ResourcesCapability, ServerCapabilities, Tool
from pydantic import BaseModel
import pytest

from mcpscore.rules import AuditData, RuleSeverity
from mcpscore.rules.base import SKIP_REASON_INSUFFICIENT_DATA, SKIP_REASON_NOT_APPLICABLE
from mcpscore.rules.capabilities import (
    CapabilityPromptsListChangedRule,
    CapabilityPromptsPresentRule,
    CapabilityResourcesListChangedRule,
    CapabilityResourcesPresentRule,
    CapabilityToolsListChangedRule,
    CapabilityToolsPresentRule,
    _wire_str,
)


class TestWireStr:
    """The report must always show MCP wire field names, never SDK attribute names."""

    def test_none_stays_none(self):
        assert _wire_str(None) is None

    def test_non_model_falls_back_to_str(self):
        assert _wire_str("already a string") == "already a string"

    def test_model_renders_wire_aliases(self):
        capability = ResourcesCapability(subscribe=False, list_changed=True)
        assert _wire_str(capability) == "subscribe=False listChanged=True"

    def test_field_without_alias_uses_python_name(self):
        class Plain(BaseModel):
            flag: bool = True

        assert _wire_str(Plain()) == "flag=True"


DECLARATION_RULES = (
    (CapabilityToolsPresentRule, "tools"),
    (CapabilityPromptsPresentRule, "prompts"),
    (CapabilityResourcesPresentRule, "resources"),
)
"""Each consistency rule with the AuditData field carrying what the server served."""


def _audit_data(capabilities, feature, items):
    return AuditData(capabilities=capabilities, **{feature: items})


def test_declared_and_served_passes(capabilities_full):
    for rule_cls, feature in DECLARATION_RULES:
        result = rule_cls().check(_audit_data(capabilities_full, feature, [object()]))
        assert result.passed, feature


def test_neither_declared_nor_served_passes(capabilities_missing):
    """A tools-only server must not lose points for having no resources or prompts.

    The spec requires the declaration only of servers that *support* the
    feature; scoring its absence penalized the majority of real servers for a
    legitimate design choice.
    """
    for rule_cls, feature in DECLARATION_RULES:
        result = rule_cls().check(_audit_data(capabilities_missing, feature, None))
        assert result.passed, feature
        assert "only required of servers that support it" in result.message


def test_served_without_being_declared_fails(capabilities_missing):
    """The actual spec MUST: serving the feature obliges declaring it."""
    for rule_cls, feature in DECLARATION_RULES:
        result = rule_cls().check(_audit_data(capabilities_missing, feature, [object(), object()]))
        assert not result.passed, feature
        assert "MUST declare it" in result.message
        details = result.details or {}
        assert details["served"] is True
        assert details["declared"] is False


def test_declared_but_listing_does_not_answer_fails(capabilities_full):
    """Advertising a feature whose listing method fails is a broken promise."""
    for rule_cls, feature in DECLARATION_RULES:
        result = rule_cls().check(_audit_data(capabilities_full, feature, None))
        assert not result.passed, feature
        assert "No usable" in result.message


def test_declared_and_served_empty_passes(capabilities_full):
    """An empty list is a valid answer — a server may declare a feature it has none of yet."""
    for rule_cls, feature in DECLARATION_RULES:
        assert rule_cls().check(_audit_data(capabilities_full, feature, [])).passed, feature


def test_list_changed_rules_are_advisory():
    """The listChanged rules are optional per spec, so they may only ever cost a LOW point."""
    for rule in (
        CapabilityToolsListChangedRule(),
        CapabilityPromptsListChangedRule(),
        CapabilityResourcesListChangedRule(),
    ):
        assert rule.severity is RuleSeverity.LOW
        assert rule.basis is not None
        assert "optional" in rule.basis


def test_capabilities_feature_rules(capabilities_full, capabilities_missing):
    """Test that capability feature rules correctly validate advanced capabilities.

    This test verifies that rules for list_changed and subscribe features
    properly detect when these advanced capabilities are supported or missing
    in the server's capability declaration.
    """
    feature_rules = [
        CapabilityToolsListChangedRule(),
        CapabilityPromptsListChangedRule(),
        CapabilityResourcesListChangedRule(),
    ]

    for rule in feature_rules:
        assert rule.check(AuditData(capabilities=capabilities_full)).passed
        assert not rule.check(AuditData(capabilities=capabilities_missing)).passed


def test_capabilities_feature_rules_declared_but_disabled(capabilities_full):
    """A capability that is declared but has the feature flag off must fail with 'not supported'.

    Distinct from the capability being absent: this exercises the middle arm
    (present, flag false) of each feature rule.
    """
    caps = replace(
        capabilities_full,
        tools=replace(capabilities_full.tools, list_changed=False),
        prompts=replace(capabilities_full.prompts, list_changed=False),
        resources=replace(capabilities_full.resources, list_changed=False),
    )
    feature_rules = [
        CapabilityToolsListChangedRule(),
        CapabilityPromptsListChangedRule(),
        CapabilityResourcesListChangedRule(),
    ]

    for rule in feature_rules:
        result = rule.check(AuditData(capabilities=caps))
        assert result.passed is False
        assert "not declared as true" in result.message


class TestListingNeverAttempted:
    """A listing the auditor never ran must not be scored as a failed listing.

    Regression for the review finding on PR #57: the session path lists a
    feature only when the server declares it, and `audit_modern_only` collects
    tools alone from the stateless probe. Treating `items is None` as "the
    listing did not answer" failed a modern server that declares resources and
    prompts for 10 CRITICAL points it had done nothing to deserve.
    """

    def test_modern_only_shape_skips_uncollected_listings(self, capabilities_full):
        """Modern probe path: tools observed, resources/prompts never listed."""
        data = AuditData(
            capabilities=capabilities_full,
            tools=[object()],
            listings_attempted=frozenset({"tools"}),
        )

        assert CapabilityToolsPresentRule().skip_reason(data) is None
        assert CapabilityToolsPresentRule().check(data).passed
        for rule_cls in (CapabilityResourcesPresentRule, CapabilityPromptsPresentRule):
            assert rule_cls().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA

    def test_attempted_listing_is_judged(self, capabilities_full):
        """Once a listing ran, silence really does mean it did not answer."""
        data = AuditData(
            capabilities=capabilities_full,
            resources=None,
            listings_attempted=frozenset({"resources"}),
        )

        rule = CapabilityResourcesPresentRule()
        assert rule.skip_reason(data) is None
        result = rule.check(data)
        assert not result.passed
        assert "No usable" in result.message

    def test_default_audit_data_attempts_nothing(self):
        """The default is 'not attempted', so no rule can fail on absent data."""
        for rule_cls, _ in DECLARATION_RULES:
            assert rule_cls().skip_reason(AuditData()) == SKIP_REASON_INSUFFICIENT_DATA


class TestListChangedAdvisoryScope:
    """The advisory only judges a feature the server actually offers.

    From the 2026-07-29 registry sweep: 2,798 servers failed
    `capability_prompts_list_changed` with no prompts at all, and 2,582 failed
    the resources one with no resources — penalised for not announcing changes
    to something they do not have.
    """

    def test_absent_feature_is_not_applicable(self, capabilities_missing):
        for rule_cls in (
            CapabilityToolsListChangedRule,
            CapabilityPromptsListChangedRule,
            CapabilityResourcesListChangedRule,
        ):
            assert rule_cls().skip_reason(AuditData(capabilities=capabilities_missing)) == SKIP_REASON_NOT_APPLICABLE

    def test_declared_feature_is_still_judged(self, capabilities_full):
        """The signal we keep: the feature exists, so the advice applies."""
        data = AuditData(capabilities=capabilities_full)
        for rule_cls in (
            CapabilityToolsListChangedRule,
            CapabilityPromptsListChangedRule,
            CapabilityResourcesListChangedRule,
        ):
            assert rule_cls().skip_reason(data) is None
            assert rule_cls().check(data).passed

    def test_declared_but_disabled_still_fails(self, capabilities_full):
        caps = replace(capabilities_full, tools=replace(capabilities_full.tools, list_changed=False))
        rule = CapabilityToolsListChangedRule()
        data = AuditData(capabilities=caps)

        assert rule.skip_reason(data) is None
        assert not rule.check(data).passed


LIST_CHANGED_RULES = [
    (CapabilityToolsListChangedRule, "tools"),
    (CapabilityPromptsListChangedRule, "prompts"),
    (CapabilityResourcesListChangedRule, "resources"),
]


def _declared(feature: str, *, list_changed: bool = False) -> ServerCapabilities:
    return ServerCapabilities.model_validate({feature: {"listChanged": list_changed}})


class TestListChangedOnAnEmptyCatalog:
    """SDKs declare features by default, so an empty catalog is a feature the server does not offer."""

    @pytest.mark.parametrize("list_changed", [True, False])
    @pytest.mark.parametrize(("rule_cls", "feature"), LIST_CHANGED_RULES)
    def test_declared_but_empty_is_not_applicable(self, rule_cls, feature: str, list_changed: bool):
        data = AuditData(
            capabilities=_declared(feature, list_changed=list_changed), resource_templates=[], **{feature: []}
        )
        assert rule_cls().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE

    @pytest.mark.parametrize(("rule_cls", "feature"), LIST_CHANGED_RULES)
    def test_a_served_catalog_is_judged(self, rule_cls, feature: str):
        data = AuditData(capabilities=_declared(feature), resource_templates=[], **{feature: [object()]})
        assert rule_cls().skip_reason(data) is None

    @pytest.mark.parametrize(("rule_cls", "feature"), LIST_CHANGED_RULES)
    def test_a_failed_listing_is_judged(self, rule_cls, feature: str):
        error = {feature: {"outcome": "rpc_error", "page_index": 0, "error_code": -32603}}
        for items in (None, []):  # [] with an error is a catalog recovered on the stateless lifecycle.
            data = AuditData(
                capabilities=_declared(feature), resource_templates=[], listing_errors=error, **{feature: items}
            )
            assert rule_cls().skip_reason(data) is None

    @pytest.mark.parametrize(("rule_cls", "feature"), LIST_CHANGED_RULES)
    def test_a_listing_cut_short_is_judged(self, rule_cls, feature: str):
        data = AuditData(
            capabilities=_declared(feature),
            resource_templates=[],
            incomplete_listings=frozenset({feature}),
            **{feature: []},
        )
        assert rule_cls().skip_reason(data) is None

    def test_an_empty_catalog_recovered_after_a_truncated_session_listing_is_judged(self):
        """A repeated cursor leaves no listing error, and recovery clears the incomplete marker."""
        data = AuditData(capabilities=_declared("tools"), tools=[], catalog_versions={"tools": "2026-07-28"})
        assert CapabilityToolsListChangedRule().skip_reason(data) is None

    def test_templates_count_as_resources(self):
        data = AuditData(capabilities=_declared("resources"), resources=[], resource_templates=[object()])  # type: ignore[list-item]
        assert CapabilityResourcesListChangedRule().skip_reason(data) is None

    @pytest.mark.parametrize(("error_code", "expected"), [(-32601, SKIP_REASON_NOT_APPLICABLE), (-32603, None)])
    def test_only_an_unimplemented_template_listing_means_no_templates(self, error_code: int, expected: str | None):
        data = AuditData(
            capabilities=_declared("resources"),
            resources=[],
            listing_errors={"resource_templates": {"outcome": "rpc_error", "page_index": 0, "error_code": error_code}},
            incomplete_listings=frozenset({"resource_templates"}),
        )
        assert CapabilityResourcesListChangedRule().skip_reason(data) == expected

    @pytest.mark.parametrize("first_page", [[], [object()]])
    def test_a_template_listing_that_fails_on_a_later_page_is_judged(self, first_page: list):
        data = AuditData(
            capabilities=_declared("resources"),
            resources=[],
            resource_templates=first_page,
            listing_errors={"resource_templates": {"outcome": "rpc_error", "page_index": 1, "error_code": -32601}},
            incomplete_listings=frozenset({"resource_templates"}),
        )
        assert CapabilityResourcesListChangedRule().skip_reason(data) is None

    async def test_a_tools_only_sdk_server_is_judged_on_tools_alone(self):
        """The SDK default this rule has to survive: every feature declared, only tools registered."""
        server = MCPServer("tools-only")
        server.add_tool(lambda: "pong", name="ping", description="Answer pong.")
        async with Client(server, mode="legacy") as client:
            capabilities = client.server_capabilities
        assert capabilities is not None
        assert capabilities.prompts is not None
        assert capabilities.resources is not None
        data = AuditData(
            capabilities=capabilities,
            tools=[Tool(name="ping", input_schema={"type": "object"})],
            prompts=[],
            resources=[],
            resource_templates=[],
        )
        skipped = {feature: rule_cls().skip_reason(data) for rule_cls, feature in LIST_CHANGED_RULES}
        assert skipped == {
            "tools": None,
            "prompts": SKIP_REASON_NOT_APPLICABLE,
            "resources": SKIP_REASON_NOT_APPLICABLE,
        }


def test_declared_and_served_by_stateless_fallback_still_fails(capabilities_full):
    """A catalog recovered from the modern lifecycle does not excuse the failed session listing."""
    for rule_cls, feature in DECLARATION_RULES:
        audit_data = AuditData(
            capabilities=capabilities_full,
            listing_errors={feature: {"outcome": "rpc_error", "page_index": 0, "error_code": -32603}},
            catalog_versions={feature: "2026-07-28"},
            **{feature: [object(), object()]},
        )
        result = rule_cls().check(audit_data)
        assert not result.passed, feature
        assert "returned JSON-RPC error -32603" in result.message
        assert f"The 2 {feature} were collected on the 2026-07-28 stateless lifecycle instead" in result.message
        details = result.details or {}
        assert details["served"] is True
        assert details["catalog_version"] == "2026-07-28"
        assert details["collection_error"]["error_code"] == -32603


@pytest.mark.parametrize(("session", "noted"), [("2025-11-25", True), ("2026-07-28", False), ("2025-03-26", False)])
def test_failed_session_listing_names_a_non_object_output_root(capabilities_full, session: str, noted: bool):
    tool = Tool.model_validate(
        {"name": "get_alerts", "inputSchema": {"type": "object"}, "outputSchema": {"type": "array"}}
    )
    audit_data = AuditData(
        capabilities=capabilities_full,
        protocol_version=session,
        listing_errors={"tools": {"outcome": "rpc_error", "page_index": 0, "error_code": -32603}},
        catalog_versions={"tools": "2026-07-28"},
        tools=[tool],
    )
    message = CapabilityToolsPresentRule().check(audit_data).message
    assert ("outputSchema whose root is not an object, which 2025-11-25 does not allow" in message) is noted


def test_partial_session_listing_recovered_from_stateless_passes_with_a_note(capabilities_full):
    """The negotiated session served page one, so the capability promise held; the note says the rest."""
    for rule_cls, feature in DECLARATION_RULES:
        audit_data = AuditData(
            capabilities=capabilities_full,
            listing_errors={feature: {"outcome": "rpc_error", "page_index": 1, "error_code": -32602}},
            catalog_versions={feature: "2026-07-28"},
            **{feature: [object(), object(), object()]},
        )
        result = rule_cls().check(audit_data)
        assert result.passed, feature
        assert "served part of the catalog" in result.message
        assert f"the 3 {feature} judged come from the 2026-07-28 stateless listing" in result.message
        assert "serves 3 via" not in result.message
        details = result.details or {}
        assert details["catalog_version"] == "2026-07-28"
        assert details["collection_error"]["page_index"] == 1


def test_declared_and_served_by_session_has_no_catalog_version(capabilities_full):
    for rule_cls, feature in DECLARATION_RULES:
        result = rule_cls().check(_audit_data(capabilities_full, feature, [object()]))
        assert result.passed, feature
        assert "catalog_version" not in (result.details or {})
