"""Rules over the server's declared capabilities.

Two kinds of rule live here, and the distinction is deliberate:

- **Consistency rules** (CRITICAL) enforce a real spec MUST — "servers that
  support tools/resources/prompts MUST declare the corresponding capability".
  They compare what the server *declares* against what it actually *serves*,
  so a server that legitimately offers no resources is not penalized for the
  capability being absent; only a mismatch fails.
- **Advisory rules** (LOW) cover `listChanged`, which the spec calls optional
  ("servers can support neither, either, or both"). They are mcpscore quality
  opinions — an agent holding a stale tool list is a real UX problem — and
  their severity says so rather than dressing a recommendation as a
  requirement.
"""

from abc import abstractmethod

from mcp_types import METHOD_NOT_FOUND, ServerCapabilities
from pydantic import BaseModel

from ..throttling import THROTTLED_STATUSES
from .base import (
    SKIP_REASON_INSUFFICIENT_DATA,
    SKIP_REASON_NOT_APPLICABLE,
    AuditData,
    BaseRule,
    RuleResult,
    RuleSeverity,
    requires_capabilities,
)
from .catalog_diagnostics import catalog_result, field_issue
from .registry import register_rule
from .tools import ToolsOutputSchemaRootObjectRule, non_object_output_roots


def _wire_str(capability: object | None) -> str | None:
    """Render a capability model using MCP wire field names (spec casing).

    Report messages and details are public output and must show the spec's
    field names (e.g. ``listChanged``), not the SDK's Python attribute names.
    """
    if not isinstance(capability, BaseModel):
        return None if capability is None else str(capability)
    fields = type(capability).model_fields
    return " ".join(f"{field.alias or name}={getattr(capability, name)}" for name, field in fields.items())


class CapabilityBaseRule(BaseRule):
    """Base class for all capabilities related audit rules.

    This abstract base class provides common functionality for rules that
    validate MCP server capabilities compliance. It handles the case where
    no capabilities info is available and delegates the actual validation
    to subclasses via the _check_capabilities method.
    """

    group_name = "capabilities"
    group_order = 3

    @requires_capabilities
    def check(self, capabilities: ServerCapabilities | None) -> RuleResult:
        """Execute the capabilities rule check.

        Args:
            capabilities: The capabilities info to validate

        Returns:
            RuleResult indicating whether the capabilities check passed

        """
        if capabilities is None:
            return RuleResult(
                rule_name=self.rule_name,
                severity=self.severity,
                passed=False,
                message="❌ Capabilities object is not available",
                details={"capabilities": None},
                suggested_fix=(
                    "Check the lifecycle response and connection in server logs, then retry the audit. "
                    "Capability metadata was unavailable, so support could not be assessed."
                ),
            )

        return self._check_capabilities(capabilities)

    @abstractmethod
    def _check_capabilities(self, capabilities: ServerCapabilities) -> RuleResult:
        """Perform the actual capabilities' validation.

        Args:
            capabilities: The capabilities to validate

        Returns:
            RuleResult with the validation outcome

        Note:
            This method must be implemented by subclasses to define
            the specific validation logic for each rule type.

        """
        ...


class CapabilityDeclarationRule(BaseRule):
    """Base class for the declared-vs-served consistency rules.

    The spec requires the *declaration* of a feature the server supports, never
    the feature itself: "Servers that support resources MUST declare the
    resources capability". A server that neither declares nor serves the
    feature passes, because that is a legitimate design choice (most MCP
    servers are tools-only).

    **Only judges a listing the auditor actually attempted.** `items is None`
    does not mean "the listing failed": the session path lists a feature only
    when the server declares it, and the modern-only probe path collects tools
    alone. Reading that silence as failure cost a modern server declaring
    resources and prompts 10 CRITICAL points for nothing. Rules whose listing
    was never attempted skip as insufficient-data — see `listings_attempted`.

    That gating also bounds what the rule can detect: serving a feature without
    declaring it is caught only when something else caused the listing to run.
    """

    group_name = "capabilities"
    group_order = 3

    feature: str = ""
    """Capability attribute name on ServerCapabilities (e.g. "resources")."""

    method: str = ""
    """The listing method this feature is served over (e.g. "resources/list")."""

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.CRITICAL

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when the declaration or the listing was not observed.

        That is a ``server/discover`` refused or throttled, a listing never attempted, or one whose first page was
        unread, throttled or gated.

        Silence is not evidence, and neither is an answer that was not read, a refusal for want of capacity, or one
        for want of a credential.
        """
        if self.feature not in audit_data.listings_attempted or audit_data.discover_unread:
            return SKIP_REASON_INSUFFICIENT_DATA
        error = audit_data.listing_errors.get(self.feature, {})
        unobserved = (
            error.get("outcome") == "unread"
            or error.get("http_status") in THROTTLED_STATUSES
            or error.get("credential_refusal") is True
        )
        if unobserved and error.get("page_index") == 0:
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    def _evaluate(
        self,
        capabilities: ServerCapabilities | None,
        items: list | None,
        listing_errors: dict | None = None,
        fallback_version: str | None = None,
    ) -> RuleResult:
        """Compare the declared capability against what the server served.

        ``fallback_version`` is the revision the catalog was recovered on after
        the session listing failed or broke off. The items were judged either
        way; this rule still fails when the negotiated session served nothing
        (the recorded error is on the first page), and passes with a note when
        it served part of the catalog.
        """
        collection_error = (listing_errors or {}).get(self.feature, {})
        suggested_fix = None
        declared = getattr(capabilities, self.feature, None) is not None if capabilities is not None else False
        served = items is not None
        session_served_nothing = fallback_version is not None and collection_error.get("page_index") == 0

        if declared and served and not session_served_nothing:
            passed = True
            if fallback_version is None:
                message = f"✅ Declares the {self.feature} capability and serves {len(items or [])} via {self.method}"
            else:
                # The count is the recovered catalog's, so do not attribute it to the session method.
                message = (
                    f"✅ Declares the {self.feature} capability; {self.method} on the negotiated session served "
                    f"part of the catalog, and the {len(items or [])} {self.feature} judged come from the "
                    f"{fallback_version} stateless listing"
                )
        elif not declared and not served:
            passed = True
            message = (
                f"✅ No {self.feature} catalog was collected and no capability was declared — "
                f"the {self.feature} capability is only required of servers that support it"
            )
        elif served and not declared:
            passed = False
            suggested_fix = (
                f"Declare capabilities.{self.feature} in server metadata to match the "
                f"{self.method} method you implement."
            )
            message = (
                f"❌ Server serves {len(items or [])} {self.feature} but does not declare the "
                f"{self.feature} capability — servers that support {self.feature} MUST declare it"
            )
        else:
            passed = False
            outcome = collection_error.get("outcome")
            if outcome == "invalid_response":
                message = f"❌ {self.method} returned an invalid catalog response."
                suggested_fix = (
                    f"Correct the reported response fields in {self.method} to match the "
                    f"expected catalog types, then audit again."
                )
            elif outcome == "timeout":
                message = f"❌ {self.method} timed out before a catalog page was collected."
                suggested_fix = f"Check {self.method} latency and server availability, then retry the audit."
            elif outcome == "rpc_error":
                status = collection_error.get("http_status")
                message = f"❌ {self.method} returned JSON-RPC error {collection_error.get('error_code')}" + (
                    f" with HTTP {status}." if status is not None else "."
                )
                suggested_fix = (
                    f"Check the server-side error for {self.method} and correct the method or "
                    f"access configuration, then retry."
                )
            else:
                message = (
                    f"❌ No usable {self.method} catalog was collected for the declared {self.feature} capability."
                )
                suggested_fix = (
                    f"Check the {self.method} response and connection in server logs, then "
                    f"retry. The audit could not determine a more specific cause."
                )
            if fallback_version is not None:
                message += (
                    f" The {len(items or [])} {self.feature} were collected on the {fallback_version} "
                    f"stateless lifecycle instead; clients on the negotiated session get none."
                )

        details = {
            f"capability_{self.feature}": _wire_str(getattr(capabilities, self.feature, None)),
            "declared": declared,
            "served": served,
            **(
                {"collection_error": collection_error}
                if collection_error and (not passed or fallback_version is not None)
                else {}
            ),
            **({"catalog_version": fallback_version} if fallback_version is not None else {}),
        }
        if served and not declared:
            # Use the common renderer only for this field-level failure. Keep
            # collection outcomes nested and passing results free of evidence.
            assert suggested_fix is not None  # noqa: S101 — authored by this branch above
            return catalog_result(
                rule_name=self.rule_name,
                severity=self.severity,
                passed=False,
                message=message,
                details=details,
                suggested_fix=suggested_fix,
                issues=[
                    field_issue(
                        "server",
                        None,
                        f"/capabilities/{self.feature}",
                        "missing_capability_declaration",
                        "a declaration matching the served catalog",
                    )
                ],
            )
        return RuleResult(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details=details,
            suggested_fix=suggested_fix,
        )


@register_rule
class CapabilityToolsPresentRule(CapabilityDeclarationRule):
    """Critical check: the declared tools capability matches what the server serves."""

    rule_id = "capability_tools_present"
    basis = "MCP 2025-11-25 Tools §Capabilities (servers supporting tools MUST declare the capability)"
    rule_order = 1
    feature = "tools"
    method = "tools/list"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Tools Declared Consistently"

    def check(self, audit_data: AuditData) -> RuleResult:
        """Compare the declared tools capability against the collected catalog."""
        result = self._evaluate(
            audit_data.capabilities,
            audit_data.tools,
            audit_data.listing_errors,
            fallback_version=audit_data.catalog_versions.get(self.feature),
        )
        # The likeliest cause of a session listing that fails while the stateless one succeeds: an output schema
        # root the session's revision forbids.
        if (
            not result.passed
            and self.feature in audit_data.catalog_versions
            and audit_data.protocol_version is not None
            and ToolsOutputSchemaRootObjectRule().applies_to(audit_data.protocol_version)
            and (offending := non_object_output_roots(audit_data.tools or []))
        ):
            result.message += (
                f" {len(offending)} tool(s) declare an outputSchema whose root is not an object, which "
                f"{audit_data.protocol_version} does not allow (see tools_output_schema_root_object)."
            )
        return result


class CapabilityListChangedRule(CapabilityBaseRule):
    """Base class for the advisory `listChanged` rules.

    `listChanged` is optional per the spec; these rules are mcpscore quality
    opinions, scored LOW — an agent that caches a tool list and never hears
    about changes silently works from a stale copy.

    **Only judges a feature the server actually offers.** A tools-only server
    has nothing to say about `prompts.listChanged`, and failing it for that was
    the same optionality error the presence rules carried until 1.1.0: the
    2026-07-29 registry sweep found 2,798 servers failing
    `capability_prompts_list_changed` with no prompts at all, and 2,582 the
    same for resources. Undeclared feature -> the advisory skips.

    A declared feature whose catalog is empty skips too, whatever the flag says:
    SDKs declare features by default, so the declaration alone is not an offer.
    A listing that failed or was cut short is not an empty catalog, and is judged.
    """

    feature: str = ""
    """Capability attribute this advisory is about (e.g. "prompts")."""

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when the server does not offer this feature at all."""
        capabilities = audit_data.capabilities
        if capabilities is None:
            return SKIP_REASON_INSUFFICIENT_DATA
        if getattr(capabilities, self.feature, None) is None or self._serves_nothing(audit_data):
            return SKIP_REASON_NOT_APPLICABLE
        return None

    def _serves_nothing(self, audit_data: AuditData) -> bool:
        """Whether every listing behind this feature was read whole and came back empty."""
        return _listed_empty(audit_data, self.feature)


def _listed_empty(audit_data: AuditData, listing: str) -> bool:
    """Whether the session served *listing* whole, without an error, and it has no items.

    A catalog recovered on another lifecycle says nothing about what the session offers.
    """
    return (
        getattr(audit_data, listing) == []
        and listing not in audit_data.listing_errors
        and listing not in audit_data.incomplete_listings
        and listing not in audit_data.catalog_versions
    )


@register_rule
class CapabilityToolsListChangedRule(CapabilityListChangedRule):
    """Advisory: the tools capability declares listChanged so clients can refresh a stale list.

    Optional per the spec — an mcpscore quality opinion, scored LOW: without
    it an agent caches the tools list and silently works from a stale copy.
    """

    rule_id = "capability_tools_list_changed"
    basis = "mcpscore recommendation; MCP 2025-11-25 Tools §Capabilities defines listChanged as optional"
    rule_order = 2
    feature = "tools"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Tools listChanged Declared"

    def _check_capabilities(self, capabilities: ServerCapabilities) -> RuleResult:
        """Advisory check: verify that capabilities.tools declares listChanged.

        Args:
            capabilities: Server capabilities to check

        Returns:
            RuleResult with the check outcome

        """
        missing_feature = not getattr(capabilities, "tools", None)
        if not hasattr(capabilities, "tools") or not capabilities.tools:
            passed = False
            message = "❌ Tools is not present in capabilities"
        elif not capabilities.tools.list_changed:
            passed = False
            message = "❌ capabilities.tools.listChanged is not declared as true"
        else:
            passed = True
            message = "✅ capabilities.tools.listChanged is declared as true (notifications not tested)."

        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details={"capability_tools": _wire_str(getattr(capabilities, "tools", None))},
            suggested_fix=(
                "If this server intentionally offers no tools, this advisory is not applicable. "
                "Otherwise verify that the capability metadata was collected correctly, then audit again."
                if missing_feature
                else (
                    "If the tools catalog can change, implement the applicable list-change notifications, "
                    "then declare capabilities.tools.listChanged=true. A static catalog may intentionally "
                    "omit this optional feature."
                )
            ),
            recommendation=not missing_feature,
            issues=[
                field_issue(
                    "server",
                    None,
                    "/capabilities/tools" if missing_feature else "/capabilities/tools/listChanged",
                    "missing_capability" if missing_feature else "list_changed_not_declared",
                    "collected metadata for an offered capability"
                    if missing_feature
                    else "true when list-change notifications are implemented",
                )
            ],
        )


@register_rule
class CapabilityPromptsPresentRule(CapabilityDeclarationRule):
    """Critical check: the declared prompts capability matches what the server serves."""

    rule_id = "capability_prompts_present"
    basis = "MCP 2025-11-25 Prompts §Capabilities (servers supporting prompts MUST declare the capability)"
    rule_order = 3
    feature = "prompts"
    method = "prompts/list"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Prompts Declared Consistently"

    def check(self, audit_data: AuditData) -> RuleResult:
        """Compare the declared prompts capability against the collected catalog."""
        return self._evaluate(
            audit_data.capabilities,
            audit_data.prompts,
            audit_data.listing_errors,
            fallback_version=audit_data.catalog_versions.get(self.feature),
        )


@register_rule
class CapabilityPromptsListChangedRule(CapabilityListChangedRule):
    """Advisory: the prompts capability declares listChanged so clients can refresh a stale list.

    Optional per the spec — an mcpscore quality opinion, scored LOW: without
    it an agent caches the prompts list and silently works from a stale copy.
    """

    rule_id = "capability_prompts_list_changed"
    basis = "mcpscore recommendation; MCP 2025-11-25 Prompts §Capabilities defines listChanged as optional"
    rule_order = 4
    feature = "prompts"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Prompts listChanged Declared"

    def _check_capabilities(self, capabilities: ServerCapabilities) -> RuleResult:
        """Advisory check: verify that capabilities.prompts declares listChanged.

        Args:
            capabilities: Server capabilities to check

        Returns:
            RuleResult with the check outcome

        """
        missing_feature = not getattr(capabilities, "prompts", None)
        if not hasattr(capabilities, "prompts") or not capabilities.prompts:
            passed = False
            message = "❌ Prompts is not present in capabilities"
        elif not capabilities.prompts.list_changed:
            passed = False
            message = "❌ capabilities.prompts.listChanged is not declared as true"
        else:
            passed = True
            message = "✅ capabilities.prompts.listChanged is declared as true (notifications not tested)."

        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details={"capability_prompts": _wire_str(getattr(capabilities, "prompts", None))},
            suggested_fix=(
                "If this server intentionally offers no prompts, this advisory is not applicable. "
                "Otherwise verify that the capability metadata was collected correctly, then audit again."
                if missing_feature
                else (
                    "If the prompts catalog can change, implement the applicable list-change "
                    "notifications, then declare capabilities.prompts.listChanged=true. A static catalog "
                    "may intentionally omit this optional feature."
                )
            ),
            recommendation=not missing_feature,
            issues=[
                field_issue(
                    "server",
                    None,
                    "/capabilities/prompts" if missing_feature else "/capabilities/prompts/listChanged",
                    "missing_capability" if missing_feature else "list_changed_not_declared",
                    "collected metadata for an offered capability"
                    if missing_feature
                    else "true when list-change notifications are implemented",
                )
            ],
        )


@register_rule
class CapabilityResourcesPresentRule(CapabilityDeclarationRule):
    """Critical check: the declared resources capability matches what the server serves."""

    rule_id = "capability_resources_present"
    basis = "MCP 2025-11-25 Resources §Capabilities (servers supporting resources MUST declare the capability)"
    rule_order = 5
    feature = "resources"
    method = "resources/list"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Resources Declared Consistently"

    def check(self, audit_data: AuditData) -> RuleResult:
        """Compare the declared resources capability against the collected catalog."""
        return self._evaluate(
            audit_data.capabilities,
            audit_data.resources,
            audit_data.listing_errors,
            fallback_version=audit_data.catalog_versions.get(self.feature),
        )


@register_rule
class CapabilityResourcesListChangedRule(CapabilityListChangedRule):
    """Advisory: the resources capability declares listChanged so clients can refresh a stale list.

    Optional per the spec — an mcpscore quality opinion, scored LOW: without
    it an agent caches the resources list and silently works from a stale copy.
    """

    rule_id = "capability_resources_list_changed"
    basis = "mcpscore recommendation; MCP 2025-11-25 Resources §Capabilities defines listChanged as optional"
    rule_order = 6
    feature = "resources"

    @property
    def rule_name(self) -> str:
        return "Capabilities - Resources listChanged Declared"

    def _serves_nothing(self, audit_data: AuditData) -> bool:
        """Count templates as resources; a server without the optional template listing has none."""
        templates_error = audit_data.listing_errors.get("resource_templates", {})
        # None means the first page failed; a later failure leaves the templates already read.
        not_implemented = (
            audit_data.resource_templates is None and templates_error.get("error_code") == METHOD_NOT_FOUND
        )
        no_templates = not_implemented or _listed_empty(audit_data, "resource_templates")
        return _listed_empty(audit_data, "resources") and no_templates

    def _check_capabilities(self, capabilities: ServerCapabilities) -> RuleResult:
        """Advisory check: verify that capabilities.resources declares listChanged.

        Args:
            capabilities: Server capabilities to check

        Returns:
            RuleResult with the check outcome

        """
        missing_feature = not getattr(capabilities, "resources", None)
        if not hasattr(capabilities, "resources") or not capabilities.resources:
            passed = False
            message = "❌ Resources is not present in capabilities"
        elif not capabilities.resources.list_changed:
            passed = False
            message = "❌ capabilities.resources.listChanged is not declared as true"
        else:
            passed = True
            message = "✅ capabilities.resources.listChanged is declared as true (notifications not tested)."

        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details={"capability_resources": _wire_str(getattr(capabilities, "resources", None))},
            suggested_fix=(
                "If this server intentionally offers no resources, this advisory is not applicable. "
                "Otherwise verify that the capability metadata was collected correctly, then audit again."
                if missing_feature
                else (
                    "If the resources catalog can change, implement the applicable list-change "
                    "notifications, then declare capabilities.resources.listChanged=true. A static "
                    "catalog may intentionally omit this optional feature."
                )
            ),
            recommendation=not missing_feature,
            issues=[
                field_issue(
                    "server",
                    None,
                    "/capabilities/resources" if missing_feature else "/capabilities/resources/listChanged",
                    "missing_capability" if missing_feature else "list_changed_not_declared",
                    "collected metadata for an offered capability"
                    if missing_feature
                    else "true when list-change notifications are implemented",
                )
            ],
        )


# `capability_resources_subscribe` and `capability_logging_present` were retired
# in 1.1.0; the reasons live in `retired.py`, which also generates the docs table.
