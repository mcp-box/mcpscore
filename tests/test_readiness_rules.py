"""Tests for the 2026 readiness rule pack and its scoring axis."""

from types import SimpleNamespace

import pytest

from mcpscore.mcp_auditor import MCPAuditor
from mcpscore.probes import (
    PROBE_DISCOVER,
    PROBE_GET_STREAM_REMOVED,
    PROBE_HEADER_MISMATCH,
    PROBE_IDS,
    PROBE_MALFORMED_JSON,
    PROBE_MALFORMED_META,
    PROBE_MISSING_METHOD_HEADER,
    PROBE_MISSING_PROTOCOL_VERSION,
    PROBE_MISSING_RESOURCE,
    PROBE_ORIGIN_VALIDATION,
    PROBE_PROMPT_NAME_HEADER_MISMATCH,
    PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
    PROBE_REMOVED_METHOD,
    PROBE_RESOURCE_NAME_HEADER_MISMATCH,
    PROBE_SESSION_ID_ECHO,
    PROBE_STATELESS_LIST,
    PROBE_UNAUTHENTICATED,
    PROBE_UNKNOWN_METHOD,
    PROBE_UNKNOWN_VERSION,
    ProbeOutcome,
    ProbeResult,
    detect_era,
    not_applicable_results,
)
from mcpscore.rules import AuditData
from mcpscore.rules.base import (
    SKIP_REASON_INSUFFICIENT_DATA,
    SKIP_REASON_NOT_APPLICABLE,
    SKIP_REASON_REQUIRES_MODERN_SUPPORT,
    RuleSeverity,
)
from mcpscore.rules.protocol_version import LatestVersionRule
from mcpscore.rules.readiness import (
    CacheMetadataReadinessRule,
    DeprecatedFeaturesReadinessRule,
    ErrorCodeMigrationReadinessRule,
    GetStreamRemovedReadinessRule,
    HeaderValidationReadinessRule,
    MetaValidationReadinessRule,
    MissingMethodHeaderReadinessRule,
    MissingProtocolVersionHeaderReadinessRule,
    NoSessionIdReadinessRule,
    PromptNameHeaderMismatchReadinessRule,
    ProtocolVersionHeaderMismatchReadinessRule,
    RemovedMethodsReadinessRule,
    ResourceNameHeaderMismatchReadinessRule,
    ResponseContentTypeRule,
    ResultTypeReadinessRule,
    ServerDiscoverReadinessRule,
    StatelessRequestReadinessRule,
    SupportedVersionsReadinessRule,
    ToolSchemaDialectReadinessRule,
    UnknownMethodErrorRule,
    UnsupportedVersionErrorReadinessRule,
)
from mcpscore.spec import Era

from .conftest import FakeLoggingCaps, FakeResourcesCaps, FakeServerCapabilities, FakeToolsCaps


def modern_probes(**overrides: ProbeResult) -> dict[str, ProbeResult]:
    """Probe observations of a fully 2026-ready server."""
    good_hints = {
        "http_status": 200,
        "content_type": "application/json; charset=utf-8",
        "result_type": "complete",
        "ttl_ms": 60000,
        "cache_scope": "public",
    }
    results = {
        PROBE_DISCOVER: ProbeResult(
            PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {**good_hints, "supported_versions": ["2026-07-28"]}
        ),
        PROBE_STATELESS_LIST: ProbeResult(PROBE_STATELESS_LIST, ProbeOutcome.SUPPORTED, dict(good_hints)),
        PROBE_MALFORMED_META: ProbeResult(PROBE_MALFORMED_META, ProbeOutcome.SUPPORTED, {"http_status": 400}),
        PROBE_HEADER_MISMATCH: ProbeResult(PROBE_HEADER_MISMATCH, ProbeOutcome.SUPPORTED, {"http_status": 400}),
        PROBE_MISSING_PROTOCOL_VERSION: ProbeResult(
            PROBE_MISSING_PROTOCOL_VERSION, ProbeOutcome.SUPPORTED, {"http_status": 400, "error_code": -32020}
        ),
        PROBE_MISSING_METHOD_HEADER: ProbeResult(
            PROBE_MISSING_METHOD_HEADER, ProbeOutcome.SUPPORTED, {"http_status": 400, "error_code": -32020}
        ),
        PROBE_PROTOCOL_VERSION_HEADER_MISMATCH: ProbeResult(
            PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
            ProbeOutcome.SUPPORTED,
            {"http_status": 400, "error_code": -32020},
        ),
        PROBE_RESOURCE_NAME_HEADER_MISMATCH: ProbeResult(
            PROBE_RESOURCE_NAME_HEADER_MISMATCH,
            ProbeOutcome.SUPPORTED,
            {"http_status": 400, "error_code": -32020},
        ),
        PROBE_PROMPT_NAME_HEADER_MISMATCH: ProbeResult(
            PROBE_PROMPT_NAME_HEADER_MISMATCH,
            ProbeOutcome.SUPPORTED,
            {"http_status": 400, "error_code": -32020},
        ),
        PROBE_GET_STREAM_REMOVED: ProbeResult(PROBE_GET_STREAM_REMOVED, ProbeOutcome.SUPPORTED, {"http_status": 405}),
        PROBE_UNKNOWN_VERSION: ProbeResult(
            PROBE_UNKNOWN_VERSION, ProbeOutcome.SUPPORTED, {"supported": ["2026-07-28"], "requested": "2099-01-01"}
        ),
        PROBE_MISSING_RESOURCE: ProbeResult(
            PROBE_MISSING_RESOURCE, ProbeOutcome.SUPPORTED, {"error_code": -32602, "legacy_code_emitted": False}
        ),
        PROBE_UNAUTHENTICATED: ProbeResult(
            PROBE_UNAUTHENTICATED, ProbeOutcome.SUPPORTED, {"http_status": 200, "www_authenticate": None}
        ),
        PROBE_SESSION_ID_ECHO: ProbeResult(
            PROBE_SESSION_ID_ECHO,
            ProbeOutcome.SUPPORTED,
            {"http_status": 200, "request_served": True, "response_session_id": None},
        ),
        PROBE_REMOVED_METHOD: ProbeResult(
            PROBE_REMOVED_METHOD,
            ProbeOutcome.SUPPORTED,
            {"http_status": 404, "error_code": -32601, "method_served": False},
        ),
        PROBE_ORIGIN_VALIDATION: ProbeResult(
            PROBE_ORIGIN_VALIDATION, ProbeOutcome.SUPPORTED, {"http_status": 403, "content_type": None}
        ),
        PROBE_UNKNOWN_METHOD: ProbeResult(
            PROBE_UNKNOWN_METHOD,
            ProbeOutcome.SUPPORTED,
            {"http_status": 404, "error_code": -32601, "content_type": "application/json"},
        ),
        PROBE_MALFORMED_JSON: ProbeResult(
            PROBE_MALFORMED_JSON, ProbeOutcome.SUPPORTED, {"http_status": 400, "error_code": -32700}
        ),
    }
    results.update(overrides)
    return results


def legacy_probes() -> dict[str, ProbeResult]:
    """Probe observations of a legacy-only server (rejects everything modern)."""
    details = {"http_status": 400, "error_code": -32600}
    results = {probe_id: ProbeResult(probe_id, ProbeOutcome.UNSUPPORTED, dict(details)) for probe_id in PROBE_IDS}
    results[PROBE_UNAUTHENTICATED] = ProbeResult(PROBE_UNAUTHENTICATED, ProbeOutcome.SUPPORTED, dict(details))
    results[PROBE_MISSING_RESOURCE] = ProbeResult(
        PROBE_MISSING_RESOURCE, ProbeOutcome.UNSUPPORTED, {**details, "legacy_code_emitted": False}
    )
    return results


class TestGatewayRules:
    def test_pass_against_modern_server(self):
        data = AuditData(probes=modern_probes())
        assert ServerDiscoverReadinessRule().check(data).passed
        assert StatelessRequestReadinessRule().check(data).passed

    def test_fail_against_legacy_server(self):
        data = AuditData(probes=legacy_probes())
        for rule in (ServerDiscoverReadinessRule(), StatelessRequestReadinessRule()):
            assert rule.skip_reason(data) is None  # gateways run even without modern support
            result = rule.check(data)
            assert not result.passed
            assert result.details["sep"]

    def test_skipped_when_probes_not_applicable(self):
        data = AuditData(probes=not_applicable_results(reason="stdio"))
        assert ServerDiscoverReadinessRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE

    @pytest.mark.parametrize("status", [401, 403])
    def test_stateless_gateway_skips_when_the_listing_hit_an_auth_gate(self, status: int):
        probes = modern_probes(
            probe_stateless_list=ProbeResult(PROBE_STATELESS_LIST, ProbeOutcome.UNSUPPORTED, {"http_status": status})
        )
        data = AuditData(probes=probes)
        assert StatelessRequestReadinessRule().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA
        assert ServerDiscoverReadinessRule().skip_reason(data) is None

    def test_skipped_when_probes_missing(self):
        data = AuditData(probes=None)
        assert ServerDiscoverReadinessRule().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA


class TestDetailProbeRules:
    DETAIL_RULES = (
        MetaValidationReadinessRule,
        HeaderValidationReadinessRule,
        UnsupportedVersionErrorReadinessRule,
        ErrorCodeMigrationReadinessRule,
        UnknownMethodErrorRule,
        MissingProtocolVersionHeaderReadinessRule,
        MissingMethodHeaderReadinessRule,
        ProtocolVersionHeaderMismatchReadinessRule,
        ResourceNameHeaderMismatchReadinessRule,
        PromptNameHeaderMismatchReadinessRule,
        GetStreamRemovedReadinessRule,
    )

    def test_pass_against_modern_server(self):
        data = AuditData(probes=modern_probes())
        for rule_cls in self.DETAIL_RULES:
            rule = rule_cls()
            assert rule.skip_reason(data) is None
            assert rule.check(data).passed, rule.rule_id

    def test_skip_without_modern_support(self):
        data = AuditData(probes=legacy_probes())
        for rule_cls in self.DETAIL_RULES:
            assert rule_cls().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT, rule_cls.rule_id

    def test_skip_when_own_probe_errored(self):
        probes = modern_probes(
            probe_malformed_meta=ProbeResult(PROBE_MALFORMED_META, ProbeOutcome.ERROR, {"exception": "ConnectError"})
        )
        data = AuditData(probes=probes)
        assert MetaValidationReadinessRule().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA

    @pytest.mark.parametrize("status", [401, 403])
    def test_skip_when_own_probe_hit_an_auth_gate(self, status: int):
        gated = {"http_status": status}
        probes = modern_probes(
            **{
                probe_id: ProbeResult(probe_id, ProbeOutcome.UNSUPPORTED, dict(gated))
                for probe_id in (
                    PROBE_MALFORMED_META,
                    PROBE_HEADER_MISMATCH,
                    PROBE_UNKNOWN_VERSION,
                    PROBE_MISSING_RESOURCE,
                    PROBE_UNKNOWN_METHOD,
                    PROBE_MISSING_PROTOCOL_VERSION,
                    PROBE_MISSING_METHOD_HEADER,
                    PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
                    PROBE_RESOURCE_NAME_HEADER_MISMATCH,
                    PROBE_PROMPT_NAME_HEADER_MISMATCH,
                    PROBE_GET_STREAM_REMOVED,
                )
            }
        )
        data = AuditData(probes=probes)
        for rule_cls in self.DETAIL_RULES:
            assert rule_cls().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA, rule_cls.rule_id

    @pytest.mark.parametrize("status", [401, 403])
    def test_gated_probe_is_insufficient_data_even_when_marked_not_applicable(self, status: int):
        gated = {"http_status": status}
        probes = modern_probes(
            **{
                probe_id: ProbeResult(probe_id, ProbeOutcome.NOT_APPLICABLE, dict(gated))
                for probe_id in (
                    PROBE_UNKNOWN_METHOD,
                    PROBE_MISSING_METHOD_HEADER,
                    PROBE_PROTOCOL_VERSION_HEADER_MISMATCH,
                    PROBE_RESOURCE_NAME_HEADER_MISMATCH,
                    PROBE_PROMPT_NAME_HEADER_MISMATCH,
                    PROBE_GET_STREAM_REMOVED,
                )
            }
        )
        data = AuditData(probes=probes)
        for rule_cls in (
            UnknownMethodErrorRule,
            MissingMethodHeaderReadinessRule,
            ProtocolVersionHeaderMismatchReadinessRule,
            ResourceNameHeaderMismatchReadinessRule,
            PromptNameHeaderMismatchReadinessRule,
            GetStreamRemovedReadinessRule,
        ):
            assert rule_cls().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA, rule_cls.rule_id

    def test_fail_when_behavior_missing_despite_modern_support(self):
        probes = modern_probes(
            probe_header_mismatch=ProbeResult(PROBE_HEADER_MISMATCH, ProbeOutcome.UNSUPPORTED, {"http_status": 200})
        )
        data = AuditData(probes=probes)
        rule = HeaderValidationReadinessRule()
        assert rule.skip_reason(data) is None
        assert not rule.check(data).passed

    def test_unknown_method_fail_message(self):
        probes = modern_probes(
            probe_unknown_method=ProbeResult(
                PROBE_UNKNOWN_METHOD,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 404, "error_code": -32600},
            )
        )
        result = UnknownMethodErrorRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32601" in result.message

    def test_unsupported_version_error_flags_missing_data(self):
        probes = modern_probes(
            probe_unknown_version=ProbeResult(
                PROBE_UNKNOWN_VERSION,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 400, "supported": None, "requested": None, "data_well_formed": False},
            )
        )
        result = UnsupportedVersionErrorReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "data block is missing or malformed" in result.message

    def test_error_code_migration_skips_servers_without_resources_capability(self):
        probes = modern_probes(
            probe_missing_resource=ProbeResult(
                PROBE_MISSING_RESOURCE,
                ProbeOutcome.UNSUPPORTED,
                {"error_code": -32601, "legacy_code_emitted": False},
            )
        )
        data = AuditData(probes=probes, capabilities=FakeServerCapabilities(tools=FakeToolsCaps()))
        assert ErrorCodeMigrationReadinessRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE

    def test_error_code_migration_still_judges_declared_resources(self):
        probes = modern_probes(
            probe_missing_resource=ProbeResult(
                PROBE_MISSING_RESOURCE,
                ProbeOutcome.UNSUPPORTED,
                {"error_code": -32601, "legacy_code_emitted": False},
            )
        )
        data = AuditData(probes=probes, capabilities=FakeServerCapabilities(resources=FakeResourcesCaps()))
        assert ErrorCodeMigrationReadinessRule().skip_reason(data) is None
        result = ErrorCodeMigrationReadinessRule().check(data)
        assert not result.passed
        assert "-32601" in result.message

    def test_error_code_migration_judges_when_capabilities_are_unknown(self):
        probes = modern_probes(
            probe_missing_resource=ProbeResult(
                PROBE_MISSING_RESOURCE,
                ProbeOutcome.SUPPORTED,
                {"error_code": -32602, "legacy_code_emitted": False},
            )
        )
        data = AuditData(probes=probes, capabilities=None)
        assert ErrorCodeMigrationReadinessRule().skip_reason(data) is None
        assert ErrorCodeMigrationReadinessRule().check(data).passed

    def test_error_code_migration_flags_legacy_code(self):
        probes = modern_probes(
            probe_missing_resource=ProbeResult(
                PROBE_MISSING_RESOURCE,
                ProbeOutcome.UNSUPPORTED,
                {"error_code": -32002, "legacy_code_emitted": True},
            )
        )
        result = ErrorCodeMigrationReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32002" in result.message


class TestModernHttpValidationRules:
    HEADER_RULES = (
        MissingProtocolVersionHeaderReadinessRule,
        MissingMethodHeaderReadinessRule,
        ResourceNameHeaderMismatchReadinessRule,
        PromptNameHeaderMismatchReadinessRule,
    )

    def test_header_rules_require_400_and_header_mismatch(self):
        for rule_cls in self.HEADER_RULES:
            rule = rule_cls()
            assert rule.severity is RuleSeverity.LOW
            probes = modern_probes(
                **{
                    rule.probe_id: ProbeResult(
                        rule.probe_id,
                        ProbeOutcome.UNSUPPORTED,
                        {"http_status": 400, "error_code": -32602},
                    )
                }
            )
            result = rule.check(AuditData(probes=probes))
            assert not result.passed, rule.rule_id
            assert "-32020" in result.message
            assert result.details["spec"].endswith("#server-validation")

    def test_protocol_version_mismatch_rule_is_low_and_cites_the_header_section(self):
        rule = ProtocolVersionHeaderMismatchReadinessRule()
        assert rule.severity is RuleSeverity.LOW
        probes = modern_probes(
            **{
                rule.probe_id: ProbeResult(
                    rule.probe_id,
                    ProbeOutcome.UNSUPPORTED,
                    {"http_status": 200, "error_code": -32601, "header_version": "2025-11-25"},
                )
            }
        )
        result = rule.check(AuditData(probes=probes))
        assert not result.passed
        assert result.severity is RuleSeverity.LOW
        assert "-32020" in result.message
        assert result.details["spec"].endswith("#protocol-version-header")
        assert result.details["header_version"] == "2025-11-25"
        assert "protocolVersion" in (result.suggested_fix or "")

    def test_protocol_version_mismatch_rule_judges_dual_era_servers(self):
        data = AuditData(
            protocol_version="2025-11-25",
            session_protocol_version="2025-11-25",
            probes=modern_probes(),
        )
        assert ProtocolVersionHeaderMismatchReadinessRule().skip_reason(data) is None

    def test_get_rule_requires_405(self):
        probes = modern_probes(
            probe_get_stream_removed=ProbeResult(
                PROBE_GET_STREAM_REMOVED,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 200},
            )
        )
        result = GetStreamRemovedReadinessRule().check(AuditData(probes=probes))
        assert result.severity is RuleSeverity.MEDIUM
        assert not result.passed
        assert "405" in result.message

    def test_dual_era_exception_applies_only_to_missing_version_and_get(self):
        data = AuditData(
            protocol_version="2025-11-25",
            session_protocol_version="2025-11-25",
            probes=modern_probes(),
        )
        assert MissingProtocolVersionHeaderReadinessRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE
        assert GetStreamRemovedReadinessRule().skip_reason(data) == SKIP_REASON_NOT_APPLICABLE
        assert MissingMethodHeaderReadinessRule().skip_reason(data) is None
        assert ResourceNameHeaderMismatchReadinessRule().skip_reason(data) is None
        assert PromptNameHeaderMismatchReadinessRule().skip_reason(data) is None

    def test_modern_only_discover_version_does_not_look_like_dual_era(self):
        # audit_modern_only populates protocol_version from server/discover
        # before rules run; that must not trip the dual-era skip.
        data = AuditData(protocol_version="2026-07-28", probes=modern_probes())
        assert MissingProtocolVersionHeaderReadinessRule().skip_reason(data) is None
        assert GetStreamRemovedReadinessRule().skip_reason(data) is None
        assert MissingMethodHeaderReadinessRule().skip_reason(data) is None

    def test_discover_advertising_only_a_stateful_version_is_not_handshake_evidence(self):
        data = AuditData(protocol_version="2025-11-25", probes=modern_probes())
        assert MissingProtocolVersionHeaderReadinessRule().skip_reason(data) is None
        assert GetStreamRemovedReadinessRule().skip_reason(data) is None


class TestSupportedVersionsRule:
    def test_pass_against_modern_server(self):
        data = AuditData(probes=modern_probes())
        rule = SupportedVersionsReadinessRule()
        assert rule.skip_reason(data) is None
        result = rule.check(data)
        assert result.passed
        assert result.details["supported_versions"] == ["2026-07-28"]

    def test_fail_when_list_is_empty(self):
        probes = modern_probes(
            probe_discover=ProbeResult(
                PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {"http_status": 200, "supported_versions": []}
            )
        )
        data = AuditData(probes=probes)
        rule = SupportedVersionsReadinessRule()
        assert rule.skip_reason(data) is None
        result = rule.check(data)
        assert not result.passed
        assert "empty" in result.message

    def test_fail_on_non_string_entries(self):
        probes = modern_probes(
            probe_discover=ProbeResult(
                PROBE_DISCOVER,
                ProbeOutcome.SUPPORTED,
                {"http_status": 200, "supported_versions": ["2026-07-28", 20260728]},
            )
        )
        result = SupportedVersionsReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "non-string" in result.message

    @pytest.mark.parametrize("entry", ["2026-07-28\npercentage=100", "DRAFT-2026-v1", "2026-7-28", " 2026-07-28"])
    def test_fail_on_entries_that_are_not_version_identifiers(self, entry: str):
        probes = modern_probes(
            probe_discover=ProbeResult(
                PROBE_DISCOVER,
                ProbeOutcome.SUPPORTED,
                {"http_status": 200, "supported_versions": ["2026-07-28", entry]},
            )
        )
        result = SupportedVersionsReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "1 entries that are not YYYY-MM-DD version identifiers" in result.message
        assert "\n" not in result.message

    def test_skip_when_discover_answered_without_result(self):
        # Stateless gateway keeps modern support, but there is no DiscoverResult
        # to inspect — the gateway rule carries that verdict, this one skips.
        probes = modern_probes(
            probe_discover=ProbeResult(PROBE_DISCOVER, ProbeOutcome.UNSUPPORTED, {"http_status": 404})
        )
        rule = SupportedVersionsReadinessRule()
        assert rule.skip_reason(AuditData(probes=probes)) == SKIP_REASON_INSUFFICIENT_DATA

    def test_skip_without_modern_support(self):
        rule = SupportedVersionsReadinessRule()
        assert rule.skip_reason(AuditData(probes=legacy_probes())) == SKIP_REASON_REQUIRES_MODERN_SUPPORT


class TestCacheMetadataRule:
    def test_pass_with_valid_hints(self):
        assert CacheMetadataReadinessRule().check(AuditData(probes=modern_probes())).passed

    def test_fail_when_hints_missing(self):
        probes = modern_probes(
            probe_stateless_list=ProbeResult(
                PROBE_STATELESS_LIST,
                ProbeOutcome.SUPPORTED,
                {"result_type": "complete", "ttl_ms": None, "cache_scope": None},
            )
        )
        result = CacheMetadataReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert PROBE_STATELESS_LIST in result.message

    @pytest.mark.parametrize(("ttl", "passed"), [(0.0, True), (1e3, True), (True, False), (0.5, False)])
    def test_ttl_is_judged_as_a_json_number(self, ttl: object, passed: bool):
        probes = modern_probes(
            probe_discover=ProbeResult(
                PROBE_DISCOVER,
                ProbeOutcome.SUPPORTED,
                {
                    "supported_versions": ["2026-07-28"],
                    "result_type": "complete",
                    "ttl_ms": ttl,
                    "cache_scope": "public",
                },
            )
        )
        result = CacheMetadataReadinessRule().check(AuditData(probes=probes))
        assert result.passed is passed

    @pytest.mark.parametrize("scope", ["shared", [], {}])
    def test_fail_when_cache_scope_invalid(self, scope: object):
        probes = modern_probes(
            probe_discover=ProbeResult(
                PROBE_DISCOVER,
                ProbeOutcome.SUPPORTED,
                {"supported_versions": ["2026-07-28"], "result_type": "complete", "ttl_ms": 0, "cache_scope": scope},
            )
        )
        assert not CacheMetadataReadinessRule().check(AuditData(probes=probes)).passed

    def test_skip_without_modern_support(self):
        data = AuditData(probes=legacy_probes())
        assert CacheMetadataReadinessRule().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT


class TestResponseContentTypeRule:
    def test_pass_with_json_and_sse_media_types(self):
        probes = modern_probes(
            probe_stateless_list=ProbeResult(
                PROBE_STATELESS_LIST,
                ProbeOutcome.SUPPORTED,
                {"content_type": "text/event-stream; charset=utf-8"},
            )
        )
        assert ResponseContentTypeRule().check(AuditData(probes=probes)).passed

    def test_fail_when_successful_response_has_wrong_content_type(self):
        probes = modern_probes(
            probe_stateless_list=ProbeResult(
                PROBE_STATELESS_LIST,
                ProbeOutcome.SUPPORTED,
                {"content_type": "text/plain"},
            )
        )
        result = ResponseContentTypeRule().check(AuditData(probes=probes))
        assert not result.passed
        assert result.details["observed"][PROBE_STATELESS_LIST] == "text/plain"

    def test_fail_when_successful_response_omits_content_type(self):
        probes = modern_probes(probe_stateless_list=ProbeResult(PROBE_STATELESS_LIST, ProbeOutcome.SUPPORTED, {}))
        result = ResponseContentTypeRule().check(AuditData(probes=probes))
        assert not result.passed
        # The absence is named rather than rendered as a bare `None`, which
        # reads as a defect in the report instead of a finding about the server.
        assert "no Content-Type header" in result.message
        assert "None" not in result.message

    def test_skip_without_modern_support(self):
        assert (
            ResponseContentTypeRule().skip_reason(AuditData(probes=legacy_probes()))
            == SKIP_REASON_REQUIRES_MODERN_SUPPORT
        )

    def test_skip_without_probe_data(self):
        assert ResponseContentTypeRule().skip_reason(AuditData(probes=None)) == SKIP_REASON_INSUFFICIENT_DATA


class TestResultTypeRule:
    def test_pass_with_complete_result_type(self):
        assert ResultTypeReadinessRule().check(AuditData(probes=modern_probes())).passed

    def test_fail_when_result_type_absent(self):
        probes = modern_probes(
            probe_stateless_list=ProbeResult(
                PROBE_STATELESS_LIST,
                ProbeOutcome.SUPPORTED,
                {"result_type": None, "ttl_ms": 0, "cache_scope": "public"},
            )
        )
        assert not ResultTypeReadinessRule().check(AuditData(probes=probes)).passed

    def test_skip_without_modern_support(self):
        data = AuditData(probes=legacy_probes())
        assert ResultTypeReadinessRule().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT


class TestDeprecatedFeaturesRule:
    def test_fail_when_logging_capability_declared(self):
        data = AuditData(capabilities=FakeServerCapabilities(logging=FakeLoggingCaps()))
        result = DeprecatedFeaturesReadinessRule().check(data)
        assert not result.passed
        assert "logging" in result.message
        assert result.details["deprecated_features_declared"] == ["logging"]

    def test_pass_without_deprecated_capabilities(self):
        data = AuditData(capabilities=FakeServerCapabilities())
        assert DeprecatedFeaturesReadinessRule().check(data).passed

    def test_skip_without_capabilities(self):
        data = AuditData(capabilities=None)
        assert DeprecatedFeaturesReadinessRule().skip_reason(data) == SKIP_REASON_INSUFFICIENT_DATA


def _tool(name: str = "tool", input_schema: dict | None = None, output_schema: dict | None = None):
    return SimpleNamespace(
        name=name,
        input_schema=input_schema if input_schema is not None else {"type": "object", "properties": {}},
        output_schema=output_schema,
    )


class TestToolSchemaDialectRule:
    def test_pass_with_valid_2020_12_schemas(self):
        data = AuditData(tools=[_tool(input_schema={"type": "object", "properties": {"q": {"type": "string"}}})])
        assert ToolSchemaDialectReadinessRule().check(data).passed

    def test_pass_with_no_tools(self):
        assert ToolSchemaDialectReadinessRule().check(AuditData(tools=[])).passed

    def test_skip_when_tools_not_collected(self):
        assert ToolSchemaDialectReadinessRule().skip_reason(AuditData(tools=None)) == SKIP_REASON_INSUFFICIENT_DATA

    def test_fail_with_invalid_schema(self):
        data = AuditData(
            tools=[_tool(name="broken", input_schema={"type": "object", "properties": {"a": {"type": 123}}})]
        )
        result = ToolSchemaDialectReadinessRule().check(data)
        assert not result.passed
        assert "broken" in result.details["offending_tools"]

    def test_fail_with_network_ref(self):
        schema = {"type": "object", "properties": {"a": {"$ref": "https://evil.example/schema.json"}}}
        result = ToolSchemaDialectReadinessRule().check(AuditData(tools=[_tool(name="reffy", input_schema=schema)]))
        assert not result.passed
        assert any("network $ref" in p for p in result.details["offending_tools"]["reffy"])

    def test_other_declared_dialect_is_not_validated(self):
        schema = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "properties": {"a": {"type": 123}},
        }
        result = ToolSchemaDialectReadinessRule().check(AuditData(tools=[_tool(input_schema=schema)]))
        # draft-07 declared: not validated against 2020-12... but the network $schema value is not a $ref
        assert result.passed

    def test_output_schema_is_checked_too(self):
        data = AuditData(
            tools=[_tool(name="out", output_schema={"type": "object", "properties": {"a": {"type": 123}}})]
        )
        assert not ToolSchemaDialectReadinessRule().check(data).passed


class TestEraDetection:
    def test_modern_only(self):
        assert detect_era(None, modern_probes()) is Era.MODERN

    def test_legacy_only(self):
        assert detect_era("2025-11-25", legacy_probes()) is Era.LEGACY

    def test_dual_era(self):
        assert detect_era("2025-11-25", modern_probes()) is Era.DUAL

    def test_modern_via_recognized_error_only(self):
        probes = legacy_probes()
        probes[PROBE_UNKNOWN_VERSION] = ProbeResult(
            PROBE_UNKNOWN_VERSION, ProbeOutcome.SUPPORTED, {"supported": ["2026-07-28"]}
        )
        assert detect_era(None, probes) is Era.MODERN

    def test_modern_via_bare_error_code_with_malformed_data(self):
        # A bare -32022 fails the readiness rule's shape check (UNSUPPORTED),
        # but the code itself is modern vocabulary — era must not demote.
        probes = legacy_probes()
        probes[PROBE_UNKNOWN_VERSION] = ProbeResult(
            PROBE_UNKNOWN_VERSION,
            ProbeOutcome.UNSUPPORTED,
            {"http_status": 400, "error_code": -32022, "data_well_formed": False},
        )
        assert detect_era(None, probes) is Era.MODERN

    @staticmethod
    def lenient_legacy_probes(**stateless_details: object) -> dict[str, ProbeResult]:
        """Return probes of a legacy server that answers any request without checking for ``initialize``."""
        probes = legacy_probes()
        probes[PROBE_DISCOVER] = ProbeResult(PROBE_DISCOVER, ProbeOutcome.UNSUPPORTED, {"error_code": -32601})
        probes[PROBE_STATELESS_LIST] = ProbeResult(
            PROBE_STATELESS_LIST,
            ProbeOutcome.SUPPORTED,
            {"result_type": None, "ttl_ms": None, "cache_scope": None, **stateless_details},
        )
        # The made-up version is answered with the same tools result, not -32022.
        probes[PROBE_UNKNOWN_VERSION] = ProbeResult(PROBE_UNKNOWN_VERSION, ProbeOutcome.UNSUPPORTED, {})
        return probes

    def test_plain_tools_result_without_initialize_is_legacy(self):
        probes = self.lenient_legacy_probes()
        assert detect_era("2025-11-25", probes) is Era.LEGACY
        data = AuditData(protocol_version="2025-11-25", probes=probes)
        latest = LatestVersionRule().check(data)
        assert not latest.passed
        assert latest.details["modern_lifecycle_support"] is False
        for rule_cls in (CacheMetadataReadinessRule, ResultTypeReadinessRule, MetaValidationReadinessRule):
            assert rule_cls().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT, rule_cls.rule_id

    @pytest.mark.parametrize("field", ["result_type", "ttl_ms", "cache_scope"])
    def test_stateless_result_with_a_modern_field_is_modern(self, field: str):
        assert detect_era("2025-11-25", self.lenient_legacy_probes(**{field: "complete"})) is Era.DUAL

    def test_no_evidence(self):
        assert detect_era(None, not_applicable_results(reason="stdio")) is None
        assert detect_era(None, None) is None


class TestReadinessScoringAxis:
    def _audit(self, protocol_version: str | None, probes: dict[str, ProbeResult]) -> MCPAuditor:
        auditor = MCPAuditor()
        auditor.audit_data = AuditData(protocol_version=protocol_version, probes=probes)
        auditor._run_all_rules()
        return auditor

    def test_readiness_never_touches_main_score(self):
        auditor = self._audit("2025-11-25", modern_probes())

        readiness_ids = {r.rule_id for r in auditor.readiness_results}
        main_ids = {r.rule_id for r in auditor.results}
        assert readiness_ids
        assert "readiness_2026_no_session_id" in readiness_ids
        # Origin validation scores in Security for every HTTP server, never on this axis.
        assert "readiness_2026_origin_validation" not in readiness_ids
        assert "security_origin_validation" in main_ids
        assert readiness_ids.isdisjoint(main_ids)
        assert auditor.readiness_max > 0

    def test_legacy_server_readiness_gateways_fail_details_skip(self):
        auditor = self._audit("2025-11-25", legacy_probes())

        failed = {r.rule_id for r in auditor.readiness_results if not r.passed}
        assert "readiness_2026_server_discover" in failed
        assert "readiness_2026_stateless_request" in failed

        skipped = {s.rule_id: s.reason for s in auditor.skipped_rules}
        assert skipped["readiness_2026_meta_validation"] == SKIP_REASON_REQUIRES_MODERN_SUPPORT
        assert skipped["readiness_2026_header_validation"] == SKIP_REASON_REQUIRES_MODERN_SUPPORT

    def test_report_carries_spec_and_readiness_sections(self):
        auditor = self._audit("2025-11-25", legacy_probes())
        auditor.era = detect_era("2025-11-25", legacy_probes())

        report = auditor.get_audit_report()
        assert report["spec"]["negotiated_version"] == "2025-11-25"
        assert report["spec"]["latest_version"] == "2026-07-28"
        assert report["spec"]["readiness_target"] == "2026-07-28"
        assert report["spec"]["era"] == "legacy"
        assert report["readiness"]["max_score"] > 0
        assert report["readiness"]["score"] < report["readiness"]["max_score"]
        assert {r["rule_id"] for r in report["readiness"]["results"]} == {r.rule_id for r in auditor.readiness_results}
        assert report["readiness"]["assessed"] == len(auditor.readiness_results)
        assert report["readiness"]["total"] == report["readiness"]["assessed"] + report["readiness"]["skipped"]


class TestLegacyLeakageRules:
    def test_pass_against_clean_modern_server(self):
        data = AuditData(probes=modern_probes())
        assert NoSessionIdReadinessRule().check(data).passed
        assert RemovedMethodsReadinessRule().check(data).passed

    def test_skip_without_modern_support(self):
        data = AuditData(probes=legacy_probes())
        assert NoSessionIdReadinessRule().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT
        assert RemovedMethodsReadinessRule().skip_reason(data) == SKIP_REASON_REQUIRES_MODERN_SUPPORT

    def test_fail_when_session_id_is_echoed(self):
        probes = modern_probes(
            probe_session_id_echo=ProbeResult(
                PROBE_SESSION_ID_ECHO,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 200, "request_served": True, "response_session_id": "leaky-session-1"},
            )
        )
        result = NoSessionIdReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "leaky-session-1" not in result.message
        assert result.details["response_session_id"] == "[redacted]"

    def test_fail_when_session_id_request_rejected(self):
        probes = modern_probes(
            probe_session_id_echo=ProbeResult(
                PROBE_SESSION_ID_ECHO,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 400, "request_served": False, "response_session_id": None},
            )
        )
        result = NoSessionIdReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "ignored" in result.message

    def test_fail_when_removed_method_still_served(self):
        probes = modern_probes(
            probe_removed_method=ProbeResult(
                PROBE_REMOVED_METHOD,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 200, "method_served": True},
            )
        )
        result = RemovedMethodsReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "still serves" in result.message

    def test_fail_when_rejection_shape_is_wrong(self):
        probes = modern_probes(
            probe_removed_method=ProbeResult(
                PROBE_REMOVED_METHOD,
                ProbeOutcome.UNSUPPORTED,
                {"http_status": 400, "error_code": -32600, "method_served": False},
            )
        )
        result = RemovedMethodsReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32601" in result.message


class TestUncoveredBranches:
    def test_meta_validation_fail_message(self):
        probes = modern_probes(
            probe_malformed_meta=ProbeResult(PROBE_MALFORMED_META, ProbeOutcome.UNSUPPORTED, {"http_status": 200})
        )
        result = MetaValidationReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32602" in result.message

    def test_unsupported_version_error_fail_message(self):
        probes = modern_probes(
            probe_unknown_version=ProbeResult(PROBE_UNKNOWN_VERSION, ProbeOutcome.UNSUPPORTED, {"http_status": 200})
        )
        result = UnsupportedVersionErrorReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32022" in result.message

    def test_error_code_migration_reports_unexpected_code(self):
        probes = modern_probes(
            probe_missing_resource=ProbeResult(
                PROBE_MISSING_RESOURCE,
                ProbeOutcome.UNSUPPORTED,
                {"error_code": -32000, "legacy_code_emitted": False},
            )
        )
        result = ErrorCodeMigrationReadinessRule().check(AuditData(probes=probes))
        assert not result.passed
        assert "-32000" in result.message

    def test_cache_metadata_skips_without_any_probe_data(self):
        assert CacheMetadataReadinessRule().skip_reason(AuditData(probes=None)) == SKIP_REASON_INSUFFICIENT_DATA

    def test_cache_metadata_skips_when_gateways_errored(self):
        probes = {
            PROBE_DISCOVER: ProbeResult(PROBE_DISCOVER, ProbeOutcome.ERROR, {"exception": "ConnectError"}),
            PROBE_STATELESS_LIST: ProbeResult(PROBE_STATELESS_LIST, ProbeOutcome.NOT_APPLICABLE, {}),
        }
        rule = CacheMetadataReadinessRule()
        assert rule.skip_reason(AuditData(probes=probes)) == SKIP_REASON_INSUFFICIENT_DATA

    def test_result_type_skips_without_any_probe_data(self):
        assert ResultTypeReadinessRule().skip_reason(AuditData(probes=None)) == SKIP_REASON_INSUFFICIENT_DATA

    def test_network_ref_found_inside_schema_lists(self):
        schema = {
            "type": "object",
            "properties": {"a": {"anyOf": [{"type": "string"}, {"$ref": "https://evil.example/x.json"}]}},
        }
        result = ToolSchemaDialectReadinessRule().check(AuditData(tools=[_tool(name="listy", input_schema=schema)]))
        assert not result.passed
        assert any("network $ref" in p for p in result.details["offending_tools"]["listy"])

    def test_non_dict_input_schema_is_ignored(self):
        tool = _tool(name="odd")
        tool.inputSchema = None
        assert ToolSchemaDialectReadinessRule().check(AuditData(tools=[tool])).passed


class TestSepCitations:
    """Every readiness rule must report its exact normative source.

    Verified against the 2026-07-28 changelog on 2026-07-28. This table is the
    guard that a `details["sep"]` truthiness check is not: `server/discover`
    and the removal of protocol-level sessions were reported with each other's
    SEP until it was caught by a launch-eve review.
    """

    STREAMABLE_HTTP_SPEC = "https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http"
    EXPECTED_CITATION = {
        # server/discover, statelessness, session removal, subscriptions/listen,
        # and the removed methods all land in SEP-2575 — except sessions.
        "readiness_2026_server_discover": "SEP-2575",
        "readiness_2026_supported_versions": "SEP-2575",
        "readiness_2026_stateless_request": "SEP-2575",
        "readiness_2026_meta_validation": "SEP-2575",
        "readiness_2026_unsupported_version_error": "SEP-2575",
        "readiness_2026_removed_methods": "SEP-2575",
        # "Sessionless MCP via Explicit State Handles" — removes Mcp-Session-Id.
        "readiness_2026_no_session_id": "SEP-2567",
        "readiness_2026_header_validation": "SEP-2243",
        "readiness_2026_cache_metadata": "SEP-2549",
        "readiness_2026_error_code_migration": "SEP-2164",
        "readiness_2026_result_type": "SEP-2322",
        "readiness_2026_deprecated_features": "SEP-2577",
        "readiness_2026_tool_schema_dialect": "SEP-2106",
        "readiness_2026_unknown_method_error": f"{STREAMABLE_HTTP_SPEC}#protocol-version-header",
        "readiness_2026_response_content_type": f"{STREAMABLE_HTTP_SPEC}#sending-messages",
        "readiness_2026_missing_protocol_version_rejected": f"{STREAMABLE_HTTP_SPEC}#server-validation",
        "readiness_2026_missing_method_header_rejected": f"{STREAMABLE_HTTP_SPEC}#server-validation",
        "readiness_2026_protocol_version_header_mismatch_rejected": f"{STREAMABLE_HTTP_SPEC}#protocol-version-header",
        "readiness_2026_resource_name_header_mismatch_rejected": f"{STREAMABLE_HTTP_SPEC}#server-validation",
        "readiness_2026_prompt_name_header_mismatch_rejected": f"{STREAMABLE_HTTP_SPEC}#server-validation",
        "readiness_2026_no_get_stream": f"{STREAMABLE_HTTP_SPEC}#earlier-streamable-http-revisions",
    }

    def test_every_readiness_rule_cites_the_right_sep(self):
        from mcpscore.rules import create_all_rules
        from mcpscore.rules.base import READINESS_GROUP

        data = AuditData(
            probes=modern_probes(),
            # Declares resources so the error-code-migration rule is judged, not skipped.
            capabilities=FakeServerCapabilities(logging=FakeLoggingCaps(enabled=True), resources=FakeResourcesCaps()),
            tools=[_tool(name="ok")],
        )
        seen = {}
        for rule in create_all_rules():
            if rule.group_name != READINESS_GROUP or rule.skip_reason(data) is not None:
                continue
            details = rule.check(data).details or {}
            seen[rule.rule_id] = details.get("sep") or details.get("spec")

        # Key-set first so a new readiness rule missing from EXPECTED_CITATION fails
        # with a clear assertion, not a KeyError on the dict comprehension below.
        assert set(seen) == set(self.EXPECTED_CITATION), "readiness rule missing from the citation table"
        assert seen == {rule_id: self.EXPECTED_CITATION[rule_id] for rule_id in seen}
