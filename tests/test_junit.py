"""Tests for the JUnit XML export (``mcpscore.junit``)."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import pytest
import xmlschema

from mcpscore.junit import SKIP_MESSAGES, build_junit, junit_text
from mcpscore.sarif import RULES_URL

# Jenkins xunit-plugin's junit-10.xsd (MIT), the schema pytest validates its
# own JUnit output against. Vendored so the suite stays hermetic.
SCHEMA_PATH = Path(__file__).parent / "fixtures" / "junit-10.xsd"


def _result(
    rule_id: str,
    severity: str = "MEDIUM",
    *,
    passed: bool = False,
    message: str | None = None,
    details: dict[str, Any] | None = None,
    suggested_fix: str | None = None,
) -> dict:
    """One entry of a report's ``results``, as ``RuleResult.to_dict`` writes it."""
    values = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    entry: dict[str, Any] = {
        "rule_id": rule_id,
        "rule_name": rule_id.replace("_", " ").title(),
        "severity": severity,
        "severity_value": values[severity],
        "passed": passed,
        "message": message or f"{'✅' if passed else '❌'} {rule_id}",
        "details": details,
    }
    if suggested_fix is not None:
        entry["suggested_fix"] = suggested_fix
    return entry


def _report(**overrides: Any) -> dict:
    """Build a ``--json``-shaped report (``cli.build_report``) with a mix of outcomes."""
    report: dict = {
        "schema_version": 1,
        "mcpscore_version": "1.35.0",
        "generated_at": "2026-12-02T12:00:00+00:00",
        "target": "https://mcp.example.com/mcp",
        "transport": "streamable-http",
        "score": 80,
        "max_score": 100,
        "authenticated": False,
        "partial": False,
        "partial_reason": None,
        "results": [
            _result("server_title_present", "MEDIUM", passed=True),
            _result(
                "security_origin_validation",
                "HIGH",
                message="❌ Foreign Origin accepted. Observed HTTP status: 200.",
                details={"basis": "Transports §Security Warning", "url": "https://mcp.example.com/mcp?key=s3cret"},
                suggested_fix="Return HTTP 403 for invalid origins.",
            ),
            _result("tools_annotations_present", "LOW"),
        ],
        "skipped_rules": [
            {
                "rule_id": "auth_www_authenticate",
                "rule_name": "Auth",
                "reason": "not-applicable",
                "group_name": "security",
            },
            {"rule_id": "prompts_x", "rule_name": "Prompts X", "reason": "disabled-by-config", "group_name": "prompts"},
        ],
        "readiness": {
            "score": 0,
            "max_score": 3,
            "counted_in_main": False,
            "assessed": 1,
            "results": [_result("readiness_2026_server_discover", "HIGH", details={"sep": "SEP-2575"})],
        },
    }
    report.update(overrides)
    return report


@pytest.fixture(scope="module")
def schema() -> xmlschema.XMLSchema:
    return xmlschema.XMLSchema(str(SCHEMA_PATH))


def _parse(report: dict, **kwargs: Any) -> ET.Element:
    """Serialize and parse back, so assertions read the file a CI system reads."""
    return ET.fromstring(junit_text(build_junit(report, **kwargs)).encode("utf-8"))


def _suite(root: ET.Element, name: str) -> ET.Element:
    (suite,) = [s for s in root.findall("testsuite") if s.get("name") == name]
    return suite


def _case(root: ET.Element, name: str) -> ET.Element:
    (case,) = [c for c in root.iter("testcase") if c.get("name") == name]
    return case


class TestEnvelope:
    def test_validates_against_the_junit_schema(self, schema: xmlschema.XMLSchema) -> None:
        schema.validate(junit_text(build_junit(_report())))

    def test_starts_with_an_xml_declaration(self) -> None:
        assert junit_text(build_junit(_report())).startswith('<?xml version="1.0" encoding="UTF-8"?>\n<testsuites')

    def test_one_suite_per_rule_group_in_report_order(self) -> None:
        root = _parse(_report())
        assert root.get("name") == "mcpscore"
        assert [s.get("name") for s in root.findall("testsuite")] == [
            "server_info",
            "security",
            "tools",
            "readiness",
            "prompts",
        ]

    def test_every_considered_rule_is_one_case(self) -> None:
        root = _parse(_report())
        names = [c.get("name", "") for c in root.iter("testcase")]
        assert sorted(names) == sorted(
            [
                "server_title_present",
                "security_origin_validation",
                "tools_annotations_present",
                "readiness_2026_server_discover",
                "auth_www_authenticate",
                "prompts_x",
            ]
        )
        assert _case(root, "security_origin_validation").get("classname") == "mcpscore.security"

    def test_counts_add_up_per_suite_and_overall(self) -> None:
        root = _parse(_report())
        security = _suite(root, "security")
        assert (security.get("tests"), security.get("failures"), security.get("skipped")) == ("2", "1", "1")
        # The readiness failure is not counted in this (legacy) audit's score, so it is skipped, not failed.
        assert (root.get("tests"), root.get("failures"), root.get("errors")) == ("6", "2", "0")
        for suite in root.findall("testsuite"):
            cases = suite.findall("testcase")
            assert int(suite.get("tests", "-1")) == len(cases)
            assert int(suite.get("failures", "-1")) == sum(c.find("failure") is not None for c in cases)
            assert int(suite.get("skipped", "-1")) == sum(c.find("skipped") is not None for c in cases)

    def test_every_suite_carries_the_run_properties(self) -> None:
        root = _parse(_report())
        for suite in root.findall("testsuite"):
            props = {p.get("name"): p.get("value") for p in suite.iter("property")}
            assert props == {
                "target": "https://mcp.example.com/mcp",
                "transport": "streamable-http",
                "mcpscore_version": "1.35.0",
                "score": "80",
                "max_score": "100",
                "percentage": "80",
                "partial": "false",
                "readiness_score": "0",
                "readiness_max_score": "3",
                "readiness_counted_in_score": "false",
            }
            assert suite.get("timestamp") == "2026-12-02T12:00:00+00:00"

    def test_no_timestamp_when_the_report_has_none(self, schema: xmlschema.XMLSchema) -> None:
        report = _report()
        del report["generated_at"]
        schema.validate(junit_text(build_junit(report)))
        assert all(s.get("timestamp") is None for s in _parse(report).findall("testsuite"))

    def test_a_partial_audit_says_so_and_why(self) -> None:
        root = _parse(_report(partial=True, partial_reason="Gated at https://u:p@mcp.example.com/mcp?t=1"))
        props = {p.get("name"): p.get("value") for p in _suite(root, "security").iter("property")}
        assert props["partial"] == "true"
        assert props["partial_reason"] == "Gated at https://mcp.example.com/mcp"

    def test_a_throttled_audit_says_what_went_unobserved(self) -> None:
        throttled = {
            "probes": 21,
            "listings": ["skills", "tools"],
            "calls": 3,
            "interrupted": 2,
            "statuses": [429, 503],
        }
        root = _parse(_report(throttled=throttled))
        props = {p.get("name"): p.get("value") for p in _suite(root, "security").iter("property")}
        assert props["throttled_probes"] == "21"
        assert props["throttled_listings"] == "skills,tools"
        assert props["throttled_statuses"] == "429,503"
        assert props["throttled_calls"] == "3"
        assert props["throttled_interrupted"] == "2"

    def test_an_unthrottled_audit_has_no_throttled_properties(self) -> None:
        names = {p.get("name") for p in _suite(_parse(_report()), "security").iter("property")}
        assert not {name for name in names if name.startswith("throttled")}

    def test_no_percentage_when_nothing_was_scored(self) -> None:
        root = _parse(_report(score=0, max_score=0, readiness={}))
        names = {p.get("name") for p in _suite(root, "security").iter("property")}
        assert "percentage" not in names
        assert "readiness_score" not in names


class TestFailures:
    def test_a_failed_rule_is_a_failure_typed_by_severity(self) -> None:
        failure = _case(_parse(_report()), "security_origin_validation").find("failure")
        assert failure is not None
        assert failure.get("type") == "HIGH"
        assert failure.get("message") == "Foreign Origin accepted. Observed HTTP status: 200."

    def test_the_failure_text_carries_fix_basis_and_docs(self) -> None:
        failure = _case(_parse(_report()), "security_origin_validation").find("failure")
        assert failure is not None
        assert (failure.text or "").splitlines() == [
            "Security Origin Validation (HIGH)",
            "Foreign Origin accepted. Observed HTTP status: 200.",
            "Suggested fix: Return HTTP 403 for invalid origins.",
            "Basis: Transports §Security Warning",
            f"Docs: {RULES_URL}#security",
        ]

    def test_the_basis_falls_back_to_the_registered_rule(self) -> None:
        failure = _case(_parse(_report()), "tools_annotations_present").find("failure")
        assert failure is not None
        assert any(line.startswith("Basis: ") for line in (failure.text or "").splitlines())

    def test_a_passed_rule_has_no_child(self) -> None:
        assert list(_case(_parse(_report()), "server_title_present")) == []

    def test_rule_details_never_appear(self) -> None:
        assert "s3cret" not in junit_text(build_junit(_report()))

    def test_urls_in_messages_are_scrubbed(self) -> None:
        report = _report(
            results=[_result("tools_annotations_present", message="❌ See https://u:pw@x.example/a?token=t#f")]
        )
        text = junit_text(build_junit(report))
        assert "https://x.example/a" in text
        assert "pw" not in text
        assert "token" not in text

    def test_an_unregistered_rule_lands_in_the_default_group(self) -> None:
        root = _parse(_report(results=[_result("not_a_registered_rule")]))
        assert _case(root, "not_a_registered_rule").get("classname") == "mcpscore.default"


class TestReadiness:
    def test_an_uncounted_readiness_failure_is_skipped_with_its_finding(self) -> None:
        case = _case(_parse(_report()), "readiness_2026_server_discover")
        assert case.find("failure") is None
        skipped = case.find("skipped")
        assert skipped is not None
        assert skipped.get("message") == "Not counted in this audit's score: readiness_2026_server_discover"
        assert "Readiness 2026 Server Discover (HIGH)" in (skipped.text or "")

    def test_a_readiness_finding_cites_its_sep(self) -> None:
        skipped = _case(_parse(_report()), "readiness_2026_server_discover").find("skipped")
        assert skipped is not None
        assert "Basis: SEP-2575" in (skipped.text or "").splitlines()
        assert "target_version" not in (skipped.text or "")

    def test_a_counted_readiness_failure_fails(self) -> None:
        readiness = _report()["readiness"] | {"counted_in_main": True}
        case = _case(_parse(_report(readiness=readiness)), "readiness_2026_server_discover")
        failure = case.find("failure")
        assert failure is not None
        assert failure.get("type") == "HIGH"


class TestSkips:
    @pytest.mark.parametrize(("reason", "message"), sorted(SKIP_MESSAGES.items()))
    def test_each_skip_reason_reads_as_a_sentence(self, reason: str, message: str) -> None:
        skipped = [
            {"rule_id": "auth_www_authenticate", "rule_name": "Auth", "reason": reason, "group_name": "security"}
        ]
        skip = _case(_parse(_report(skipped_rules=skipped)), "auth_www_authenticate").find("skipped")
        assert skip is not None
        assert skip.get("message") == message

    def test_an_unknown_reason_is_shown_as_it_is(self) -> None:
        skipped = [
            {"rule_id": "auth_www_authenticate", "rule_name": "Auth", "reason": "new-reason", "group_name": "security"}
        ]
        skip = _case(_parse(_report(skipped_rules=skipped)), "auth_www_authenticate").find("skipped")
        assert skip is not None
        assert skip.get("message") == "new-reason"


class TestSmoke:
    def _smoke(self, **overrides: Any) -> dict:
        smoke: dict = {
            "executed": True,
            "reason": None,
            "checks": [
                {"check_id": "smoke_call_succeeds", "tool_name": "search", "verdict": "pass", "message": "ok"},
                {"check_id": "smoke_call_succeeds", "tool_name": "fetch", "verdict": "fail", "message": "-32603"},
                {"check_id": "smoke_output_schema", "tool_name": "fetch", "verdict": "skip", "message": "no schema"},
                {"check_id": "smoke_server_level", "tool_name": None, "verdict": "pass", "message": "ok"},
            ],
        }
        smoke.update(overrides)
        return smoke

    def test_each_check_is_a_case_named_by_check_and_tool(self, schema: xmlschema.XMLSchema) -> None:
        report = _report(smoke=self._smoke())
        schema.validate(junit_text(build_junit(report)))
        suite = _suite(_parse(report), "smoke")
        assert [c.get("name") for c in suite.findall("testcase")] == [
            "smoke_call_succeeds[search]",
            "smoke_call_succeeds[fetch]",
            "smoke_output_schema[fetch]",
            "smoke_server_level",
        ]
        assert (suite.get("tests"), suite.get("failures"), suite.get("skipped")) == ("4", "1", "1")
        failure = _case(suite, "smoke_call_succeeds[fetch]").find("failure")
        assert failure is not None
        assert (failure.get("type"), failure.get("message")) == ("smoke", "-32603")

    def test_boundary_observations_are_named_apart(self, schema: xmlschema.XMLSchema) -> None:
        def observation(operation: str, vector: str, verdict: str = "pass") -> dict:
            details = {"basis": "x", "operation": operation, "vector": vector, "attempted_path": "/secret/path"}
            check = {"check_id": "smoke_filesystem_boundary", "tool_name": "read_file", "verdict": verdict}
            return check | {"message": "ok", "details": details}

        checks = [
            observation("read", "traversal"),
            observation("read", "absolute", "fail"),
            observation("read", "absolute"),
        ]
        report = _report(smoke=self._smoke(checks=checks))
        schema.validate(junit_text(build_junit(report)))
        suite = _suite(_parse(report), "smoke")
        assert [c.get("name") for c in suite.findall("testcase")] == [
            "smoke_filesystem_boundary[read_file-read-traversal]",
            "smoke_filesystem_boundary[read_file-read-absolute]",
            "smoke_filesystem_boundary[read_file-read-absolute]#2",
        ]
        assert "/secret/path" not in junit_text(build_junit(report))

    def test_a_tool_name_url_is_scrubbed(self) -> None:
        tool = "https://example.com/tool?token=s3cret"
        check = {"check_id": "smoke_call_succeeds", "tool_name": tool, "verdict": "pass", "message": "ok"}
        text = junit_text(build_junit(_report(smoke=self._smoke(checks=[check]))))
        assert "s3cret" not in text
        assert 'name="smoke_call_succeeds[https://example.com/tool]"' in text

    def test_checks_that_did_not_run_are_one_skipped_case(self) -> None:
        suite = _suite(_parse(_report(smoke=self._smoke(executed=False, reason="No session.", checks=[]))), "smoke")
        (case,) = suite.findall("testcase")
        skip = case.find("skipped")
        assert skip is not None
        assert skip.get("message") == "No session."

    def test_no_smoke_suite_without_smoke(self) -> None:
        assert "smoke" not in [s.get("name") for s in _parse(_report()).findall("testsuite")]


class TestTargetAndText:
    def test_a_url_target_loses_its_credentials(self) -> None:
        root = _parse(_report(target="https://user:pw@mcp.example.com/mcp?api_key=k#frag"))
        props = {p.get("name"): p.get("value") for p in _suite(root, "security").iter("property")}
        assert props["target"] == "https://mcp.example.com/mcp"

    def test_a_command_target_shows_its_program_name_only(self) -> None:
        root = _parse(_report(target="java -jar server.jar --token hunter2"), command=True)
        props = {p.get("name"): p.get("value") for p in _suite(root, "security").iter("property")}
        assert props["target"] == "java"

    def test_characters_xml_cannot_carry_are_replaced(self, schema: xmlschema.XMLSchema) -> None:
        message = "❌ bad\x00tool\x1bname \ud800 指南"
        report = _report(results=[_result("tools_annotations_present", message=message)])
        text = junit_text(build_junit(report))
        schema.validate(text)
        failure = _case(_parse(report), "tools_annotations_present").find("failure")
        assert failure is not None
        assert failure.get("message") == "bad�tool�name � 指南"

    def test_newlines_in_a_message_survive_the_attribute(self) -> None:
        report = _report(results=[_result("tools_annotations_present", message="❌ line one\nline two")])
        failure = _case(_parse(report), "tools_annotations_present").find("failure")
        assert failure is not None
        assert failure.get("message") == "line one\nline two"
