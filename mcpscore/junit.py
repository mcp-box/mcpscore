"""JUnit XML export of an audit, for CI test panels (``--junit``).

Every rule the audit considered becomes one ``<testcase>``, so the run shows
up in GitHub, GitLab, Jenkins and Azure test reports the way a test suite
does. Built from the same report dictionary as ``--json`` and ``--sarif``, so
the three cannot disagree.

Shape:

- ``<testsuites name="mcpscore">`` holds one ``<testsuite>`` per rule group
  (``security``, ``tools``, ``readiness``, ...), in report order, and one
  ``smoke`` suite when ``--smoke`` was asked for.
- A testcase is named by its ``rule_id`` (a stable public contract) with
  ``classname`` ``mcpscore.<group>``. Smoke checks are
  ``<check_id>[<tool>]``.
- A failed rule is a ``<failure>`` whose ``type`` is its severity and whose
  text carries the message, the suggested fix, the rule's basis and its docs
  link. A rule the audit skipped is ``<skipped>`` with the reason.
- A readiness rule that this audit did not count in its score (a legacy
  server, a partial audit) is ``<skipped>`` even when it failed, with the
  finding in its text: a test panel must not show as failing something the
  score itself waves through. SARIF makes the same call with ``note``.
- Every suite carries the run's ``<properties>``: target, engine version,
  score, percentage, and readiness when it was assessed.
- No timing: rules judge observations collected once, so ``time`` is 0.

The file shows what the SARIF export shows and nothing more: the target in
its displayed form (``sarif.display_target``), URLs in messages scrubbed of
userinfo, query and fragment, and never rule ``details``, where several
rules record the audited URL verbatim. Characters XML 1.0 cannot carry
(server text can hold any) become U+FFFD.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any
from xml.etree import ElementTree as ET

from mcpscore.rules import create_all_rules
from mcpscore.sarif import RULES_URL, display_target, finding_basis, heading_anchor, scrub_urls

if TYPE_CHECKING:
    from mcpscore.rules.base import BaseRule

READINESS_GROUP = "readiness"
SMOKE_SUITE = "smoke"

SKIP_MESSAGES: dict[str, str] = {
    "not-applicable": "Not applicable to this server.",
    "insufficient-data": "The audit could not observe enough to judge this rule.",
    "requires-modern-support": "Applies only to servers that support the 2026-07-28 lifecycle.",
    "disabled-by-config": "Turned off by the rule configuration.",
    "rule-error": "The rule could not run; run with -v to see why.",
}
"""Text of ``<skipped message>`` per ``skipped_rules`` reason. Unknown reasons are shown as they are."""

_STATUS_MARK = re.compile(r"^(?:❌|✅|⚠️?)\s*")
"""The status emoji a rule message opens with; the test panel already shows pass or fail."""


def build_junit(report: dict, *, command: bool = False) -> ET.Element:
    """Build the ``<testsuites>`` element from a ``--json``-shaped report (see ``cli.build_report``).

    Args:
        report: The full report dictionary, with ``smoke`` when ``--smoke`` ran.
        command: Whether the target is a ``--stdio`` command line, of which the file shows the program name only.

    Returns:
        The root element; ``junit_text`` serializes it.

    """
    readiness = report.get("readiness") or {}
    counted = bool(readiness.get("counted_in_main", False))
    catalog = {rule.rule_id: rule for rule in create_all_rules()}
    properties = _run_properties(report, command=command)

    cases: dict[str, list[ET.Element]] = {}
    for res in report.get("results", []):
        group = _group(res["rule_id"], catalog, default="default")
        cases.setdefault(group, []).append(_rule_case(res, group, catalog, informative=False))
    for res in readiness.get("results", []):
        cases.setdefault(READINESS_GROUP, []).append(_rule_case(res, READINESS_GROUP, catalog, informative=not counted))
    for skip in report.get("skipped_rules", []):
        group = str(skip.get("group_name") or "default")
        reason = str(skip.get("reason", ""))
        case = _case(skip["rule_id"], group)
        _child(case, "skipped", message=SKIP_MESSAGES.get(reason, reason))
        cases.setdefault(group, []).append(case)
    smoke = report.get("smoke")
    if isinstance(smoke, dict):
        cases[SMOKE_SUITE] = _smoke_cases(smoke)

    root = ET.Element("testsuites", {"name": "mcpscore", "time": "0"})
    totals = {"tests": 0, "failures": 0, "errors": 0}
    for group, group_cases in cases.items():
        suite = _suite(group, group_cases, properties, timestamp=report.get("generated_at"))
        root.append(suite)
        for key in totals:
            totals[key] += int(suite.get(key, "0"))
    for key, value in totals.items():
        root.set(key, str(value))
    return root


def junit_text(root: ET.Element) -> str:
    """Serialize a ``build_junit`` element as an indented UTF-8 XML document."""
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def _run_properties(report: dict, *, command: bool) -> list[tuple[str, str]]:
    """Name/value pairs describing the run, repeated on every suite."""
    score = report.get("score")
    max_score = report.get("max_score")
    pairs: list[tuple[str, Any]] = [
        ("target", display_target(str(report.get("target", "")), command=command)),
        ("transport", report.get("transport")),
        ("mcpscore_version", report.get("mcpscore_version")),
        ("score", score),
        ("max_score", max_score),
    ]
    if isinstance(score, int | float) and isinstance(max_score, int | float) and max_score > 0:
        pairs.append(("percentage", round(score / max_score * 100)))
    pairs.append(("partial", bool(report.get("partial", False))))
    if report.get("partial_reason"):
        pairs.append(("partial_reason", scrub_urls(str(report["partial_reason"]))))
    if report.get("throttled"):
        throttled = report["throttled"]
        pairs.append(("throttled_probes", throttled["probes"]))
        pairs.append(("throttled_listings", ",".join(throttled["listings"])))
        pairs.append(("throttled_calls", throttled.get("calls", 0)))
        pairs.append(("throttled_interrupted", throttled.get("interrupted", 0)))
        pairs.append(("throttled_statuses", ",".join(str(status) for status in throttled["statuses"])))
    readiness = report.get("readiness") or {}
    if readiness.get("assessed"):
        pairs.extend(
            [
                ("readiness_score", readiness.get("score")),
                ("readiness_max_score", readiness.get("max_score")),
                ("readiness_counted_in_score", bool(readiness.get("counted_in_main", False))),
            ]
        )
    return [(name, _value(value)) for name, value in pairs if value is not None]


def _value(value: Any) -> str:
    """Property value as text: booleans lower-case, like the JSON report."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _group(rule_id: str, catalog: dict[str, BaseRule], *, default: str) -> str:
    rule = catalog.get(rule_id)
    return rule.group_name if rule is not None else default


def _rule_case(res: dict, group: str, catalog: dict[str, BaseRule], *, informative: bool) -> ET.Element:
    """Testcase for one executed rule: passed, failed, or (informative and failed) skipped with the finding."""
    case = _case(res["rule_id"], group)
    if res["passed"]:
        return case
    message = _message(res)
    text = _finding_text(res, group, catalog)
    if informative:
        _child(case, "skipped", message=f"Not counted in this audit's score: {message}", text=text)
    else:
        _child(case, "failure", message=message, kind=str(res["severity"]), text=text)
    return case


def _finding_text(res: dict, group: str, catalog: dict[str, BaseRule]) -> str:
    """Body of a finding: rule name and severity, message, suggested fix, basis, docs link."""
    rule = catalog.get(res["rule_id"])
    lines = [f"{res['rule_name']} ({res['severity']})", _message(res)]
    hint = res.get("suggested_fix")
    if isinstance(hint, str) and hint.strip():
        lines.append("Suggested fix: " + scrub_urls(hint.strip()))
    basis = finding_basis(res, rule)
    if basis:
        lines.append(f"Basis: {scrub_urls(str(basis))}")
    lines.append(f"Docs: {RULES_URL}#{heading_anchor(group)}")
    return "\n".join(lines)


def _message(res: dict) -> str:
    """Return a rule's message without its status emoji, with URLs scrubbed."""
    return scrub_urls(_STATUS_MARK.sub("", str(res["message"])))


def _smoke_cases(smoke: dict) -> list[ET.Element]:
    """Testcases for the smoke section: one per check, or one skipped case when the checks did not run."""
    if not smoke.get("executed"):
        case = _case(SMOKE_SUITE, SMOKE_SUITE)
        _child(case, "skipped", message=scrub_urls(str(smoke.get("reason") or "Smoke checks did not run.")))
        return [case]
    cases: list[ET.Element] = []
    seen: dict[str, int] = {}
    for check in smoke.get("checks", []):
        name = _smoke_name(check)
        seen[name] = seen.get(name, 0) + 1
        if seen[name] > 1:
            name = f"{name}#{seen[name]}"
        case = _case(name, SMOKE_SUITE)
        message = scrub_urls(str(check.get("message", "")))
        if check.get("verdict") == "fail":
            _child(case, "failure", message=message, kind="smoke", text=message)
        elif check.get("verdict") == "skip":
            _child(case, "skipped", message=message)
        cases.append(case)
    return cases


def _smoke_name(check: dict) -> str:
    """Name a smoke case ``check_id[tool-operation-vector]``, from the labels that set one observation apart.

    Boundary checks record several observations per tool, told apart by ``operation`` and ``vector``.
    The tool name is the server's text, so its URLs are scrubbed like any message.
    """
    details = check.get("details") or {}
    labels = [check.get("tool_name"), details.get("operation"), details.get("vector")]
    shown = [scrub_urls(str(label)) for label in labels if label]
    return f"{check['check_id']}[{'-'.join(shown)}]" if shown else str(check["check_id"])


def _suite(group: str, cases: list[ET.Element], properties: list[tuple[str, str]], *, timestamp: Any) -> ET.Element:
    failures = sum(1 for case in cases if case.find("failure") is not None)
    skipped = sum(1 for case in cases if case.find("skipped") is not None)
    attributes = {
        "name": group,
        "tests": str(len(cases)),
        "failures": str(failures),
        "errors": "0",
        "skipped": str(skipped),
        "time": "0",
    }
    if timestamp:
        attributes["timestamp"] = _xml_safe(str(timestamp))
    suite = ET.Element("testsuite", attributes)
    props = ET.SubElement(suite, "properties")
    for name, value in properties:
        ET.SubElement(props, "property", {"name": name, "value": _xml_safe(value)})
    suite.extend(cases)
    return suite


def _case(name: str, group: str) -> ET.Element:
    return ET.Element("testcase", {"name": _xml_safe(name), "classname": f"mcpscore.{_xml_safe(group)}", "time": "0"})


def _child(case: ET.Element, tag: str, *, message: str, kind: str | None = None, text: str | None = None) -> None:
    """Append a ``<failure>`` or ``<skipped>`` element to *case*."""
    attributes = {"message": _xml_safe(message)}
    if kind is not None:
        attributes["type"] = _xml_safe(kind)
    element = ET.SubElement(case, tag, attributes)
    if text:
        element.text = _xml_safe(text)


def _xml_safe(text: str) -> str:
    """Return *text* with every character XML 1.0 cannot carry replaced by U+FFFD."""
    return "".join(char if _xml_char(ord(char)) else "\ufffd" for char in text)


def _xml_char(code: int) -> bool:
    """Whether a code point is in XML 1.0's ``Char`` production; ElementTree writes any other and breaks the file."""
    return code in (0x9, 0xA, 0xD) or 0x20 <= code <= 0xD7FF or 0xE000 <= code <= 0xFFFD or 0x10000 <= code <= 0x10FFFF
