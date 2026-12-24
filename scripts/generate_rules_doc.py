"""Generate docs/rules.mdx from the live rule registry.

Run via `make docs-rules`. Keeping the reference generated (instead of
hand-written) guarantees it never drifts from the code: every registered rule
appears, with its stable rule_id, severity, and spec-version applicability.
"""

from collections import defaultdict
from pathlib import Path

from mcpscore.rules import create_all_rules
from mcpscore.rules.base import READINESS_GROUP, BaseRule, rule_sort_key
from mcpscore.rules.client_compat import CLIENT_COMPAT_GROUP
from mcpscore.rules.packaging import PACKAGING_GROUP
from mcpscore.rules.retired import RETIRED_RULES
from mcpscore.spec import DRAFT, LATEST

HEADER = """\
---
title: "Rules reference"
description: "Every rule mcpscore runs — generated from the rule registry, so it cannot drift from the code."
icon: "list-check"
---

Use this page to look up any `rule_id` from a report or a CI comment, or to
turn one off or re-rank it in a [`mcpscore.toml`](/configure-rules). It is
regenerated from the rule registry on every change (`make docs-rules`), so the
tables below always match the code.

Catalog, server-metadata, protocol, probe and package findings include concise repair
guidance and field or response evidence; see the [failure guidance contract](/stability#failure-guidance).
Optional quality advice is labeled in report messages. A rule's severity is its
score weight, not a statement that an optional field is required by the protocol.

- **Rule ID** is the stable machine contract used in JSON reports and CI.
- **Severity** carries its weight in parentheses: the points the rule adds to
  the score when it passes.
- **Applies to** is the range of spec revisions the rule judges, by the
  revision your server negotiated. "2025-11-25 and later" means the
  requirement was introduced in that revision; "up to" means a later revision
  removed it. Outside the range the rule is skipped and excluded from the
  maximum score (see the
  [methodology](/methodology#scoring-across-spec-revisions)).

"""

READINESS_HEADER = """\
## Readiness rules

These rules assess readiness for MCP **{target}** on the independent readiness
axis. For modern-lifecycle servers in full audits, they are also counted in the
main score; legacy and partial audits keep them separate. See the
[methodology](/methodology#the-readiness-score-separate-informative) for the
normative citations behind each rule.

"""


SECURITY_HEADER = """\
## Security

The Security & Auth category. [OWASP MCP Top 10 coverage](/security) maps these
rules to the OWASP risks and lists what an audit from outside cannot see.

"""


PACKAGING_HEADER = """\
## Packaging rules

These rules apply **only** to `mcpscore --package <coordinate>`, which reads a
published package's registry metadata and never downloads or runs it. They are
the only rules a package audit runs, and no server audit runs any of them — the
two judge different targets, so their scores share no denominator. A package
audit says how well a server is *published*; run the server with `--stdio` to
score whether it speaks MCP.

"""


PACKAGE_GUIDANCE = {
    "package_resolves": (
        "Check the registry and identifier, including npm scope. For example, correct "
        "npm:scope/server to npm:@scope/server when that is the published name."
    ),
    "package_version_resolves": (
        "Correct an unresolvable version pin to an existing supported release. A missing version does not "
        "mean the package itself is absent."
    ),
    "package_not_withdrawn": (
        "Read the publisher notice before choosing a replacement. npm deprecation warns installers; "
        "PyPI yanking changes release selection. Neither means the release was deleted."
    ),
    "package_repository_declared": (
        "Publish a repository URL in npm package.json repository or Python [project.urls]. A "
        "missing metadata link does not prove that source code is unavailable."
    ),
    "package_license_declared": (
        "Declare the actual license in package.json license or pyproject.toml project.license using "
        "supported build tooling. For example, use MIT only if the project is actually MIT "
        "licensed. This rule does not decide legal permissions."
    ),
    "package_description_present": (
        "Publish a concise summary in package.json description or pyproject.toml "
        "project.description, for example: Read-only search of the team's documentation."
    ),
}


def _applies_to(rule: BaseRule) -> str:
    if rule.min_spec_version is None and rule.max_spec_version is None:
        return "all versions"
    low, high = rule.min_spec_version, rule.max_spec_version
    if high is None:
        return f"{low} and later"
    if low is None:
        return f"up to {high}"
    return f"{low} to {high}"


RETIRED_HEADER = """\
## Retired rules

These `rule_id`s no longer run. They are listed because a rule ID is a public
contract: it appears in JSON reports you may have stored and in CI
configuration that may still reference it. **Retired IDs are never reused.**

A rule is retired only when it was *wrong*. A rule that was correct but applies
only to certain spec revisions is not retired — it keeps its ID and gains a
version range in the **Applies to** column above.

If a report of yours shows one of these, its result was accurate for the
mcpscore version that produced it; the check simply no longer exists.

"""


def _retired_table() -> list[str]:
    """Render the retired-rule registry, or nothing when it is empty."""
    if not RETIRED_RULES:
        return []
    lines = [RETIRED_HEADER, "| Rule ID | Retired in | Last severity | Why |\n", "|---|---|---|---|\n"]
    lines.extend(f"| `{r.rule_id}` | {r.version} | {r.severity} | {r.reason} |\n" for r in RETIRED_RULES)
    lines.append("\n")
    return lines


GROUP_HEADINGS = {CLIENT_COMPAT_GROUP: "Client Compatibility"}
"""Headings for groups whose name does not read as one."""


def generate() -> str:
    groups: dict[str, list[BaseRule]] = defaultdict(list)
    for rule in sorted(create_all_rules(), key=rule_sort_key):
        groups[rule.group_name].append(rule)

    lines = [HEADER]
    for group_name, rules in groups.items():
        if group_name == READINESS_GROUP:
            lines.append(READINESS_HEADER.format(target=(DRAFT or LATEST).version))
        elif group_name == PACKAGING_GROUP:
            lines.append(PACKAGING_HEADER)
        elif group_name == "security":
            lines.append(SECURITY_HEADER)
        else:
            heading = GROUP_HEADINGS.get(group_name, group_name.replace("_", " ").title())
            lines.append(f"## {heading}\n\n")
        lines.append("| Rule ID | Name | Severity | Applies to |\n")
        lines.append("|---|---|---|---|\n")
        lines.extend(
            f"| `{rule.rule_id}` | {rule.rule_name} | {rule.severity.name} ({int(rule.severity)}) "
            f"| {_applies_to(rule)} |\n"
            for rule in rules
        )
        lines.append("\n")
        if group_name == PACKAGING_GROUP:
            lines.extend(
                f"### `{rule.rule_id}` repair example\n\n{PACKAGE_GUIDANCE[rule.rule_id]}\n\n" for rule in rules
            )
            lines.append(
                "Publishers change registry metadata; consumers choose coordinates or ask the publisher to correct it. "
                "These are packaging recommendations, not MCP wire-protocol requirements.\n\n"
                "Sources: [npm package metadata](https://docs.npmjs.com/cli/v11/configuring-npm/package-json/), "
                "[npm deprecation](https://docs.npmjs.com/cli/v11/commands/npm-deprecate/), "
                "[Python project metadata](https://packaging.python.org/en/latest/guides/writing-pyproject-toml/), "
                "[Python file yanking](https://packaging.python.org/en/latest/specifications/file-yanking/).\n\n"
            )
    lines.extend(_retired_table())
    # Single trailing newline at EOF (keeps the end-of-file-fixer hook happy).
    return "".join(lines).rstrip("\n") + "\n"


if __name__ == "__main__":
    output = Path(__file__).parent.parent / "docs" / "rules.mdx"
    output.write_text(generate(), encoding="utf-8")
    print(f"Wrote {output}")
