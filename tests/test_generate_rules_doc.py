"""Tests for scripts/generate_rules_doc.py — the generated rules reference."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import generate_rules_doc

from mcpscore.rules import create_all_rules
from mcpscore.sarif import heading_anchor


def test_generated_page_has_mdx_frontmatter():
    output = generate_rules_doc.generate()
    assert output.startswith("---\ntitle:")
    assert "description:" in output.split("---")[1]


def test_every_registered_rule_appears():
    output = generate_rules_doc.generate()
    for rule in create_all_rules():
        assert f"`{rule.rule_id}`" in output, rule.rule_id


def test_readiness_rules_are_in_their_own_section():
    output = generate_rules_doc.generate()
    assert "## Readiness rules" in output
    readiness_section = output.split("## Readiness rules")[1]
    assert "For modern-lifecycle servers in full audits, they are also counted" in readiness_section
    assert "`readiness_2026_server_discover`" in readiness_section


def test_report_links_point_at_a_heading_on_the_page():
    """SARIF and JUnit link each rule to its group's heading."""
    headings = [line[3:] for line in generate_rules_doc.generate().splitlines() if line.startswith("## ")]
    anchors = {heading.lower().replace(" ", "-") for heading in headings}
    for group in {rule.group_name for rule in create_all_rules()}:
        assert heading_anchor(group) in anchors, group


def test_single_trailing_newline():
    """The end-of-file-fixer pre-commit hook rejects extra blank lines at EOF."""
    output = generate_rules_doc.generate()
    assert output.endswith("\n")
    assert not output.endswith("\n\n")


def test_committed_reference_matches_the_registry():
    """docs/rules.mdx must be regenerated whenever the registry changes."""
    committed = (Path(__file__).parent.parent / "docs" / "rules.mdx").read_text(encoding="utf-8")
    assert committed == generate_rules_doc.generate()


def test_package_guidance_exactly_covers_the_registry():
    expected = {rule.rule_id for rule in create_all_rules() if rule.group_name == "packaging"}
    assert set(generate_rules_doc.PACKAGE_GUIDANCE) == expected
