"""Skills extension rules (SEP-2640): servers that declare ``io.modelcontextprotocol/skills``.

A server that declares the extension serves Agent Skills as MCP resources and
answers ``skills/list`` and ``skills/get``. These rules judge only such servers;
every other server skips them as not-applicable. The skill format is the Agent
Skills specification (agentskills.io), which SEP-2640 adopts unchanged.
"""

from bisect import bisect_left
from collections.abc import Iterator
from typing import Any, ClassVar

from ..diagnostics import quoted_preview
from ..probes import ERROR_INVALID_PARAMS, PROBE_DISCOVER
from ..report_evidence import report_evidence
from ..skills import (
    DIGEST_RE,
    DIRECTORY_READ_KINDS,
    SKILL_FILE,
    SKILLS_EXTENSION,
    UNOBSERVED_OUTCOMES,
    DirectoryRead,
    SkillFile,
    SkillsEvidence,
    declared_settings,
    manifest,
    manifest_sizes,
    markdown_blocks,
    name_problems,
    normalize_newlines,
    normalize_uri,
    openai_import_issues,
    parse_frontmatter,
    relative_references,
    resolve_reference,
    size_value,
    skill_path_name,
    skill_root,
    source_lines,
    split_frontmatter,
)
from .base import (
    SKIP_REASON_INSUFFICIENT_DATA,
    SKIP_REASON_NOT_APPLICABLE,
    AuditData,
    BaseRule,
    RuleResult,
    RuleSeverity,
)
from .catalog_diagnostics import catalog_result, field_issue, pointer_token
from .catalog_security import _publishable_path, hidden_unicode_classes, injection_classes, secret_classes
from .registry import register_rule

SEP = "MCP Skills Extension (SEP-2640, Final)"
AGENT_SKILLS = "Agent Skills specification (agentskills.io/specification, read 2026-10-18)"


def discover_capabilities(audit_data: AuditData) -> dict[str, Any]:
    """Return the raw capabilities ``server/discover`` declared, or an empty dict when it was not observed."""
    discover = (audit_data.probes or {}).get(PROBE_DISCOVER)
    payload = discover.payload if discover is not None and isinstance(discover.payload, dict) else {}
    capabilities = payload.get("capabilities")
    return capabilities if isinstance(capabilities, dict) else {}


def declares_skills(audit_data: AuditData) -> bool:
    """Whether the server declared the Skills extension, in its session capabilities or in ``server/discover``."""
    return declared_settings(audit_data.capabilities) is not None or discover_declares_skills(audit_data)


def discover_declares_skills(audit_data: AuditData) -> bool:
    """Whether ``server/discover`` declared the Skills extension."""
    extensions = discover_capabilities(audit_data).get("extensions")
    return isinstance(extensions, dict) and SKILLS_EXTENSION in extensions


def _entries(evidence: SkillsEvidence) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield the listing entries that are objects, with their listing index."""
    for index, entry in enumerate(evidence.entries or []):
        if isinstance(entry, dict):
            yield index, entry


def _skill_file(evidence: SkillsEvidence, entry: dict[str, Any]) -> SkillFile | None:
    """Return the read of an entry's ``SKILL.md`` when it returned content, matched in RFC 3986 normal form."""
    uri = entry.get("uri")
    if not isinstance(uri, str):
        return None
    read = evidence.files.get(uri) or next(
        (f for read_uri, f in evidence.files.items() if normalize_uri(read_uri) == normalize_uri(uri)), None
    )
    return read if read is not None and read.error is None and read.text is not None else None


class SkillsBaseRule(BaseRule):
    """Base for rules that judge a server declaring the Skills extension."""

    group_name = "skills"
    group_order = 10
    needs_listing: ClassVar[bool] = True
    """The rule judges ``skills/list`` entries, so it skips when the listing is unavailable or empty."""

    def judges(self, entry: Any) -> bool:
        """Whether this rule has anything to judge in a raw listing entry; it skips when no entry qualifies."""
        return isinstance(entry, dict)

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip unless the server declared the extension and its skills evidence was collected."""
        if audit_data.capabilities is None:
            return SKIP_REASON_INSUFFICIENT_DATA
        if not declares_skills(audit_data):
            return SKIP_REASON_NOT_APPLICABLE
        evidence = audit_data.skills
        if evidence is None:
            return SKIP_REASON_INSUFFICIENT_DATA
        if self.needs_listing:
            if evidence.entries is None:
                return SKIP_REASON_INSUFFICIENT_DATA
            if not evidence.entries:
                # An empty listing is legal (SEP-2640 §Enumeration): no skill to judge, not a failure. An empty
                # first page with more pages unread says nothing about the catalog.
                return SKIP_REASON_INSUFFICIENT_DATA if evidence.list_incomplete else SKIP_REASON_NOT_APPLICABLE
            if not any(self.judges(entry) for entry in evidence.entries):
                return SKIP_REASON_INSUFFICIENT_DATA
        return None

    @staticmethod
    def _evidence(audit_data: AuditData) -> SkillsEvidence:
        assert audit_data.skills is not None  # noqa: S101 — guaranteed by skip_reason
        return audit_data.skills

    def _result(
        self,
        *,
        passed: bool,
        message: str,
        details: dict[str, Any],
        fix: str,
        issues: list[dict[str, Any]],
        recommendation: bool = False,
    ) -> RuleResult:
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details=details,
            suggested_fix=fix,
            issues=issues,
            recommendation=recommendation,
        )


def _issue(index: int | None, path: str, reason: str, expected: str) -> dict[str, Any]:
    return field_issue("skill", index, path, reason, expected)


def _lists_file_at_or_under(listed: set[str], ordered: list[str], target: str, *, directory: bool = False) -> bool:
    """Whether the manifest lists *target*, or a file under it (a directory link, SEP-2640 §Directory Listing).

    A *directory* target needs a file under it: a listed file of the same name is not a directory.
    """
    if not directory and target in listed:
        return True
    prefix = target + "/"
    position = bisect_left(ordered, prefix)
    return position < len(ordered) and ordered[position].startswith(prefix)


def _json_equal(left: Any, right: Any) -> bool:
    """Compare JSON values the way JSON types them: ``true`` is not ``1``, while ``1`` equals ``1.0``."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(_json_equal(left[key], right[key]) for key in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right, strict=True))
    return type(left) is type(right) and left == right


def _inside(root: str, uri: str) -> bool:
    """Whether *uri* names a file inside the skill directory *root*, with no ``.``, ``..`` or empty segments."""
    root, uri = normalize_uri(root), normalize_uri(uri)
    if not uri.startswith(root + "/"):
        return False
    # In normal form an encoded "/" stays inside its segment, and an encoded "." or ".." is decoded and caught.
    segments = uri[len(root) + 1 :].split("/")
    return all(segment not in ("", ".", "..") for segment in segments)


def _complete_entry(entry: dict[str, Any], uri: str | None) -> bool:
    """Whether *entry* is a valid skill entry for *uri*, by the rules a listing entry is held to.

    The name is valid and equals the URI's last skill-path segment, the description has 1-1024 characters, and
    the manifest is valid. Values may differ from the listing's: the two are snapshots taken at different times.
    """
    frontmatter = entry.get("frontmatter")
    returned = entry.get("uri")
    if not isinstance(uri, str) or not isinstance(returned, str) or normalize_uri(returned) != normalize_uri(uri):
        return False
    if not isinstance(frontmatter, dict):
        return False
    name, description = frontmatter.get("name"), frontmatter.get("description")
    return (
        isinstance(name, str)
        and bool(name)
        and not name_problems(name)
        and skill_path_name(uri) == name
        and isinstance(description, str)
        and 1 <= len(description) <= 1024
        and not _manifest_issues(0, entry)
    )


@register_rule
class SkillsListSupportedRule(SkillsBaseRule):
    """Medium check: a server declaring the extension answers ``skills/list`` with a ``skills`` array."""

    rule_id = "skills_list_supported"
    basis = f"{SEP} §Enumeration via skills/list (MUST implement), §Capability Declaration"
    rule_order = 1
    needs_listing = False

    @property
    def rule_name(self) -> str:
        return "Skills - skills/list Answers"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when the listing got no answer (timeout or transport failure): that says nothing either way."""
        reason = super().skip_reason(audit_data)
        if reason is None and (self._evidence(audit_data).list_error or {}).get("outcome") in UNOBSERVED_OUTCOMES:
            return SKIP_REASON_INSUFFICIENT_DATA
        return reason

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: ``skills/list`` returns a result carrying a ``skills`` array (it may be empty)."""
        evidence = self._evidence(audit_data)
        error = evidence.list_error
        passed = error is None and not evidence.list_malformed
        if passed:
            message = f"✅ skills/list answered with {len(evidence.entries or [])} skill(s)"
        elif error is not None:
            message = "❌ skills/list failed" + (
                f" with JSON-RPC error {error['error_code']}" if "error_code" in error else ""
            )
        else:
            message = "❌ skills/list answered without a skills array"
        return self._result(
            passed=passed,
            message=message,
            details={"skills": len(evidence.entries or []), "error": error, "incomplete": evidence.list_incomplete},
            fix=(
                "Implement skills/list: return {skills: [...]} with one entry per skill you serve. An empty array is "
                "valid for a catalog you cannot enumerate."
            ),
            issues=[] if passed else [_issue(None, "/skills", "skills_list_failed", "a result with a skills array")],
        )


def _listing_index(evidence: SkillsEvidence, uri: str) -> int | None:
    """Return the listing index of the entry whose ``uri`` is *uri* in normal form."""
    target = normalize_uri(uri)
    return next(
        (i for i, e in _entries(evidence) if isinstance(e.get("uri"), str) and normalize_uri(e["uri"]) == target),
        None,
    )


def _refused_as_unknown(error: dict[str, Any] | None) -> bool:
    return (error or {}).get("error_code") == ERROR_INVALID_PARAMS


@register_rule
class SkillsGetSupportedRule(SkillsBaseRule):
    """Medium check: ``skills/get`` returns the entry of every listed skill."""

    rule_id = "skills_get_supported"
    basis = f"{SEP} §Retrieval via skills/get (MUST implement; MUST answer for every skill served)"
    rule_order = 2

    @property
    def rule_name(self) -> str:
        return "Skills - skills/get Answers"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no listed skill had a URI to ask for, or no call got an answer."""
        reason = super().skip_reason(audit_data)
        if reason is not None:
            return reason
        gets = self._evidence(audit_data).gets
        if not gets:
            return SKIP_REASON_NOT_APPLICABLE
        if all((got.error or {}).get("outcome") in UNOBSERVED_OUTCOMES for got in gets):
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: ``skills/get`` for each listed ``SKILL.md`` URI returns a complete skill entry.

        Each entry has the same shape as a listing entry: that URI, the frontmatter with ``name`` and
        ``description``, and a valid ``resources`` manifest. Its values may differ from the listing's, since the
        two are snapshots taken at different times. Calls that got no answer are not judged.
        """
        evidence = self._evidence(audit_data)
        answered = [got for got in evidence.gets if (got.error or {}).get("outcome") not in UNOBSERVED_OUTCOMES]
        failed = [
            got
            for got in answered
            if got.error is not None or not isinstance(got.entry, dict) or not _complete_entry(got.entry, got.uri)
        ]
        passed = not failed
        if passed:
            message = f"✅ skills/get returned the entry of every listed skill asked for ({len(answered)})"
        else:
            codes = sorted({got.error["error_code"] for got in failed if got.error and "error_code" in got.error})
            message = (
                f"❌ skills/get did not return a complete entry for {len(failed)} of {len(answered)} listed skill(s)"
                + (f" (JSON-RPC error {', '.join(map(str, codes))})" if codes else "")
            )
        return self._result(
            passed=passed,
            message=message,
            details={"skills_checked": len(answered), "errors": [got.error for got in failed if got.error]},
            fix=(
                "Implement skills/get: given a skill's SKILL.md URI, return {skill: {...}}, the same entry skills/list "
                "carries, for every skill you serve."
            ),
            issues=[
                _issue(_listing_index(evidence, got.uri), "/skill", "skills_get_failed", "a skill entry for the URI")
                for got in failed
            ],
        )


@register_rule
class SkillsGetUnknownRejectedRule(SkillsBaseRule):
    """Medium check: ``skills/get`` for a skill the server does not serve answers ``-32602``."""

    rule_id = "skills_get_unknown_rejected"
    basis = f"{SEP} §Retrieval via skills/get (a URI that identifies no served skill MUST return -32602)"
    rule_order = 2
    needs_listing = False

    @property
    def rule_name(self) -> str:
        return "Skills - skills/get Refuses Unknown Skills"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when the call was not made, got no answer, or found a skill the listing does not show.

        A server may serve skills it does not list (SEP-2640 §Enumeration allows a partial catalog), so a
        complete entry for the requested URI is not evidence that it fails to refuse unknown skills.
        """
        reason = super().skip_reason(audit_data)
        if reason is not None:
            return reason
        got = self._evidence(audit_data).unknown_get
        if got is None or (got.error or {}).get("outcome") in UNOBSERVED_OUTCOMES:
            return SKIP_REASON_INSUFFICIENT_DATA
        if got.error is None and isinstance(got.entry, dict) and _complete_entry(got.entry, got.uri):
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: a ``SKILL.md`` URI beside a listed skill, named so no server serves it, is refused.

        The refusal must be JSON-RPC error ``-32602`` (Invalid params), the code ``resources/read`` uses for
        unknown resources. Another error code, or a result that is not a skill entry for that URI, fails.
        """
        got = self._evidence(audit_data).unknown_get
        assert got is not None  # noqa: S101 — guaranteed by skip_reason
        passed = _refused_as_unknown(got.error)
        if passed:
            message = "✅ skills/get refused a skill the server does not serve with -32602"
        elif got.error is not None and "error_code" in got.error:
            message = (
                f"❌ skills/get refused an unknown skill with JSON-RPC error {got.error['error_code']}, not -32602"
            )
        elif got.error is not None:
            message = "❌ skills/get answered an unknown skill with a reply that is not a valid result or error"
        else:
            message = "❌ skills/get answered a URI that names no listed skill with neither a skill entry nor -32602"
        return self._result(
            passed=passed,
            message=message,
            # A skill URI may carry credentials in its userinfo; report_evidence masks them.
            details=report_evidence({"requested_uri": got.uri, "error": got.error}),
            fix=(
                "Answer skills/get with JSON-RPC error -32602 (Invalid params) when the URI names no skill you serve, "
                "as resources/read does for an unknown resource."
            ),
            issues=[] if passed else [_issue(None, "/skills/get", "unknown_skill_not_refused", "error -32602")],
        )


@register_rule
class SkillsDirectoryReadRule(SkillsBaseRule):
    """Medium check: a server declaring ``directoryRead`` serves ``resources/directory/read`` for its skills."""

    rule_id = "skills_directory_read"
    basis = (
        f"{SEP} §Directory Listing, §resources/directory/read (MUST support every directory of a skill namespace; "
        "unknown or non-directory URI MUST return -32602), §Capability Declaration (directoryRead)"
    )
    rule_order = 2

    @property
    def rule_name(self) -> str:
        return "Skills - Directory Read Works"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip unless ``directoryRead`` is declared and the directory calls got answers."""
        reason = super().skip_reason(audit_data)
        if reason is not None:
            return reason
        evidence = self._evidence(audit_data)
        if evidence.settings.get("directoryRead") is not True:
            return SKIP_REASON_NOT_APPLICABLE
        # A violation in any answered read is judged; a pass needs all three answers, which a deadline, a
        # truncated root listing or a lost call can withhold.
        answered = _answered_directory_reads(evidence)
        if _directory_issues(evidence) or {read.kind for read in answered} == set(DIRECTORY_READ_KINDS):
            return None
        return SKIP_REASON_INSUFFICIENT_DATA

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: reading a listed skill's root, an unknown child and its ``SKILL.md`` as directories.

        The root lists its direct children, ``SKILL.md`` among them, each with a URI one level below the root
        (subdirectories carry ``mimeType: inode/directory``). The unknown child and the ``SKILL.md`` file, which
        is not a directory, are refused with ``-32602``.
        """
        evidence = self._evidence(audit_data)
        issues = _directory_issues(evidence)
        passed = not issues
        message = (
            "✅ resources/directory/read lists a skill's root and refuses unknown and non-directory URIs"
            if passed
            else f"❌ resources/directory/read failed {len(issues)} of {len(evidence.directory_reads)} checks"
        )
        return self._result(
            passed=passed,
            message=message,
            details=report_evidence(
                {
                    "reads": [
                        {"uri": read.uri, "kind": read.kind, "error": read.error, "children": len(read.resources or [])}
                        for read in evidence.directory_reads
                    ]
                }
            ),
            fix=(
                "Since you declare directoryRead, answer resources/directory/read for every directory of your skills "
                "with its direct children ({resources: [...]}, subdirectories as mimeType inode/directory), and "
                "return -32602 for a URI that is unknown or not a directory."
            ),
            issues=issues,
        )


def _answered_directory_reads(evidence: SkillsEvidence) -> list[DirectoryRead]:
    return [read for read in evidence.directory_reads if (read.error or {}).get("outcome") not in UNOBSERVED_OUTCOMES]


def _directory_issues(evidence: SkillsEvidence) -> list[dict[str, Any]]:
    """Return the violations the answered directory reads show; unanswered reads show none."""
    issues: list[dict[str, Any]] = []
    skill_file = next((read.uri for read in evidence.directory_reads if read.kind == "file"), None)
    index = _listing_index(evidence, skill_file) if skill_file else None
    for read in _answered_directory_reads(evidence):
        if read.kind == "skill_root":
            problem = _root_listing_problem(read)
            if problem is not None:
                issues.append(_issue(index, "/resources/directory/read", problem[0], problem[1]))
        elif not _refused_as_unknown(read.error):
            reason = "unknown_directory_not_refused" if read.kind == "unknown" else "file_read_as_directory"
            issues.append(_issue(index, "/resources/directory/read", reason, "error -32602"))
    return issues


def _root_listing_problem(read: DirectoryRead) -> tuple[str, str] | None:
    """Return ``(reason, expected)`` when a skill root's directory listing is wrong, or None when it is right."""
    if (read.error or {}).get("outcome") == "malformed":
        return "malformed_directory_result", "a resources array"
    if read.error is not None:
        return "directory_read_failed", "the directory's children"
    if read.resources is None:
        return "malformed_directory_result", "a resources array"
    root = normalize_uri(read.uri)
    children: list[str] = []
    for child in read.resources:
        uri = child.get("uri") if isinstance(child, dict) else None
        if not isinstance(uri, str) or not isinstance(child.get("name"), str):
            return "malformed_directory_child", "a resource with a uri and a name"
        # Directory URIs carry no trailing slash, so "SKILL.md/" is a different resource, not the skill file.
        parent, _, name = normalize_uri(uri).rpartition("/")
        # "." and ".." (also percent-encoded, which normal form decodes) name the directory or its parent.
        if parent != root or name in ("", ".", ".."):
            return "not_a_direct_child", "only direct children of the directory"
        if name == SKILL_FILE and child.get("mimeType") == "inode/directory":
            return "skill_file_listed_as_directory", f"{SKILL_FILE} listed as a file"
        children.append(name)
    if SKILL_FILE not in children and not read.incomplete:
        return "skill_file_not_listed", f"{SKILL_FILE} among the skill root's children"
    return None


@register_rule
class SkillsResourcesCapabilityRule(SkillsBaseRule):
    """Medium check: a server declaring the extension also declares the ``resources`` capability."""

    rule_id = "skills_resources_capability"
    basis = f"{SEP} §Capability Declaration (MUST also declare the resources capability)"
    rule_order = 3
    needs_listing = False

    @property
    def rule_name(self) -> str:
        return "Skills - Resources Capability Declared"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: skill files are served as resources, so the ``resources`` capability must be declared."""
        if declared_settings(audit_data.capabilities) is None:
            # Judged on the lifecycle that declared the extension.
            passed = discover_capabilities(audit_data).get("resources") is not None
        else:
            passed = getattr(audit_data.capabilities, "resources", None) is not None
        return self._result(
            passed=passed,
            message=(
                "✅ The resources capability is declared alongside the skills extension"
                if passed
                else "❌ The skills extension is declared without the resources capability"
            ),
            details={},
            fix="Declare the resources capability: clients read skill files with resources/read.",
            issues=[]
            if passed
            else [_issue(None, "/capabilities/resources", "missing_capability", "a resources capability")],
        )


@register_rule
class SkillsEntriesWellFormedRule(SkillsBaseRule):
    """Medium check: every listing entry has a string ``uri`` and frontmatter with ``name`` and ``description``."""

    rule_id = "skills_entries_well_formed"

    def judges(self, entry: Any) -> bool:
        """Judge every entry: one that is not an object is itself the finding."""
        return True

    basis = f"{SEP} §Enumeration via skills/list (result fields), §Frontmatter; {AGENT_SKILLS} §Frontmatter"
    rule_order = 4

    @property
    def rule_name(self) -> str:
        return "Skills - Listing Entries Well-Formed"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: each entry is an object with ``uri`` and a frontmatter object holding non-empty strings.

        The frontmatter is the skill's ``SKILL.md`` YAML frontmatter rendered as JSON; Agent Skills requires
        ``name`` and a ``description`` of 1-1024 characters.
        """
        issues = []
        for index, entry in enumerate(self._evidence(audit_data).entries or []):
            if not isinstance(entry, dict):
                issues.append(_issue(index, "", "not_an_object", "a skill entry object"))
                continue
            if not isinstance(entry.get("uri"), str) or not entry["uri"]:
                issues.append(_issue(index, "/uri", "missing_uri", "the URI of the skill's SKILL.md"))
            frontmatter = entry.get("frontmatter")
            if not isinstance(frontmatter, dict):
                issues.append(_issue(index, "/frontmatter", "missing_frontmatter", "the SKILL.md frontmatter as JSON"))
                continue
            if not isinstance(frontmatter.get("name"), str) or not frontmatter["name"]:
                issues.append(_issue(index, "/frontmatter/name", "missing_name", "a non-empty name"))
            description = frontmatter.get("description")
            if not isinstance(description, str) or not 1 <= len(description) <= 1024:
                issues.append(
                    _issue(
                        index, "/frontmatter/description", "invalid_description", "a description of 1-1024 characters"
                    )
                )
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skills/list entry is well-formed"
            if passed
            else f"❌ Number of skills/list entry problems: {len(issues)}",
            details={},
            fix=(
                "Give every skills/list entry a uri (the SKILL.md resource URI) and a frontmatter object copied from "
                "SKILL.md, with a name and a description of at most 1024 characters."
            ),
            issues=issues,
        )


def _manifest_issues(index: int, entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Check one entry's ``resources``: ``"dynamic"`` or a complete array of ``{uri, digest, size}``."""
    resources = entry.get("resources")
    if resources == "dynamic":
        return []
    if not isinstance(resources, list):
        return [_issue(index, "/resources", "missing_resources", 'an array of skill files or "dynamic"')]
    issues: list[dict[str, Any]] = []
    uri = entry.get("uri")
    root = skill_root(uri) if isinstance(uri, str) else None
    seen: set[str] = set()
    for position, item in enumerate(resources):
        path = f"/resources/{position}"
        if not isinstance(item, dict) or not isinstance(item.get("uri"), str):
            issues.append(_issue(index, path, "invalid_file_entry", "an object with uri, digest and size"))
            continue
        if not isinstance(item.get("digest"), str) or not DIGEST_RE.fullmatch(item["digest"]):
            issues.append(_issue(index, f"{path}/digest", "invalid_digest", "sha256: followed by 64 lowercase hex"))
        if size_value(item.get("size")) is None:
            issues.append(_issue(index, f"{path}/size", "invalid_size", "the file's length in bytes"))
        # Compared in RFC 3986 normal form: two spellings of one URI are one file.
        normal = normalize_uri(item["uri"])
        if normal in seen:
            issues.append(_issue(index, f"{path}/uri", "duplicate_file", "each file listed once"))
        seen.add(normal)
        if (
            root is not None
            and isinstance(uri, str)
            and normal != normalize_uri(uri)
            and not _inside(root, item["uri"])
        ):
            issues.append(_issue(index, f"{path}/uri", "outside_skill", "a file inside the skill directory"))
    if isinstance(uri, str) and normalize_uri(uri) not in seen:
        issues.append(_issue(index, "/resources", "skill_file_unlisted", "an entry for the skill's SKILL.md"))
    return issues


@register_rule
class SkillsResourcesManifestRule(SkillsBaseRule):
    """Medium check: each skill lists its files with digests and sizes, or declares itself dynamic."""

    rule_id = "skills_resources_manifest"
    basis = f'{SEP} §Resources (REQUIRED; complete array or "dynamic"), §Integrity and verification (digest format)'
    rule_order = 5

    @property
    def rule_name(self) -> str:
        return "Skills - File Manifest Valid"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: ``resources`` is ``"dynamic"`` or a complete array of valid ``{uri, digest, size}`` items.

        The array lists every file once, including the entry's ``SKILL.md``, all inside the skill directory.
        Hosts must not load an entry without it.
        """
        evidence = self._evidence(audit_data)
        issues = [issue for index, entry in _entries(evidence) for issue in _manifest_issues(index, entry)]
        dynamic = sum(1 for _, entry in _entries(evidence) if entry.get("resources") == "dynamic")
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill lists its files with digests and sizes, or is marked dynamic"
            if passed
            else f"❌ Number of skill file manifest problems: {len(issues)}",
            details={"dynamic_skills": dynamic},
            fix=(
                "Set resources on every entry: list each file once, SKILL.md included, as "
                '{uri, digest: "sha256:<hex>", size}, or set "dynamic" for generated skills.'
            ),
            issues=issues,
        )


@register_rule
class SkillsNameMatchesUriRule(SkillsBaseRule):
    """Medium check: a skill's URI ends in ``<name>/SKILL.md``."""

    rule_id = "skills_name_matches_uri"

    def judges(self, entry: Any) -> bool:
        """Judge entries with a string URI and a string frontmatter name."""
        frontmatter = entry.get("frontmatter") if isinstance(entry, dict) else None
        return (
            isinstance(entry, dict)
            and isinstance(entry.get("uri"), str)
            and isinstance(frontmatter, dict)
            and isinstance(frontmatter.get("name"), str)
        )

    basis = f"{SEP} §Resource Mapping (final skill-path segment MUST equal the frontmatter name), §Frontmatter"
    rule_order = 6

    @property
    def rule_name(self) -> str:
        return "Skills - Name Matches URI"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: the URI ends in ``/SKILL.md`` and its last skill-path segment equals ``frontmatter.name``.

        That is what lets a host recover the skill name from the URI alone.
        """
        issues = []
        for index, entry in _entries(self._evidence(audit_data)):
            uri, frontmatter = entry.get("uri"), entry.get("frontmatter")
            name = frontmatter.get("name") if isinstance(frontmatter, dict) else None
            if not isinstance(uri, str) or not isinstance(name, str):
                continue
            if skill_root(uri) is None:
                issues.append(_issue(index, "/uri", "not_skill_md", f"a URI ending in /{SKILL_FILE}"))
            elif skill_path_name(uri) != name:
                issues.append(_issue(index, "/uri", "name_mismatch", "a skill path whose last segment is the name"))
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill URI ends in <name>/SKILL.md"
            if passed
            else f"❌ Number of skills whose URI does not match their name: {len(issues)}",
            details={},
            fix=(
                "Serve each skill at <prefix>/<name>/SKILL.md, where <name> is the frontmatter name, "
                "e.g. skill://acme/billing/refunds/SKILL.md for name: refunds."
            ),
            issues=issues,
        )


@register_rule
class SkillsNameValidRule(SkillsBaseRule):
    """Medium check: skill names follow the Agent Skills naming rules."""

    rule_id = "skills_name_valid"

    def judges(self, entry: Any) -> bool:
        """Judge entries with a non-empty string frontmatter name."""
        frontmatter = entry.get("frontmatter") if isinstance(entry, dict) else None
        return isinstance(frontmatter, dict) and isinstance(frontmatter.get("name"), str) and bool(frontmatter["name"])

    basis = f"{AGENT_SKILLS} §name field; {SEP} §Resource Mapping (the name MUST satisfy the naming rules)"
    rule_order = 7

    @property
    def rule_name(self) -> str:
        return "Skills - Names Valid"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.MEDIUM

    def check(self, audit_data: AuditData) -> RuleResult:
        """Medium check: 1-64 lowercase letters or digits (Unicode allowed) and single hyphens, not at either end."""
        issues = []
        for index, entry in _entries(self._evidence(audit_data)):
            frontmatter = entry.get("frontmatter")
            name = frontmatter.get("name") if isinstance(frontmatter, dict) else None
            if isinstance(name, str) and name and name_problems(name):
                issues.append(
                    {
                        **_issue(
                            index,
                            "/frontmatter/name",
                            "invalid_name",
                            "1-64 lowercase letters, digits and single hyphens",
                        ),
                        "problems": name_problems(name),
                    }
                )
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill name follows the Agent Skills naming rules"
            if passed
            else f"❌ Number of skills with invalid names: {len(issues)}",
            details={},
            fix=(
                "Rename the skill with lowercase letters, digits and single hyphens, at most 64 characters, not "
                "starting or ending with a hyphen, and rename its directory to match."
            ),
            issues=issues,
        )


@register_rule
class SkillsNamesUniqueRule(SkillsBaseRule):
    """Low check: no two skills in a server's listing share a name."""

    rule_id = "skills_names_unique"

    def judges(self, entry: Any) -> bool:
        """Judge entries with a string URI and a non-empty string frontmatter name."""
        frontmatter = entry.get("frontmatter") if isinstance(entry, dict) else None
        return (
            isinstance(entry, dict)
            and isinstance(entry.get("uri"), str)
            and isinstance(frontmatter, dict)
            and isinstance(frontmatter.get("name"), str)
            and bool(frontmatter["name"])
        )

    basis = f"{SEP} §Names (names SHOULD be unique within a server's listing)"
    rule_order = 7

    @property
    def rule_name(self) -> str:
        return "Skills - Names Unique"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when the listing is incomplete: the duplicate may be on a page that was never read."""
        if reason := super().skip_reason(audit_data):
            return reason
        return SKIP_REASON_INSUFFICIENT_DATA if self._evidence(audit_data).list_incomplete else None

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: every frontmatter name maps to one skill URI across the whole listing.

        URIs are compared in RFC 3986 normal form, so one skill listed under two spellings is not a collision.
        """
        uris: dict[str, dict[str, int]] = {}
        for index, entry in _entries(self._evidence(audit_data)):
            if not self.judges(entry):
                continue
            uris.setdefault(entry["frontmatter"]["name"], {}).setdefault(normalize_uri(entry["uri"]), index)
        duplicates = {name: indexes for name, indexes in uris.items() if len(indexes) > 1}
        issues = [
            {
                **_issue(min(indexes.values()), "/frontmatter/name", "duplicate_name", "a name no other skill uses"),
                "name": name,
                "uris": sorted(indexes),
            }
            for name, indexes in duplicates.items()
        ]
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill in the listing has its own name"
            if passed
            else (
                f"❌ Skill names shared by more than one skill ({len(duplicates)}): "
                + ", ".join(quoted_preview(name) for name in list(duplicates)[:3])
                + (f"; {len(duplicates) - 3} more" if len(duplicates) > 3 else "")
            ),
            details={},
            fix=(
                "Give each skill its own name. If skills at different paths are meant to share one, say in their "
                "descriptions how they differ, so a host and a model can tell them apart without reading the path."
            ),
            issues=issues,
        )


def _listed_size(item: dict[str, Any]) -> int | None:
    return size_value(item.get("size"))


def _listed_digest(item: dict[str, Any]) -> str | None:
    digest = item.get("digest")
    return digest if isinstance(digest, str) and DIGEST_RE.fullmatch(digest) else None


def _listed_files(evidence: SkillsEvidence) -> Iterator[tuple[int, int, dict[str, Any], SkillFile]]:
    """Yield each read file whose manifest item lists a valid size or digest, with its index and position.

    Reads match items in RFC 3986 normal form, and every read of an item is yielded, so a file read under two
    spellings is judged on both responses. An item without size or digest has nothing to verify against;
    skills_resources_manifest reports it.
    """
    reads: dict[str, list[SkillFile]] = {}
    for read_uri, read in evidence.files.items():
        reads.setdefault(normalize_uri(read_uri), []).append(read)
    for index, entry in _entries(evidence):
        for position, item in enumerate(manifest(entry) or []):
            uri = item.get("uri") if isinstance(item, dict) else None
            for read in reads.get(normalize_uri(uri), []) if isinstance(uri, str) else []:
                if read.error not in (None, "too_large"):
                    continue
                # An oversized read kept only its length: it can still contradict a listed size.
                if _listed_size(item) is not None or (read.error is None and _listed_digest(item) is not None):
                    yield index, position, item, read


@register_rule
class SkillsDigestIntegrityRule(SkillsBaseRule):
    """High check: skill files served match the digest and size the listing promised."""

    rule_id = "skills_digest_integrity"
    basis = f"{SEP} §Integrity and verification (hosts MUST NOT use content that fails the digest or size)"
    rule_order = 8

    @property
    def rule_name(self) -> str:
        return "Skills - Files Match Their Digests"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no file with a listed digest was read (dynamic skills only, or every read failed)."""
        reason = super().skip_reason(audit_data)
        if reason is None and next(_listed_files(self._evidence(audit_data)), None) is None:
            return SKIP_REASON_INSUFFICIENT_DATA
        return reason

    def check(self, audit_data: AuditData) -> RuleResult:
        """High check: each read file's byte length equals ``size`` and its SHA-256 equals ``digest``.

        A mismatch means hosts refuse the file: the content is not what users approved from the listing.
        """
        evidence = self._evidence(audit_data)
        issues, checked = [], 0
        for index, position, item, read in _listed_files(evidence):
            checked += 1
            size, digest = _listed_size(item), _listed_digest(item)
            if size is not None and read.size != size:
                issues.append(_issue(index, f"/resources/{position}/size", "size_mismatch", "the served byte length"))
            elif digest is not None and read.digest is not None and read.digest != digest:
                issues.append(_issue(index, f"/resources/{position}/digest", "digest_mismatch", "the served SHA-256"))
        passed = not issues
        return self._result(
            passed=passed,
            message=f"✅ {checked} skill file(s) match their listed digest and size"
            if passed
            else f"❌ Number of skill files that do not match their listing: {len(issues)} of {checked} read",
            details={"files_checked": checked, "budget_exhausted": evidence.budget_exhausted},
            fix=(
                "Recompute each file's digest and size from the exact bytes resources/read returns, and refresh the "
                "listing whenever a skill file changes."
            ),
            issues=issues,
        )


@register_rule
class SkillsFrontmatterMatchesRule(SkillsBaseRule):
    """High check: the served ``SKILL.md`` frontmatter is the frontmatter the listing shows."""

    rule_id = "skills_frontmatter_matches"
    basis = (
        f"{SEP} §Frontmatter (MUST be identical in content), §Integrity and verification (hosts MUST compare "
        f"field by field); {AGENT_SKILLS} §SKILL.md format"
    )
    rule_order = 9

    @property
    def rule_name(self) -> str:
        return "Skills - SKILL.md Frontmatter Matches Listing"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no listed ``SKILL.md`` was read."""
        reason = super().skip_reason(audit_data)
        evidence = audit_data.skills
        if (
            reason is None
            and evidence is not None
            and not any(
                _skill_file(evidence, entry) and isinstance(entry.get("frontmatter"), dict)
                for _, entry in _entries(evidence)
            )
        ):
            return SKIP_REASON_INSUFFICIENT_DATA
        return reason

    def check(self, audit_data: AuditData) -> RuleResult:
        """High check: each read ``SKILL.md`` starts with YAML frontmatter equal to the entry's ``frontmatter``.

        Hosts parse the served file and refuse the skill on any difference, so what users approve from the
        listing is what the model receives.
        """
        evidence = self._evidence(audit_data)
        issues, checked = [], 0
        for index, entry in _entries(evidence):
            read = _skill_file(evidence, entry)
            if read is None or not isinstance(entry.get("frontmatter"), dict):
                continue
            checked += 1
            try:
                served = parse_frontmatter(read.text or "")
            except ValueError:
                issues.append(_issue(index, f"/{SKILL_FILE}", "frontmatter_unparseable", "YAML frontmatter"))
                continue
            if not _json_equal(served, entry["frontmatter"]):
                issues.append(_issue(index, "/frontmatter", "frontmatter_mismatch", "the served SKILL.md frontmatter"))
        passed = not issues
        return self._result(
            passed=passed,
            message=f"✅ {checked} served SKILL.md file(s) carry the frontmatter their listing shows"
            if passed
            else f"❌ Number of SKILL.md files whose frontmatter differs from the listing: {len(issues)} of {checked}",
            details={"skills_checked": checked},
            fix=(
                "Build the listing's frontmatter by parsing the served SKILL.md, so both always carry the same "
                "fields and values."
            ),
            issues=issues,
        )


@register_rule
class SkillsReferencesResolveRule(SkillsBaseRule):
    """Low check: relative links in ``SKILL.md`` point at files the skill lists."""

    rule_id = "skills_references_resolve"
    basis = (
        f"{SEP} §Reading (relative references resolve against the skill root), §Resources (complete file list); "
        f"{AGENT_SKILLS} §File references"
    )
    rule_order = 10

    @property
    def rule_name(self) -> str:
        return "Skills - SKILL.md References Resolve"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no ``SKILL.md`` of a skill with a file manifest was read."""
        reason = super().skip_reason(audit_data)
        evidence = audit_data.skills
        if (
            reason is None
            and evidence is not None
            and not any(
                (read := _skill_file(evidence, entry)) is not None
                and manifest(entry)
                and skill_root(str(entry.get("uri"))) is not None
                and relative_references(_body(read.text or "")) is not None
                for _, entry in _entries(evidence)
            )
        ):
            return SKIP_REASON_INSUFFICIENT_DATA
        return reason

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: every relative Markdown link in a read ``SKILL.md`` body names a file in the skill's manifest.

        Hosts may read only listed files while acting on a skill, so a link to anything else is a dead end for
        the agent.
        """
        evidence = self._evidence(audit_data)
        issues, references, unparsed = [], 0, 0
        for index, entry in _entries(evidence):
            read, files = _skill_file(evidence, entry), manifest(entry)
            root = skill_root(entry["uri"]) if isinstance(entry.get("uri"), str) else None
            if read is None or files is None or root is None:
                continue
            # Compared in RFC 3986 normal form: "b c.png" matches "b%20c.png", while "%3B" never matches ";".
            listed = {
                normalize_uri(item["uri"])
                for item in files
                if isinstance(item, dict) and isinstance(item.get("uri"), str)
            }
            ordered = sorted(listed)
            targets = relative_references(_body(read.text or ""))
            if targets is None:
                unparsed += 1
                continue
            base = normalize_uri(root)
            # Each distinct target is resolved once, however many links repeat it.
            verdicts: dict[str, bool] = {}
            for target in targets:
                references += 1
                if target not in verdicts:
                    normal = normalize_uri(target)
                    # A trailing "/", "." or ".." names a directory, whatever the resolution leaves.
                    directory = normal == "." or normal == ".." or normal.endswith(("/", "/.", "/.."))
                    resolved = resolve_reference(base, normal)
                    verdicts[target] = resolved is not None and _lists_file_at_or_under(
                        listed, ordered, resolved, directory=directory
                    )
                if not verdicts[target]:
                    issues.append(
                        _issue(index, f"/{SKILL_FILE}", "unresolved_reference", "a link to a file the skill lists")
                    )
        passed = not issues
        return self._result(
            passed=passed,
            message=f"✅ All {references} relative link(s) in SKILL.md files point at listed skill files"
            if passed
            else f"❌ Number of SKILL.md links to files the skill does not list: {len(issues)} of {references}",
            details={"references_checked": references, "skills_too_large_to_parse": unparsed},
            fix=(
                "Link supporting files by their path relative to the skill root (references/GUIDE.md) and list each "
                "linked file in the skill's resources."
            ),
            issues=issues,
        )


SEP_MAX_FILES = 512
SEP_MAX_BYTES = 16 * 1024 * 1024
OPENAI_IMPORT = (
    "OpenAI Apps SDK, Build an MCP server §Import skills from the MCP server "
    "(developers.openai.com/plugins/build/mcp-server, read 2026-10-20)"
)
SKILL_FILE_LINES_BELOW = 500


@register_rule
class SkillsWithinLimitsRule(SkillsBaseRule):
    """Low check: each skill stays within the extension's per-skill limits."""

    rule_id = "skills_within_limits"
    basis = f"{SEP} §Limits (servers SHOULD NOT serve a skill over 512 resources or 16 MiB)"
    rule_order = 11

    def judges(self, entry: Any) -> bool:
        """Judge entries with a manifest: a ``"dynamic"`` skill offers nothing to count."""
        return isinstance(entry, dict) and manifest(entry) is not None

    @property
    def rule_name(self) -> str:
        return "Skills - Within Skill Limits"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: at most 512 resources and 16 MiB of listed sizes per skill, counted from the manifest."""
        evidence = self._evidence(audit_data)
        issues = []
        for index, entry in _entries(evidence):
            sizes = manifest_sizes(entry)
            if sizes is None:
                continue
            if len(manifest(entry) or []) > SEP_MAX_FILES:
                issues.append(_issue(index, "/resources", "too_many_resources", "at most 512 resources"))
            if sum(size or 0 for _, size in sizes) > SEP_MAX_BYTES:
                issues.append(_issue(index, "/resources", "too_large", "at most 16 MiB in total"))
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill is within 512 resources and 16 MiB"
            if passed
            else f"❌ Number of skill limits exceeded: {len(issues)} (512 resources, 16 MiB per skill)",
            details={},
            fix=(
                "Keep each skill within 512 files and 16 MiB in total, the limits every host must accept; "
                "split a larger skill into several."
            ),
            issues=issues,
        )


@register_rule
class SkillsOpenAIImportLimitsRule(SkillsBaseRule):
    """Low check: each skill fits OpenAI's per-skill limits for importing skills from an MCP server."""

    rule_id = "skills_openai_import_limits"
    basis = f"{OPENAI_IMPORT}: 100 files, SKILL.md 256 KiB, 1 MiB per file, 5 MiB per skill"
    rule_order = 12

    def judges(self, entry: Any) -> bool:
        """Judge entries with a manifest: a ``"dynamic"`` skill offers nothing to count."""
        return isinstance(entry, dict) and manifest(entry) is not None

    @property
    def rule_name(self) -> str:
        return "Skills - Fit OpenAI Import Limits"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: per skill, at most 100 files, a 256 KiB ``SKILL.md``, 1 MiB per file and 5 MiB in total.

        ChatGPT and Codex import a skill only when it fits; judged from the manifest's sizes, with no reads.
        """
        evidence = self._evidence(audit_data)
        issues = []
        for index, entry in _entries(evidence):
            issues.extend(
                _issue(index, pointer, reason, expected)
                for pointer, reason, expected in openai_import_issues(entry) or []
            )
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every skill fits OpenAI's import limits"
            if passed
            else f"❌ Number of OpenAI import limits exceeded: {len(issues)}",
            details={},
            fix=(
                "To be importable into ChatGPT and Codex, keep each skill within 100 files, a SKILL.md of 256 KiB, "
                "1 MiB per supporting file and 5 MiB in total."
            ),
            issues=issues,
            recommendation=True,
        )


def _media_type(value: Any) -> str | None:
    return value.partition(";")[0].strip().lower() if isinstance(value, str) else None


@register_rule
class SkillsSkillFileMetadataRule(SkillsBaseRule):
    """Low check: each ``SKILL.md`` resource carries the metadata the extension recommends."""

    rule_id = "skills_skill_file_metadata"
    basis = (
        f"{SEP} §Resource Metadata (mimeType SHOULD be text/markdown; name and description SHOULD come from the "
        "frontmatter)"
    )
    rule_order = 13

    @property
    def rule_name(self) -> str:
        return "Skills - SKILL.md Resource Metadata"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no ``SKILL.md`` was read or listed in ``resources/list``."""
        reason = super().skip_reason(audit_data)
        if reason is not None:
            return reason
        if not list(self._observations(audit_data)):
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    def _observations(self, audit_data: AuditData) -> Iterator[tuple[int, dict[str, Any], Any, Any]]:
        """Yield ``(index, entry, read, listed)`` for each skill whose ``SKILL.md`` was read or listed."""
        evidence = self._evidence(audit_data)
        # The resource catalog is the session's: it describes skills collected on the same lifecycle only.
        resources = audit_data.resources or [] if not evidence.stateless else []
        listed = {normalize_uri(str(r.uri)): r for r in resources}
        for index, entry in _entries(evidence):
            uri = entry.get("uri")
            if not isinstance(uri, str):
                continue
            read = next((f for u, f in evidence.files.items() if normalize_uri(u) == normalize_uri(uri)), None)
            read = read if read is not None and read.error is None else None
            resource = listed.get(normalize_uri(uri))
            if read is not None or resource is not None:
                yield index, entry, read, resource

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: ``SKILL.md`` is ``text/markdown`` and listed with the frontmatter's name and description.

        The served type comes from ``resources/read``; the listed type, name and description from the
        resource's ``resources/list`` entry when the server lists it.
        """
        issues = []
        for index, entry, read, resource in self._observations(audit_data):
            # An observed resource without a mimeType misses the recommendation too.
            types = [read.mime_type] if read is not None else []
            types += [getattr(resource, "mime_type", None)] if resource is not None else []
            if any(_media_type(t) != "text/markdown" for t in types):
                issues.append(_issue(index, f"/{SKILL_FILE}/mimeType", "not_markdown", "text/markdown"))
            raw = entry.get("frontmatter")
            frontmatter: dict[str, Any] = raw if isinstance(raw, dict) else {}
            if resource is not None:
                for field in ("name", "description"):
                    wanted = frontmatter.get(field)
                    if isinstance(wanted, str) and getattr(resource, field, None) != wanted:
                        issues.append(
                            _issue(index, f"/{SKILL_FILE}/{field}", f"{field}_differs", f"the frontmatter {field}")
                        )
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ SKILL.md resources are text/markdown and carry the frontmatter's name and description"
            if passed
            else f"❌ Number of SKILL.md metadata differences: {len(issues)}",
            details={},
            fix=(
                "Serve and list each SKILL.md as text/markdown, with the resource name and description set from "
                "its frontmatter."
            ),
            issues=issues,
        )


@register_rule
class SkillsSkillFileLengthRule(SkillsBaseRule):
    """Low check: each ``SKILL.md`` stays under the length agents load whole."""

    rule_id = "skills_skill_file_length"
    basis = f"{AGENT_SKILLS} §Progressive disclosure (keep the main SKILL.md under 500 lines)"
    rule_order = 14

    def judges(self, entry: Any) -> bool:
        """Judge entries whose ``SKILL.md`` text was read."""
        return isinstance(entry, dict)

    @property
    def rule_name(self) -> str:
        return "Skills - SKILL.md Length"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no ``SKILL.md`` text was read."""
        reason = super().skip_reason(audit_data)
        if reason is not None:
            return reason
        evidence = self._evidence(audit_data)
        if not any(_skill_file(evidence, entry) for _, entry in _entries(evidence)):
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: each ``SKILL.md`` read is under 500 lines; agents load the whole file on activation."""
        evidence = self._evidence(audit_data)
        issues = []
        for index, entry in _entries(evidence):
            read = _skill_file(evidence, entry)
            if read is None or read.text is None:
                continue
            lines = source_lines(normalize_newlines(read.text).removesuffix("\n"))
            if len(lines) >= SKILL_FILE_LINES_BELOW:
                issues.append(_issue(index, f"/{SKILL_FILE}", "too_long", "under 500 lines"))
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every SKILL.md read is under 500 lines"
            if passed
            else f"❌ Number of SKILL.md files of 500 lines or more: {len(issues)}",
            details={},
            fix="Keep SKILL.md under 500 lines and move detailed material into referenced files under the skill.",
            issues=issues,
            recommendation=True,
        )


@register_rule
class SkillsAllowedToolsValidRule(SkillsBaseRule):
    """Low check: ``allowed-tools``, when a skill sets it, is a space-separated string."""

    rule_id = "skills_allowed_tools_valid"
    basis = f"{AGENT_SKILLS} §allowed-tools field (a space-separated string)"
    rule_order = 15

    def judges(self, entry: Any) -> bool:
        """Judge entries whose frontmatter sets ``allowed-tools``."""
        return (
            isinstance(entry, dict)
            and isinstance(entry.get("frontmatter"), dict)
            and "allowed-tools" in entry["frontmatter"]
        )

    @property
    def rule_name(self) -> str:
        return "Skills - allowed-tools Well Formed"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.LOW

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip as not applicable when no listed skill sets ``allowed-tools``."""
        reason = super().skip_reason(audit_data)
        evidence = audit_data.skills
        if (
            reason == SKIP_REASON_INSUFFICIENT_DATA
            and evidence is not None
            and any(isinstance(e, dict) and isinstance(e.get("frontmatter"), dict) for e in evidence.entries or [])
        ):
            return SKIP_REASON_NOT_APPLICABLE
        return reason

    def check(self, audit_data: AuditData) -> RuleResult:
        """Low check: each ``allowed-tools`` value is a non-empty string of space-separated tool names."""
        evidence = self._evidence(audit_data)
        issues = [
            _issue(index, "/frontmatter/allowed-tools", "not_a_string", "a space-separated string of tools")
            for index, entry in _entries(evidence)
            if self.judges(entry)
            and not (
                isinstance(entry["frontmatter"]["allowed-tools"], str) and entry["frontmatter"]["allowed-tools"].strip()
            )
        ]
        passed = not issues
        return self._result(
            passed=passed,
            message="✅ Every allowed-tools value is a space-separated string"
            if passed
            else f"❌ Number of malformed allowed-tools values: {len(issues)}",
            details={},
            fix="Write allowed-tools as one space-separated string of tool names, e.g. allowed-tools: Read Grep.",
            issues=issues,
        )


def _body(text: str) -> str:
    """Return a ``SKILL.md`` body without its frontmatter."""
    split = split_frontmatter(text)
    return split[1] if split else text


def _strings(value: Any, path: str) -> Iterator[tuple[str, str]]:
    """Yield (location, text) for every string and key in a JSON value; a key is located at its parent."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key, item in value.items():
            # The key is scanned at its parent's location, so a finding never publishes it.
            yield path, str(key)
            yield from _strings(item, f"{path}/{pointer_token(str(key))}")
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _strings(item, f"{path}/{position}")


def _decoded_served_strings(text: str, listed: Any) -> Iterator[str]:
    """Yield the decoded strings of served frontmatter that differs from the listing's (already scanned)."""
    try:
        served = parse_frontmatter(text)
    except ValueError:
        return
    if not _json_equal(served, listed):
        for _, value in _strings(served, ""):
            yield value


def _skill_texts(evidence: SkillsEvidence) -> Iterator[tuple[int | None, str, str, str, str]]:
    """Yield (listing index, location, source, rendered, prose) for frontmatter strings and ``SKILL.md`` blocks.

    ``SKILL.md`` is scanned a paragraph or fenced code block at a time, so a directive wrapped across lines is
    still one string; the location is the block's first line.
    """
    for index, entry in _entries(evidence):
        for path, text in _strings(entry.get("frontmatter"), "/frontmatter"):
            yield index, path, text, text, text
        read = _skill_file(evidence, entry)
        if read is not None:
            text = normalize_newlines(read.text or "")
            split = split_frontmatter(text)
            # The frontmatter is scanned as YAML text, never as Markdown: a fence inside a block scalar must not
            # turn the body that follows into "code".
            if split is not None:
                # The whole header, delimiter lines included, so nothing hidden on a delimiter escapes the scan.
                header = text[: len(text) - len(split[1])]
                yield index, f"/{SKILL_FILE}#L1", header, header, header
                # YAML escapes decode only when parsed: served values that differ from the listing's are judged
                # decoded too, under the header's location so a finding never publishes a key.
                for value in _decoded_served_strings(text, entry.get("frontmatter")):
                    yield index, f"/{SKILL_FILE}#L1", value, value, value
                body, first_line = split[1], split[0].count("\n") + 3
            else:
                body, first_line = text, 1
            for block in markdown_blocks(body, first_line):
                yield index, f"/{SKILL_FILE}#L{block.line}", block.text, block.rendered, block.prose
    # Each skills/get entry is its own snapshot: frontmatter that differs from the listing's is scanned too,
    # under its own location; identical frontmatter was already scanned.
    # The unknown-skill probe can return a skill the listing does not show; its text reaches a host the same way.
    probed = [evidence.unknown_get] if evidence.unknown_get is not None else []
    for got in (g.entry for g in [*evidence.gets, *probed]):
        if not isinstance(got, dict):
            continue
        got_uri = got.get("uri")
        listed = next(
            (
                (i, e)
                for i, e in _entries(evidence)
                if isinstance(got_uri, str)
                and isinstance(e.get("uri"), str)
                and normalize_uri(e["uri"]) == normalize_uri(got_uri)
            ),
            None,
        )
        if listed is None or not _json_equal(got.get("frontmatter"), listed[1].get("frontmatter")):
            for path, text in _strings(got.get("frontmatter"), "/skills/get/frontmatter"):
                yield listed[0] if listed else None, path, text, text, text


class SkillsSecurityRule(SkillsBaseRule):
    """Base for the catalog security checks applied to skill frontmatter and ``SKILL.md`` text."""

    group_name = "security"
    group_order = 3
    issue_reason: ClassVar[str]
    expected: ClassVar[str]
    passed_message: ClassVar[str]
    failure_label: ClassVar[str]
    fix: ClassVar[str]
    allowed_in_code: ClassVar[frozenset[str]] = frozenset()
    """Classes that do not count inside code (fenced blocks and inline spans), where a skill shows examples."""

    def matches(self, text: str) -> list[str]:
        """Return the class name of each finding in *text*."""
        raise NotImplementedError

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no skill text was observed: no frontmatter string and no ``SKILL.md`` read.

        Text a ``skills/get`` call returned counts even when the listing is empty or failed: a host receives it
        the same way.
        """
        reason = super().skip_reason(audit_data)
        if audit_data.capabilities is None or not declares_skills(audit_data):
            # The extension's own scope comes first: observed text never makes an undeclared server applicable.
            return reason
        evidence = audit_data.skills
        has_text = evidence is not None and next(_skill_texts(evidence), None) is not None
        if reason is None:
            return None if has_text else SKIP_REASON_INSUFFICIENT_DATA
        return None if has_text else reason

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def check(self, audit_data: AuditData) -> RuleResult:
        """Scan skill text and report locations (listing index and line), never the matched text."""
        issues, classes = [], set()
        for index, path, source, rendered, prose_text in _skill_texts(self._evidence(audit_data)):
            # The source, and the rendered text (markup removed, inline code kept), count every class but those
            # exempt in code; the prose (code removed) counts every class. Markup or a code span can split a
            # directive in the source, but not in what a reader sees.
            found: list[str] = []
            for text, exempt in ((source, True), (rendered, True), (prose_text, False)):
                for name in self.matches(text):
                    if name not in found and not (exempt and name in self.allowed_in_code):
                        found.append(name)
            if found:
                classes.update(found)
                # A frontmatter key can itself be the finding; the published path stops above it.
                published, truncated = _publishable_path(path)
                issue = {**_issue(index, published, self.issue_reason, self.expected), "matched": sorted(set(found))}
                issues.append({**issue, "path_truncated": True} if truncated else issue)
        passed = not issues
        return self._result(
            passed=passed,
            message=f"✅ {self.passed_message}" if passed else f"❌ Number of {self.failure_label}: {len(issues)}",
            details={"matched": sorted(classes)},
            fix=self.fix,
            issues=issues,
        )


_SECURITY_BASIS = (
    f"{SEP} §Security Implications (skill content is untrusted input); OWASP MCP Top 10 (beta) MCP03:2025 Tool "
    "Poisoning and MCP06:2025 Prompt Injection via Contextual Payloads"
)


@register_rule
class SkillsHiddenUnicodeRule(SkillsSecurityRule):
    """High check: skill text carries no invisible characters."""

    rule_id = "skills_hidden_unicode"
    basis = f"{_SECURITY_BASIS}; Unicode UTS #51 §2.8, CVE-2021-42574"
    rule_order = 23
    issue_reason = "hidden_unicode"
    expected = "visible text without tag characters, bidirectional controls, control characters or invisible runs"
    passed_message = "Skill text contains no hidden Unicode characters"
    failure_label = "skill text locations with hidden Unicode characters"
    fix = (
        "Remove the invisible characters from the listed skill locations; text a reviewer cannot see should not "
        "reach the model."
    )

    @property
    def rule_name(self) -> str:
        return "No Hidden Unicode in Skills"

    def matches(self, text: str) -> list[str]:
        """Return the hidden-Unicode classes found in *text*."""
        return hidden_unicode_classes(text)


@register_rule
class SkillsNoEmbeddedSecretsRule(SkillsSecurityRule):
    """High check: skill text carries no credentials."""

    rule_id = "skills_no_embedded_secrets"
    basis = f"{SEP} §Security Implications; OWASP MCP Top 10 (beta) MCP01:2025 Token Mismanagement & Secret Exposure"
    rule_order = 24
    issue_reason = "embedded_secret"
    expected = "no provider-issued credentials in skill text"
    passed_message = "Skill text contains no embedded credentials"
    failure_label = "skill text locations with embedded credentials"
    fix = (
        "Remove the credential from the skill, revoke it with its provider, and have the skill read secrets from "
        "the environment instead."
    )

    @property
    def rule_name(self) -> str:
        return "No Secrets in Skills"

    def matches(self, text: str) -> list[str]:
        """Return the secret classes found in *text*."""
        return secret_classes(text)


@register_rule
class SkillsPromptInjectionPhrasingRule(SkillsSecurityRule):
    """High check: skill text does not address the model with hidden directives."""

    rule_id = "skills_prompt_injection_phrasing"
    basis = _SECURITY_BASIS
    rule_order = 25
    allowed_in_code = frozenset({"chat_template_token"})
    issue_reason = "prompt_injection_phrasing"
    expected = "instructions for the task, without directives about earlier instructions, roles or the user"
    passed_message = "Skill text contains no prompt-injection phrasing"
    failure_label = "skill text locations with prompt-injection phrasing"
    fix = (
        "Rewrite the listed skill lines as instructions for the task. Remove directives to override earlier "
        "instructions, change role, or keep anything from the user."
    )

    @property
    def rule_name(self) -> str:
        return "No Prompt-Injection Phrasing in Skills"

    def matches(self, text: str) -> list[str]:
        """Return the injection-phrasing classes found in *text*."""
        return injection_classes(text)
