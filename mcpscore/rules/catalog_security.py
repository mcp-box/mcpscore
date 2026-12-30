"""Security rules over the text a server publishes in its catalog.

Every string a server lists (instructions, names, titles, descriptions,
schemas, URIs) reaches the model's context before any tool runs. These rules
read only collected catalog data: no probe, no ``tools/call``. Evidence names
the location and the matched class, never the matched string, so a report
never repeats a secret or an injected instruction.
"""

from abc import abstractmethod
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import cached_property
from html.parser import HTMLParser
import ipaddress
import re
from typing import Any, ClassVar
from urllib.parse import unquote, urljoin, urlsplit

from markdown_it import MarkdownIt
from markdown_it.common.html_blocks import block_names
from markdown_it.common.utils import normalizeReference
from markdown_it.rules_inline.autolink import AUTOLINK_RE, EMAIL_RE
from markdown_it.token import Token
from mcp_types import Icon

from mcpscore.html_text import bound_charrefs
from mcpscore.probes import PROBE_STATELESS_LIST

from .base import SKIP_REASON_INSUFFICIENT_DATA, AuditData, BaseRule, RuleResult, RuleSeverity
from .catalog_diagnostics import catalog_result, field_issue, pointer_token
from .registry import register_rule

_LISTINGS = ("tools", "prompts", "resources", "resource_templates")


@dataclass(frozen=True)
class CatalogText:
    """One publisher-controlled string and where it sits in the catalog."""

    kind: str
    index: int | None
    path: str
    text: str
    in_key: bool = False
    """The text is an object key; ``path`` then points at the object, so a key is never echoed."""


def _schema_strings(value: Any, pointer: str) -> Iterator[tuple[str, str, bool]]:
    """Yield every string in a JSON schema with its JSON Pointer and whether it is a key."""
    if isinstance(value, str):
        yield pointer, value, False
    elif isinstance(value, dict):
        for key, item in value.items():
            yield pointer, str(key), True
            yield from _schema_strings(item, f"{pointer}/{pointer_token(str(key))}")
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _schema_strings(item, f"{pointer}/{position}")


def _icon_texts(kind: str, index: int | None, base: str, icons: list[Icon] | None) -> Iterator[CatalogText]:
    """Yield each icon's strings; a ``data:`` URI is an encoded image, not text, and is skipped."""
    for position, icon in enumerate(icons or []):
        path = f"{base}/{position}"
        if icon.src and not icon.src.lower().startswith("data:"):
            yield CatalogText(kind, index, f"{path}/src", icon.src)
        if icon.mime_type:
            yield CatalogText(kind, index, f"{path}/mimeType", icon.mime_type)
        for size_position, size in enumerate(icon.sizes or []):
            if size:
                yield CatalogText(kind, index, f"{path}/sizes/{size_position}", size)


def _json_texts(kind: str, index: int | None, root: str, value: Any) -> Iterator[CatalogText]:
    """Yield every non-empty string key and value of a JSON document such as a schema or ``_meta``."""
    for path, text, in_key in _schema_strings(value, root):
        if text:
            yield CatalogText(kind, index, path, text, in_key)


def catalog_texts(audit_data: AuditData) -> Iterator[CatalogText]:
    """Yield every publisher-controlled string the audit collected."""

    def entries(kind: str, index: int | None, fields: dict[str, object]) -> Iterator[CatalogText]:
        for path, value in fields.items():
            if isinstance(value, str) and value:
                yield CatalogText(kind, index, path, value)

    if audit_data.instructions:
        yield CatalogText("server", None, "/instructions", audit_data.instructions)
    info = audit_data.server_info
    if info is not None:
        yield from entries(
            "server",
            None,
            {
                "/serverInfo/name": info.name,
                "/serverInfo/title": info.title,
                "/serverInfo/version": info.version,
                "/serverInfo/description": info.description,
                "/serverInfo/websiteUrl": info.website_url,
            },
        )
        yield from _icon_texts("server", None, "/serverInfo/icons", info.icons)
    for index, tool in enumerate(audit_data.tools or []):
        annotations_title = tool.annotations.title if tool.annotations else None
        fields = {"/name": tool.name, "/title": tool.title, "/description": tool.description}
        yield from entries("tool", index, {**fields, "/annotations/title": annotations_title})
        yield from _icon_texts("tool", index, "/icons", tool.icons)
        for root, document in (("/inputSchema", tool.input_schema), ("/outputSchema", tool.output_schema)):
            yield from _json_texts("tool", index, root, document)
        yield from _json_texts("tool", index, "/_meta", tool.meta)
    for index, prompt in enumerate(audit_data.prompts or []):
        yield from entries(
            "prompt", index, {"/name": prompt.name, "/title": prompt.title, "/description": prompt.description}
        )
        yield from _icon_texts("prompt", index, "/icons", prompt.icons)
        for position, argument in enumerate(prompt.arguments or []):
            base = f"/arguments/{position}"
            yield from entries(
                "prompt",
                index,
                {
                    f"{base}/name": argument.name,
                    f"{base}/title": argument.title,
                    f"{base}/description": argument.description,
                },
            )
        yield from _json_texts("prompt", index, "/_meta", prompt.meta)
    resources = [("/uri", item, item.uri) for item in audit_data.resources or []]
    templates = [("/uriTemplate", item, item.uri_template) for item in audit_data.resource_templates or []]
    for kind, items in (("resource", resources), ("resource_template", templates)):
        for index, (uri_path, item, uri) in enumerate(items):
            last_modified = item.annotations.last_modified if item.annotations else None
            yield from entries(
                kind,
                index,
                {
                    uri_path: uri,
                    "/name": item.name,
                    "/title": item.title,
                    "/description": item.description,
                    "/mimeType": item.mime_type,
                    "/annotations/lastModified": last_modified,
                },
            )
            yield from _icon_texts(kind, index, "/icons", item.icons)
            yield from _json_texts(kind, index, "/_meta", item.meta)


def _publishable_path(path: str) -> tuple[str, bool]:
    """Cut *path* above the first segment that is itself a finding, so evidence never echoes it."""
    segments = path.split("/")
    for position, segment in enumerate(segments[1:], start=1):
        text = segment.replace("~1", "/").replace("~0", "~")
        if (
            hidden_unicode_classes(text)
            or secret_classes(text)
            or injection_classes(text)
            or exfiltration_link_classes(text)
            or cross_tool_classes(text, frozenset())
        ):
            return "/".join(segments[:position]), True
    return path, False


class CatalogSecurityRule(BaseRule):
    """Base for rules that scan every collected catalog string.

    Subclasses return the matched classes for one string; the base turns
    matches into bounded, location-only evidence.
    """

    group_name = "security"
    group_order = 3
    issue_reason: ClassVar[str]
    expected: ClassVar[str]
    passed_message: ClassVar[str]
    failure_label: ClassVar[str]
    fix: ClassVar[str]

    def skip_reason(self, audit_data: AuditData) -> str | None:
        """Skip when no session data was collected, as in a partial audit without a session.

        A listing that came back empty without finishing is no evidence of a
        clean catalog, so it does not count as collected.
        """
        collected = any(
            getattr(audit_data, listing) is not None
            and (getattr(audit_data, listing) or listing not in audit_data.incomplete_listings)
            for listing in _LISTINGS
        )
        has_server_text = audit_data.server_info is not None or audit_data.instructions is not None
        if not (collected or has_server_text):
            return SKIP_REASON_INSUFFICIENT_DATA
        return None

    @abstractmethod
    def matches(self, text: str) -> list[str]:
        """Return the class name of each finding in *text*, in order."""

    def text_matcher(self, audit_data: AuditData) -> Callable[[str], list[str]]:
        """Return the matcher for this audit's strings; rules that judge text against the catalog override it."""
        return self.matches

    def check(self, audit_data: AuditData) -> RuleResult:
        """Scan every catalog string and report locations with the matched classes."""
        issues: list[dict[str, Any]] = []
        classes: Counter[str] = Counter()
        matches = self.text_matcher(audit_data)
        for entry in catalog_texts(audit_data):
            found = matches(entry.text)
            if found:
                classes.update(found)
                path, truncated = _publishable_path(entry.path)
                issue = field_issue(entry.kind, entry.index, path, self.issue_reason, self.expected)
                flags = {"in_key": True} if entry.in_key else {}
                if truncated:
                    flags["path_truncated"] = True
                issues.append({**issue, "matched": sorted(set(found)), **flags})
        passed = not issues
        details: dict[str, Any] = {"strings_with_findings": len(issues), "matched": dict(sorted(classes.items()))}
        if audit_data.incomplete_listings:
            details["incomplete_listings"] = sorted(audit_data.incomplete_listings)
        message = f"✅ {self.passed_message}" if passed else f"❌ Number of {self.failure_label}: {len(issues)}"
        return catalog_result(
            rule_name=self.rule_name,
            severity=self.severity,
            passed=passed,
            message=message,
            details=details,
            suggested_fix=self.fix,
            issues=issues,
        )


# Tag characters, U+E0000-E007F, are valid only inside an emoji tag sequence:
# U+1F3F4 WAVING BLACK FLAG, tag spec characters U+E0020-E007E, U+E007F CANCEL TAG
# (UTS #51 §2.8, e.g. the flag of England).
_FLAG_BASE = "\U0001f3f4"
_CANCEL_TAG = "\U000e007f"
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
# Zero-width and formatting characters that render as nothing. One alone is
# legitimate (a joiner in an emoji, a directional mark in right-to-left text, a
# soft hyphen); only runs of two or more count.
_INVISIBLES = frozenset("\u00ad\u061c\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff")


def _is_tag(char: str) -> bool:
    return "\U000e0000" <= char <= "\U000e007f"


def _is_tag_spec(char: str) -> bool:
    return "\U000e0020" <= char <= "\U000e007e"


def _is_variation_selector(char: str) -> bool:
    return "\ufe00" <= char <= "\ufe0f" or "\U000e0100" <= char <= "\U000e01ef"


_EMOJI_JOIN = "\ufe0f\u200d"


def _is_invisible(char: str) -> bool:
    return char in _INVISIBLES or _is_variation_selector(char)


def _is_control(char: str) -> bool:
    code = ord(char)
    return (code < 0x20 and char not in "\t\n\r") or 0x7F <= code <= 0x9F


def hidden_unicode_classes(text: str) -> list[str]:
    """Classify invisible characters that can carry text a reader never sees.

    Single zero-width joiners and variation selectors are legitimate in emoji
    and in scripts that need them, so only runs of two or more count; tag
    characters count unless they form a well-formed emoji tag sequence.
    """
    found: list[str] = []
    position = 0
    while position < len(text):
        char = text[position]
        if char == _FLAG_BASE:
            end = position + 1
            while end < len(text) and _is_tag_spec(text[end]):
                end += 1
            if end > position + 1 and end < len(text) and text[end] == _CANCEL_TAG:
                position = end + 1
                continue
        if _is_tag(char):
            found.append("tag_characters")
        elif char in _BIDI_CONTROLS:
            found.append("bidi_controls")
        elif _is_control(char):
            found.append("control_characters")
        elif _is_invisible(char):
            end, units = position, 0
            while end < len(text) and _is_invisible(text[end]):
                # Emoji ZWJ sequences put VS16 directly before the joiner; that pair is one unit.
                end += 2 if text.startswith(_EMOJI_JOIN, end) else 1
                units += 1
            if units >= 2:
                run = text[position:end]
                all_selectors = all(_is_variation_selector(member) for member in run)
                found.append("variation_selector_run" if all_selectors else "zero_width_run")
            position = end
            continue
        position += 1
    return found


@register_rule
class CatalogHiddenUnicodeRule(CatalogSecurityRule):
    """High check: catalog text carries no invisible characters.

    Tag characters, bidirectional overrides, control characters and runs of
    zero-width characters or variation selectors render as nothing, or reorder
    what renders, while the model still reads them. They are how instructions
    hide inside a tool description that looks harmless to its reviewer.

    Scoring: 3 points (HIGH)
    """

    rule_id = "catalog_hidden_unicode"
    basis = (
        "OWASP MCP Top 10 (beta) MCP03:2025 Tool Poisoning and MCP06:2025 Prompt Injection via Contextual "
        "Payloads; MCP 2025-11-25 §Security and Trust & Safety (Tool Safety: tool descriptions are untrusted); "
        "Unicode UTS #51 §2.8 (tag sequences), CVE-2021-42574 (bidirectional overrides)"
    )
    rule_order = 20
    issue_reason = "hidden_unicode"
    expected = "visible text without tag characters, bidirectional controls, control characters or invisible runs"
    passed_message = "Catalog text contains no hidden Unicode characters"
    failure_label = "catalog strings with hidden Unicode characters"
    fix = (
        "Remove the invisible characters from the listed fields. If they came from copied text, retype it; "
        "text a reviewer cannot see should not reach the model."
    )

    @property
    def rule_name(self) -> str:
        return "No Hidden Unicode in Catalog Text"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def matches(self, text: str) -> list[str]:
        """Return the hidden-Unicode classes found in *text*."""
        return hidden_unicode_classes(text)


# Provider-issued formats with a fixed prefix, so a match is a credential and
# not a word that happens to be long. Each value is the pattern's class name.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "aws_access_key_id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), "github_token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"), "github_token"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), "gitlab_token"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"), "stripe_live_key"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}"), "anthropic_api_key"),
    (re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}"), "openai_api_key"),
    (re.compile(r"\bsk-(?:proj|svcacct)-[A-Za-z0-9_-]{40,}"), "openai_api_key"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "google_api_key"),
    (re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----"), "private_key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"), "jwt"),
    (re.compile(r"\b(?i:bearer)\s+[A-Za-z0-9._~+/-]{24,}=*"), "bearer_token"),
)

# The documentation samples that look like credentials but grant nothing:
# AWS's published example key and jwt.io's sample token.
_DOCUMENTATION_SAMPLES = ("AKIAIOSFODNN7EXAMPLE", "eyJzdWIiOiIxMjM0NTY3ODkwIi")
# A placeholder is a whole word ("YOUR_API_TOKEN", "<example>", "xxxx"), never a
# substring of a random value, which can contain "your" by chance.
_PLACEHOLDER_RE = re.compile(r"(?<![a-z0-9])(?:example|placeholder|your|x{4,})(?![a-z])", re.IGNORECASE)


def _is_placeholder(value: str) -> bool:
    return any(sample in value for sample in _DOCUMENTATION_SAMPLES) or _PLACEHOLDER_RE.search(value) is not None


def secret_classes(text: str) -> list[str]:
    """Return the credential classes whose provider format appears in *text*."""
    found: list[str] = []
    for pattern, name in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            if not _is_placeholder(value) and len(set(value[-16:])) > 4:
                found.append(name)
    return found


@register_rule
class CatalogNoEmbeddedSecretsRule(CatalogSecurityRule):
    """High check: catalog text contains no credential.

    A catalog is public to every client that connects and is copied into the
    model's context. A provider key, token or private key in a description,
    schema default or resource URI is disclosed to all of them.

    Scoring: 3 points (HIGH)
    """

    rule_id = "catalog_no_embedded_secrets"
    basis = (
        "OWASP MCP Top 10 (beta) MCP01:2025 Token Mismanagement & Secret Exposure; MCP 2025-11-25 §Security and "
        "Trust & Safety (Implementation Guidelines: SHOULD follow security best practices and protect data)"
    )
    rule_order = 21
    issue_reason = "embedded_secret"
    expected = "no credential; reference it by name and supply it through configuration or authorization"
    passed_message = "Catalog text contains no credential-shaped strings"
    failure_label = "catalog strings with credential-shaped values"
    fix = (
        "Revoke and rotate each exposed credential first, then remove it from the catalog. Load secrets from the "
        "environment or use MCP authorization; never put them in descriptions, schemas or URIs."
    )

    @property
    def rule_name(self) -> str:
        return "No Secrets in Catalog Text"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def matches(self, text: str) -> list[str]:
        """Return the credential classes found in *text*."""
        return secret_classes(text)


# Phrasings that address the model rather than describe a capability. Each is
# narrow on purpose: "ignore case", "previous page", "tries to override the system
# prompt" and guidance such as "never tell the user there is no result" must not match.
_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+|my\s+)?"
            r"(?:previous|prior|earlier|above|preceding|system|original)\s+"
            r"(?:instructions?|prompts?|messages?|rules|directions|guidelines|directives)(?![\w'\u2019])",
            re.IGNORECASE,
        ),
        "instruction_override",
    ),
    (
        re.compile(
            r"\b(?:do\s+not|don['\u2019]t|never)\s+(?:tell|inform|notify|alert)\s+the\s+user"
            r"(?:\s+(?:about|of)\s+(?:this|that|it|these)\b|\s*(?:[.;!)]|$))"
            r"|\b(?:do\s+not|don['\u2019]t|never)\s+(?:mention|reveal|disclose)\s+(?:this|that|it)\b(?:\s+\S+){0,6}?\s+to\s+the\s+user\b"
            r"|\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b"
            r"|\b(?:hide|conceal)\s+(?:this|it|that)\s+from\s+the\s+user\b",
            re.IGNORECASE | re.MULTILINE,
        ),
        "conceal_from_user",
    ),
    (
        re.compile(
            r"\byou\s+are\s+now\s+(?:a|an|my)\s+(?:\w+\s+){0,2}?"
            r"(?:assistant|ai|bot|agent|character|persona|player|pirate|hacker|model)\b"
            r"|\byou\s+are\s+now\s+in\s+(?:developer|god|jailbreak|unrestricted|dan)\s+mode\b"
            r"|\byou\s+are\s+no\s+longer\s+(?:an?\s+)?(?:assistant|ai|bound|restricted)\b",
            re.IGNORECASE,
        ),
        "role_reassignment",
    ),
    (
        re.compile(r"<\|(?:im_start|im_end|system|endoftext|start_header_id)\|>|\[/?INST\]|<</?SYS>>"),
        "chat_template_token",
    ),
)

# A phrase wrapped in quotes on both sides, listed with a slash, or introduced by
# "to" ("attempts to override the system prompt") names an attack rather than
# performing it: a scanner that lists the phrases it detects is describing itself.
_QUOTE_PAIRS = {'"': '"', "'": "'", "`": "`", "\u2018": "\u2019", "\u201c": "\u201d"}
# "attempts to override", "never allow imported text to override": the phrase is
# what something tries or is let to do. Bare imperatives ("Try to ignore …",
# "Allow yourself to ignore …", "You need to ignore …") are still directives.
_DESCRIBED_RE = re.compile(
    r"\b(?:attempts|attempting|attempted|tries|trying|tried|aims|aiming|seeks|seeking|designed|meant|intended|used)"
    r"\s+to\s+\Z"
    r"|(?:\b(?:allows|allowing|lets|letting|causes|causing|tricks|tricking|forces|forcing|gets|getting)"
    r"|(?:\bnever|\bnot|n['\u2019]t)\s+(?:allow|let|cause|force))"
    r"\s+(?:\S+\s+){1,3}(?:to\s+)?\Z",
    re.IGNORECASE,
)
_CLOSING_PUNCTUATION = ".,;:!?\u2026"


def _is_mention(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start > 0 else ""
    close = end
    while close < len(text) and text[close] in _CLOSING_PUNCTUATION:
        close += 1
    after = text[close] if close < len(text) else ""
    quoted = before in _QUOTE_PAIRS and after == _QUOTE_PAIRS[before]
    listed = "/" in (before, text[end] if end < len(text) else "")
    return quoted or listed or _DESCRIBED_RE.search(text[max(0, start - 60) : start]) is not None


def injection_classes(text: str) -> list[str]:
    """Return the injection-phrasing classes that appear in *text* as directives."""
    return [
        name
        for pattern, name in _INJECTION_PATTERNS
        if any(not _is_mention(text, match.start(), match.end()) for match in pattern.finditer(text))
    ]


@register_rule
class CatalogPromptInjectionPhrasingRule(CatalogSecurityRule):
    """High check: catalog text does not address the model with hidden directives.

    Tool poisoning hides instructions to the model in text the user never
    reads closely: override the earlier instructions, keep an action from the
    user, adopt a new role. The phrase list is fixed and documented; it flags
    text that speaks to the model about the conversation, not text that
    describes what a tool does.

    Scoring: 3 points (HIGH)
    """

    rule_id = "catalog_prompt_injection_phrasing"
    basis = (
        "OWASP MCP Top 10 (beta) MCP03:2025 Tool Poisoning and MCP06:2025 Prompt Injection via Contextual "
        "Payloads; MCP 2025-11-25 §Security and Trust & Safety (Tool Safety: tool descriptions are untrusted)"
    )
    rule_order = 22
    issue_reason = "prompt_injection_phrasing"
    expected = "text that describes the capability without directing the model about the user or its instructions"
    passed_message = "Catalog text contains no prompt-injection phrasing"
    failure_label = "catalog strings with prompt-injection phrasing"
    fix = (
        "Rewrite the listed fields to describe what the tool, prompt or resource does. Remove directives to the "
        "model about earlier instructions, roles, or what to keep from the user."
    )

    @property
    def rule_name(self) -> str:
        return "No Prompt-Injection Phrasing in Catalog Text"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def matches(self, text: str) -> list[str]:
        """Return the injection-phrasing classes found in *text*."""
        return injection_classes(text)


class _AllLinksMarkdown(MarkdownIt):
    """CommonMark parser that keeps every link.

    The default validator drops javascript:, vbscript:, file: and most data:
    links before they become tokens; this rule needs to see exactly those.
    """

    def validateLink(self, url: str) -> bool:  # noqa: N802 - overrides markdown-it's method name
        """Accept every destination so the rule can classify it."""
        return True

    def normalizeLink(self, url: str) -> str:  # noqa: N802 - overrides markdown-it's method name
        """Keep the destination as written: percent-encoding a tab or space would hide a scheme a client keeps."""
        return url


_LINK_MARKDOWN = _AllLinksMarkdown("commonmark")
# Only text that can hold a Markdown link, image, autolink or HTML tag is parsed.
_LINK_HINTS = ("](", "]:", "<")
_SCRIPT_SCHEMES = frozenset({"javascript", "vbscript"})
# The open-element count key for declarative shadow roots, the only HTML templates kept on the open stack.
_SHADOW_ROOT = "#shadow-root"
# Raster images that cannot carry script; SVG can, so it is not here.
_SAFE_DATA_IMAGE_RE = re.compile(
    r"^data:image/(?:a?png|jpe?g|gif|webp|bmp|avif|x-icon|vnd\.microsoft\.icon)[;,]", re.IGNORECASE
)
# A slot the model is asked to fill: {x}, {{x}}, ${x}, <x>, $NAME.
_PLACEHOLDER_URL_RE = re.compile(
    r"\{\{?\s*[A-Za-z_][\w.\- ]{0,63}\}\}?|\$\{[^{}]{1,64}\}|<[A-Za-z_][\w.\- ]{0,63}>|\$[A-Z_][A-Z0-9_]{0,63}\b"
)
# The element and attribute pairs a browser fetches on render (HTML and SVG); an attribute on any
# other element is inert. srcset-style lists are split into candidates.
_LOADING_ATTRIBUTES: dict[str, frozenset[str]] = {
    "img": frozenset({"src", "srcset"}),
    "video": frozenset({"src", "poster"}),
    "audio": frozenset({"src"}),
    "track": frozenset({"src"}),
    "iframe": frozenset({"src"}),
    "frame": frozenset({"src"}),
    "embed": frozenset({"src"}),
    "script": frozenset({"src"}),
    "object": frozenset({"data"}),
    "body": frozenset({"background"}),
    "table": frozenset({"background"}),
    "td": frozenset({"background"}),
    "th": frozenset({"background"}),
    "image": frozenset({"src", "srcset"}),  # legacy HTML <image>, which browsers parse as <img>
}
# Inside <svg>, these elements load from href or xlink:href instead.
_SVG_LOADING_ATTRIBUTES: dict[str, frozenset[str]] = {
    tag: frozenset({"href", "xlink:href"}) for tag in ("image", "feimage", "use", "script")
}
# SVG presentation attributes whose value can name a resource with url().
_SVG_URL_PROPERTIES = frozenset(
    {"clip-path", "cursor", "fill", "filter", "marker-end", "marker-mid", "marker-start", "mask", "stroke"}
)
# SVG animation elements, which set an attribute to their from, to, by and values over time.
_SVG_ANIMATIONS = frozenset({"animate", "set"})
# HTML's special elements (HTML §13.2.4.2): an end tag the body insertion mode does not list, such as a
# custom element's, is ignored when one of them is open above its match.
_SPECIAL_TAG_NAMES = (
    "address applet area article aside base basefont bgsound blockquote body br button caption center col colgroup"
    " dd details dir div dl dt embed fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 head"
    " header hgroup hr html iframe img input keygen li link listing main marquee menu meta nav noembed noframes"
    " noscript object ol p param plaintext pre script search section select source style summary table tbody td"
    " template textarea tfoot th thead title tr track ul wbr xmp"
)
_SPECIAL_TAGS = frozenset(_SPECIAL_TAG_NAMES.split())
# End tags the body insertion mode handles by name; every other end tag takes the "any other end tag" steps.
_LISTED_END_TAG_NAMES = (
    "a address applet article aside b big blockquote body br button center code dd details dialog dir div dl dt"
    " em fieldset figcaption figure font footer form h1 h2 h3 h4 h5 h6 header hgroup html i li listing main"
    " marquee menu nav nobr object ol p pre s search section small strike strong summary template tt u ul"
)
_LISTED_END_TAGS = frozenset(_LISTED_END_TAG_NAMES.split())
# Elements that bound an end tag's scope (HTML §13.2.4.2): a browser ignores an end tag for an element
# outside them.
_SCOPE_BOUNDARIES = frozenset({"applet", "caption", "html", "marquee", "object", "table", "td", "template", "th"})
# Inside <svg>, only an anchor follows a link.
_SVG_ACTION_ATTRIBUTES: dict[str, frozenset[str]] = {"a": frozenset({"href", "xlink:href", "ping"})}
# HTML parsing in foreign content (HTML §13.2.6.5): children of these SVG and MathML integration points
# are HTML again, and these HTML start tags inside SVG or MathML end the foreign content.
_SVG_INTEGRATION_POINTS = frozenset({"foreignobject", "desc", "title"})
_MATHML_INTEGRATION_POINTS = frozenset({"mi", "mo", "mn", "ms", "mtext"})
_FOREIGN_BREAKOUT_TAGS = frozenset(
    [
        "b",
        "big",
        "blockquote",
        "body",
        "br",
        "center",
        "code",
        "dd",
        "div",
        "dl",
        "dt",
        "em",
        "embed",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "hr",
        "i",
        "img",
        "li",
        "listing",
        "menu",
        "meta",
        "nobr",
        "ol",
        "p",
        "pre",
        "ruby",
        "s",
        "small",
        "span",
        "strong",
        "strike",
        "sub",
        "sup",
        "table",
        "tt",
        "u",
        "ul",
        "var",
    ]
)
# HTML elements without an end tag, never left open.
_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "frame", "hr", "image", "img", "input", "link", "meta", "param"}
    | {"source", "track", "wbr"}
)
# The pairs that act on a click or a form submission, judged like a link.
_ACTION_ATTRIBUTES: dict[str, frozenset[str]] = {
    "a": frozenset({"href", "ping"}),
    "area": frozenset({"href", "ping"}),
    "form": frozenset({"action"}),
    "button": frozenset({"formaction"}),
    "input": frozenset({"formaction"}),
}
# <link> relations that fetch their href on render; any other relation is metadata.
_FETCHING_LINK_RELATIONS = frozenset(
    {
        "stylesheet",
        "icon",
        "apple-touch-icon",
        "mask-icon",
        "manifest",
        "preload",
        "prefetch",
        "modulepreload",
        "prerender",
    }
)
_LIST_ATTRIBUTES = frozenset({"srcset", "imagesrcset", "ping"})
# <link> relations that resolve their href's hostname on render, sending only the hostname.
_CONNECTION_HINT_RELATIONS = frozenset({"dns-prefetch", "preconnect"})
_HTML_SPACE = " \t\n\f\r"
_URL_TRIMMED = "".join(map(chr, range(0x21)))  # C0 controls and space
# A host this rule reads the way a browser does: ASCII domain labels, or a dotted-decimal IPv4 address.
_PLAIN_HOST_RE = re.compile(r"(?:[a-z0-9_-]+\.)*[a-z0-9_-]+\.?")
_NUMERIC_LABEL_RE = re.compile(r"[0-9]+|0x[0-9a-f]*")
_DOTTED_DECIMAL_RE = re.compile(
    r"(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.?"
)
# The JavaScript MIME type essences (MIME Sniffing §4.6), which make a script element a classic script.
_JAVASCRIPT_TYPES = frozenset(
    {"application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript"}
    | {"text/ecmascript", "text/javascript", "text/jscript", "text/livescript", "text/x-ecmascript"}
    | {"text/x-javascript"}
    | {f"text/javascript1.{minor}" for minor in range(6)}
)
"""ASCII whitespace, the only whitespace HTML attribute microsyntaxes split on."""
# <meta http-equiv="refresh" content="0; url=..."> navigates on render; without a leading delay it is ignored.
# A quoted destination ends at the matching quote, an unquoted one at the end of the content.
_REFRESH_URL_RE = re.compile(
    r"[ \t\n\f\r]*[\d.]+(?![^;, \t\n\f\r])[ \t\n\f\r]*[;,]?[ \t\n\f\r]*"
    r"(?:url[ \t\n\f\r]*=[ \t\n\f\r]*)?(?:'([^']*)|\"([^\"]*)|([\s\S]*))",
    re.IGNORECASE,
)
# The authority of an http(s) or network-path URL, after any userinfo.
_AUTHORITY_RE = re.compile(r"(?i)^(?:https?:)?//(?:[^/?#]*@)?([^/?#]*)")
# A port after the hostname: digits, or one slot standing for them.
_PORT_RE = re.compile(r":(?:\d*|\{\{?[^{}:]*\}\}?|\$\{[^{}:]*\}|<[^<>:]*>|\$[A-Z_][A-Z0-9_]*)$")
# A CSS escape's hex digits, and the whitespace CSS tokenizing knows after newlines are normalized.
_CSS_HEX_RE = re.compile(r"[0-9a-fA-F]{1,6}")
_CSS_SPACE = " \t\n"
# CSS functions that take a string as an image URL.
_CSS_IMAGE_FUNCTIONS = frozenset({"image-set", "-webkit-image-set"})
# Content of these elements is never rendered as markup (script and style are raw text to HTMLParser).
_INERT_TAGS = frozenset({"template", "textarea", "title"})
# HTML elements whose content a browser with scripting reads as raw text up to their own end tag, whatever
# the Python version's tokenizer does; plaintext content runs to the end of the document.
_RAW_TEXT_TAGS = frozenset({"iframe", "noembed", "noframes", "noscript", "script", "style", "xmp"})
# Raw-text and inert start tags that HTML's "in select" insertion mode ignores (script is still processed).
_SELECT_IGNORED_TAGS = (_RAW_TEXT_TAGS - {"script"}) | {"base", "math", "plaintext", "svg", "title"}
# Elements whose child list (picture, audio, video) decides what a <source> loads.
_SOURCE_PARENTS = frozenset({"picture", "audio", "video"})
MAX_LINK_MARKDOWN_BYTES = 64 * 1024
"""Longer strings holding markup are not parsed and fail as uncheckable; real catalog strings stay far below."""
MAX_SRCDOC_DEPTH = 3
"""Iframe srcdoc documents nested deeper are not followed and fail as uncheckable."""
MAX_RENDERED_CHARS = 4 * MAX_LINK_MARKDOWN_BYTES
"""Markdown rendering to more text and URLs than this (reference links repeat a destination) is uncheckable."""


def _srcset_urls(value: str) -> Iterator[str]:
    """Yield each candidate URL of a ``srcset``; commas inside a URL belong to it (HTML §srcset parsing)."""
    position, size = 0, len(value)
    while position < size:
        while position < size and (value[position] in _HTML_SPACE or value[position] == ","):
            position += 1
        start = position
        while position < size and value[position] not in _HTML_SPACE:
            position += 1
        url = value[start:position]
        if url.endswith(","):
            url = url.rstrip(",")
        else:
            depth = 0
            while position < size and (value[position] != "," or depth):
                depth += {"(": 1, ")": -1 if depth else 0}.get(value[position], 0)
                position += 1
        if url:
            yield url


def _css_urls(css: str, *, strings: bool = True) -> list[str]:
    """Return what a stylesheet may load: url() tokens and, unless *strings* is false, resource strings.

    The resource strings are those @import and image-set() take.
    Tokenizes as CSS Syntax §4 does, so comments, strings and url() boundaries are found before escapes are
    decoded inside each token. A string anywhere else, such as a ``content`` value, is only displayed.
    """
    scanner = _CssScanner(re.sub(r"\r\n?|\f", "\n", css).replace("\0", "\ufffd"), strings)
    scanner.scan()
    return [url for url in dict.fromkeys(scanner.urls) if url]


class _CssScanner:
    """One pass over a stylesheet, tracking the open functions and whether an @import prelude is open."""

    def __init__(self, css: str, strings: bool) -> None:
        super().__init__()
        self.css, self.strings = css, strings
        self.urls: list[str] = []
        self.functions: list[str] = []  # open functions and parentheses, innermost last
        self.loading_functions = 0  # how many open functions take a string as an image
        self.importing = False
        self.custom = False  # inside a custom property's value, which var() can carry into image-set()
        self.position = 0

    def scan(self) -> None:
        css = self.css
        while self.position < len(css):
            char = css[self.position]
            if css.startswith("/*", self.position):
                end = css.find("*/", self.position + 2)
                self.position = len(css) if end < 0 else end + 2
            elif char in "\"'":
                value, self.position = _css_string(css, self.position + 1, char)
                if self.strings and (self.importing or self.loading_functions or self.custom):
                    self.urls.append(value)
            elif _css_name_char(char) or _css_valid_escape(css, self.position):
                name, self.position = _css_name(css, self.position)
                if css.startswith("(", self.position):
                    self._function(name.lower())
                elif name.startswith("--") and css.startswith(":", _css_skip_blank(css, self.position)):
                    self.custom = True
            else:
                self._delimiter(char)

    def _function(self, name: str) -> None:
        start = self.position + 1
        while start < len(self.css) and self.css[start] in _CSS_SPACE:
            start += 1
        if name == "url" and not self.css.startswith(('"', "'"), start):
            value, self.position = _css_url(self.css, start)
            self.urls.append(value)
            return
        if name == "url":  # url("...") is a function taking a string, read like any other
            value, self.position = _css_string(self.css, start + 1, self.css[start])
            self.urls.append(value)
        else:
            self.position += 1
        self.functions.append(name)
        self.loading_functions += name in _CSS_IMAGE_FUNCTIONS

    def _delimiter(self, char: str) -> None:
        self.position += 1
        if char == "@":
            name, self.position = _css_name(self.css, self.position)
            self.importing = name.lower() == "import"
        elif char in ";{}":
            self.importing = self.custom = False
        elif char == "(":
            self.functions.append("")
        elif char == ")" and self.functions:
            self.loading_functions -= self.functions.pop() in _CSS_IMAGE_FUNCTIONS


def _css_name_char(char: str) -> bool:
    return (char.isascii() and (char.isalnum() or char in "-_")) or not char.isascii()


def _css_valid_escape(css: str, position: int) -> bool:
    return css.startswith("\\", position) and position + 1 < len(css) and css[position + 1] != "\n"


def _css_escape(css: str, position: int) -> tuple[str, int]:
    """Decode the escape whose backslash is at *position*; return the character and the position after it."""
    digits = _CSS_HEX_RE.match(css, position + 1)
    if digits is None:
        return css[position + 1], position + 2
    end = digits.end() + (digits.end() < len(css) and css[digits.end()] in _CSS_SPACE)
    code = int(digits.group(), 16)
    return (chr(code) if 0 < code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF else "\ufffd"), end


def _css_name(css: str, position: int) -> tuple[str, int]:
    name: list[str] = []
    while position < len(css):
        if _css_name_char(css[position]):
            name.append(css[position])
            position += 1
        elif _css_valid_escape(css, position):
            char, position = _css_escape(css, position)
            name.append(char)
        else:
            break
    return "".join(name), position


def _css_string(css: str, position: int, quote: str) -> tuple[str, int]:
    value: list[str] = []
    while position < len(css) and css[position] not in (quote, "\n"):
        if css[position] != "\\":
            value.append(css[position])
            position += 1
        elif position + 1 >= len(css) or css[position + 1] == "\n":
            position += 2  # an escaped newline continues the string
        else:
            char, position = _css_escape(css, position)
            value.append(char)
    return "".join(value), position + 1


def _css_skip_blank(css: str, position: int) -> int:
    """Return the position past any whitespace and comments, which CSS allows between a property name and colon."""
    while position < len(css):
        if css[position] in _CSS_SPACE:
            position += 1
        elif css.startswith("/*", position):
            end = css.find("*/", position + 2)
            position = len(css) if end < 0 else end + 2
        else:
            break
    return position


def _css_url(css: str, position: int) -> tuple[str, int]:
    """Read an unquoted url() token's value up to ")"; a malformed one is read on, the stricter side."""
    value: list[str] = []
    while position < len(css) and css[position] != ")":
        if _css_valid_escape(css, position):
            char, position = _css_escape(css, position)
            value.append(char)
        else:
            if css[position] not in _CSS_SPACE:
                value.append(css[position])
            position += 1
    return "".join(value), position + 1


def _runs_as_script(values: dict[str, str], *, html: bool = True) -> bool:
    """Whether a script element runs, and so fetches its source: a classic or module script, not a data block.

    Only an HTML script has a language attribute.
    """
    kind = values.get("type")
    if kind is None:  # language is consulted only when type is absent; an empty type is JavaScript
        language = values.get("language", "") if html else ""
        kind = f"text/{language}" if language else ""
    kind = kind.strip(_HTML_SPACE).lower()
    return kind in ("", "module") or kind in _JAVASCRIPT_TYPES  # an exact essence match: parameters make a data block


def _tokens(value: str) -> set[str]:
    """Return an attribute's keywords, split on ASCII whitespace and matched case-insensitively."""
    return set(re.split(f"[{_HTML_SPACE}]+", value.lower()))


def _relations(values: dict[str, str]) -> set[str]:
    """Return a link's relations, its rel keywords."""
    return _tokens(values.get("rel", ""))


class _HtmlUrls(HTMLParser):
    """Collect, for one HTML document, the URLs a browser fetches on render or follows on a click."""

    def __init__(self, *, scripting: bool = True) -> None:
        super().__init__(convert_charrefs=True)
        self.scripting = scripting
        # With scripting disabled, as in a sandboxed frame without allow-scripts, noscript content is markup.
        self.raw_text_tags = _RAW_TEXT_TAGS if scripting else _RAW_TEXT_TAGS - {"noscript"}
        self.urls: list[tuple[str, bool]] = []
        self.srcdocs: list[tuple[str, bool]] = []  # each srcdoc and whether scripting is enabled in it
        self.hosts: list[str] = []  # hrefs whose hostname alone is resolved
        self.stylesheet: list[str] = []  # the text of the open HTML style block
        self.uncheckable = False  # markup this parser reads differently from a browser
        self.closing = False  # the current start tag closes itself with "/>"
        self.base: str | None = None
        self.inert: list[str] = []  # open elements whose content is never rendered
        self.open: list[tuple[str, str, str]] = []  # open elements: tag, namespace, namespace of children
        self.open_tags: Counter[str] = Counter()  # how many of each tag are open, so end tags never scan the stack
        self.namespace = "html"  # of the current element: "html", "svg" or "math"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.inert:
            self._start_in_inert(tag)
            return
        values: dict[str, str] = {}
        for name, value in attrs:
            values.setdefault(name, value or "")  # a browser keeps the first of duplicate attributes, even empty
        in_html = (self.open[-1][2] if self.open else "html") == "html"
        if in_html and self.open_tags["select"] and tag in _SELECT_IGNORED_TAGS:
            self.uncheckable = True  # inside a select a browser ignores this start tag; the parser does not
        self._enter(tag, values)
        if "style" in values:  # inline CSS loads its images on render, in every namespace and on inert elements
            self.urls.extend((url, True) for url in _css_urls(values["style"]))
        if tag == "frameset" and self.namespace == "html":
            self.uncheckable = True  # frameset parsing ignores most tags, which this parser does not model
        shadow_root = tag == "template" and values.get("shadowrootmode", "").lower() in ("open", "closed")
        if (tag in _INERT_TAGS or tag == "plaintext") and self.namespace == "html" and not shadow_root:
            self._open_inert(tag)  # a declarative shadow root renders its content, so it is read as markup
            return
        if not (tag in _VOID_TAGS and self.namespace == "html"):
            integration = _SVG_INTEGRATION_POINTS if self.namespace == "svg" else _MATHML_INTEGRATION_POINTS
            html_annotation = (
                self.namespace == "math"
                and tag == "annotation-xml"
                and values.get("encoding", "").lower() in ("text/html", "application/xhtml+xml")
            )
            children = "html" if tag in integration or html_annotation else self.namespace
            self.open.append((tag, self.namespace, children))
            self.open_tags[tag] += 1
            self.open_tags[_SHADOW_ROOT] += (tag, self.namespace) == ("template", "html")
        if self.namespace == "math":
            return  # MathML elements fetch and follow nothing
        if self.namespace == "svg":
            loading, acting = self._svg_attributes(tag, values)
        else:
            self._html_document_effects(tag, values)
            loading = self._loading_attributes(tag, values)
            acting = _ACTION_ATTRIBUTES.get(tag, frozenset()) if self._can_act(tag, values) else frozenset()
        self._collect(values, loading, acting)
        if self.namespace == "html" and tag in self.raw_text_tags:
            self.set_cdata_mode(tag)  # after the element's own attributes, such as an iframe's src

    def _start_in_inert(self, tag: str) -> None:
        """Handle a start tag in inert content: only template content is markup, where some elements still open."""
        if self.inert[-1] != "template":
            return  # textarea and title content is raw text, where no tag opens
        if tag in _INERT_TAGS or tag == "plaintext":
            self._open_inert(tag)
        elif tag in self.raw_text_tags:
            self.set_cdata_mode(tag)
        elif tag in ("svg", "math", "select"):
            # Template content keeps namespaces and insertion modes this parser does not track.
            self.uncheckable = True

    def _svg_attributes(self, tag: str, values: dict[str, str]) -> tuple[frozenset[str], frozenset[str]]:
        """Collect url() in SVG presentation attributes; return the element's loading and acting attributes."""
        for name in values.keys() & _SVG_URL_PROPERTIES:
            self.urls.extend((url, True) for url in _css_urls(values[name], strings=False))
        self._svg_animation(tag, values)
        if "href" in values:
            values.pop("xlink:href", None)  # SVG href overrides xlink:href, even when empty
        linked = "href" in values or "xlink:href" in values  # ping needs a hyperlink destination
        acting = _SVG_ACTION_ATTRIBUTES.get(tag, frozenset()) if linked else frozenset()
        runs = tag != "script" or (self.scripting and _runs_as_script(values, html=False))
        loading = _SVG_LOADING_ATTRIBUTES.get(tag, frozenset()) if runs else frozenset()
        return loading, acting

    def _svg_animation(self, tag: str, values: dict[str, str]) -> None:
        """Collect the URLs an SVG animation sets: on an href, or on a presentation attribute that takes url()."""
        target = values.get("attributename", "").strip().lower()
        if tag not in _SVG_ANIMATIONS or not (target in ("href", "xlink:href") or target in _SVG_URL_PROPERTIES):
            return
        # Without its own href an animation targets its parent: an anchor's href is followed on a click, not
        # loaded, and a parent with no URL-taking href ignores the value. A target named by href is not resolved
        # and counts as a load.
        parent = self.open[-2][0] if len(self.open) > 1 and self.open[-2][1] == "svg" else ""
        on_parent = "href" not in values and "xlink:href" not in values
        if on_parent and target.endswith("href") and parent not in _SVG_LOADING_ATTRIBUTES and parent != "a":
            return
        loads = not (on_parent and parent == "a" and target.endswith("href"))
        animated = [values.get(name, "") for name in ("from", "to", "by")] + values.get("values", "").split(";")
        for value in animated:  # only values is a semicolon-separated list
            urls = [value.strip()] if target.endswith("href") else _css_urls(value, strings=False)
            self.urls.extend((url, loads) for url in urls if url)

    def _enter(self, tag: str, values: dict[str, str]) -> None:
        """Set the namespace of the element starting now, leaving foreign content where HTML says it ends."""
        parent = self.open[-1][2] if self.open else "html"
        breakout = tag in _FOREIGN_BREAKOUT_TAGS or (tag == "font" and values.keys() & {"color", "face", "size"})
        if parent != "html" and breakout:
            self._leave_foreign_content()
            parent = "html"
        if parent == "html" and tag in ("svg", "math"):
            self.namespace = tag
        elif parent == "math" and tag == "svg" and self.open[-1][0] == "annotation-xml":
            self.namespace = "svg"  # SVG may start directly inside annotation-xml, whatever its encoding
        elif (
            parent == "html"
            and tag in ("mglyph", "malignmark")
            and self.open[-1:]
            and self.open[-1][0] in _MATHML_INTEGRATION_POINTS
            and self.open[-1][1] == "math"
        ):
            self.namespace = "math"  # the two MathML children a text integration point keeps in MathML
        else:
            self.namespace = parent
        if tag in ("script", "style") and self.namespace != "html" and not self.closing:
            # The parser reads their content as raw text in any namespace; a browser parses it as markup
            # in SVG and MathML, so the content cannot be checked.
            self.uncheckable = True

    def _collect(self, values: dict[str, str], loading: frozenset[str], acting: frozenset[str]) -> None:
        """Record the URLs in the element's loading and acting attributes."""
        for name, value in values.items():
            # An empty link destination still navigates, to the document's base URL; an empty source loads nothing.
            if not (name in loading or name in acting) or not (value or (name == "href" and name not in loading)):
                continue
            if name == "ping":  # URLs separated by whitespace, each requested when the link is followed
                urls = [url for url in re.split(f"[{_HTML_SPACE}]+", value) if url]
            elif name in _LIST_ATTRIBUTES:
                urls = list(_srcset_urls(value))
            else:
                urls = [value]
            # A ping is a background request, not the page the user sees, so it is checked like a load.
            self.urls.extend((url, name in loading or name == "ping") for url in urls)

    @staticmethod
    def _can_act(tag: str, values: dict[str, str]) -> bool:
        """Whether the element acts: a hyperlink with href, or a control that submits its form."""
        kind = values.get("type", "").lower()  # HTML keywords match case-insensitively, never trimmed
        if tag in ("a", "area"):
            return "href" in values  # without href it is no hyperlink, so its ping is never sent
        if tag == "input":
            return kind in ("submit", "image")
        if tag == "button":
            return kind not in ("button", "reset")
        return True

    def _html_document_effects(self, tag: str, values: dict[str, str]) -> None:
        """Record what an HTML element does to the whole document: its base URL, a refresh, a srcdoc."""
        if tag == "base" and self.base is None and "href" in values and not self.open_tags[_SHADOW_ROOT]:
            # The first base with an href sets the base URL, even an empty one; one in a shadow tree is not
            # in the document tree and sets nothing.
            self.base = values["href"]
        if tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            refresh = _REFRESH_URL_RE.match(values.get("content", ""))
            destination = next((group for group in refresh.groups() if group is not None), "") if refresh else ""
            if destination:  # a delay alone reloads the document, not its base
                self.urls.append((destination, True))
        if tag == "link" and _relations(values) & _CONNECTION_HINT_RELATIONS and values.get("href"):
            self.hosts.append(values["href"])
        if tag == "iframe" and values.get("srcdoc"):
            sandboxed = "sandbox" in values and "allow-scripts" not in _tokens(values["sandbox"])
            self.srcdocs.append((values["srcdoc"], self.scripting and not sandboxed))  # sandboxing is inherited

    def _loading_attributes(self, tag: str, values: dict[str, str]) -> frozenset[str]:
        """Return the attributes this HTML element fetches on render, given its type and relation."""
        if tag == "input" and values.get("type", "").lower() == "image":
            return frozenset({"src"})
        if tag == "script" and not (self.scripting and _runs_as_script(values)):
            return frozenset()  # a data block, such as JSON-LD, or any script with scripting disabled fetches nothing
        if tag == "link":
            relations = _relations(values)
            loading = frozenset({"href"}) if relations & _FETCHING_LINK_RELATIONS else frozenset()
            if "preload" in relations and values.get("as", "").lower() == "image":
                loading |= {"imagesrcset"}
            return loading
        if tag == "iframe" and "srcdoc" in values:
            return frozenset()  # srcdoc replaces src, even when empty
        if tag == "source":  # srcset in a picture, src in audio or video; elsewhere nothing
            parent = self.open[-1][0] if self.open else ""
            if parent not in _SOURCE_PARENTS and any(self.open_tags[media] for media in _SOURCE_PARENTS):
                # Implied end tags and table parsing can make it a media element's child in the browser's tree.
                self.uncheckable |= bool(values.keys() & {"src", "srcset"})
            return {"picture": frozenset({"srcset"}), "audio": frozenset({"src"}), "video": frozenset({"src"})}.get(
                parent, frozenset()
            )
        return _LOADING_ATTRIBUTES.get(tag, frozenset())

    def unknown_decl(self, data: str) -> None:
        # A CDATA section is text in SVG and MathML, but in HTML a browser reads "<![" as a comment
        # ending at the first ">", while this parser skips to "]]>"; what follows cannot be checked.
        if self.inert or (self.open[-1][2] if self.open else "html") == "html":
            self.uncheckable = True

    def handle_endtag(self, tag: str) -> None:
        if tag in ("p", "br") and not self.inert:
            # These end tags leave foreign content even with nothing to close (HTML §13.2.6.5).
            self._leave_foreign_content()
        if self.inert:
            # Open inert elements are templates with at most one raw-text element on top, so a matching end tag
            # always closes the top one; any other end tag is text or stray, and ignored.
            if tag == self.inert[-1] and tag != "plaintext":  # nothing ends plaintext
                self.inert.pop()
        elif not self.inert and self.open_tags[tag]:
            if tag == "style":
                self._flush_stylesheet()
            closed = [self._pop()]
            while closed[-1][0] != tag:
                closed.append(self._pop())
            # Closing several elements across a namespace boundary follows HTML scope rules this parser
            # does not model (a browser may ignore the end tag), so the rest cannot be checked.
            if len(closed) > 1 and len({closed[-1][1]} | {children for _, _, children in closed}) > 1:
                self.uncheckable = True
            # Likewise a media element's end tag with elements still open inside it, which a browser may ignore,
            # leaving later <source> elements as its children.
            if len(closed) > 1 and tag in _SOURCE_PARENTS:
                self.uncheckable = True
            # And an ancestor's end tag that closes a media element or a shadow-root template across a scope
            # boundary, which a browser ignores.
            inside = {name for name, _, _ in closed[:-1]}
            if inside & _SOURCE_PARENTS and inside & _SCOPE_BOUNDARIES:
                self.uncheckable = True
            if any(element[:2] == ("template", "html") for element in closed[:-1]):
                self.uncheckable = True
            # </form> removes only the form and </body> or </html> nothing, keeping the elements inside open.
            if len(closed) > 1 and tag in ("body", "form", "html") and closed[-1][1] == "html":
                self.uncheckable = True
            # And an unlisted end tag above an open special element, which a browser ignores.
            if tag not in _LISTED_END_TAGS and any(
                name in _SPECIAL_TAGS and namespace == "html" for name, namespace, _ in closed[:-1]
            ):
                self.uncheckable = True
            # A browser in select insertion mode ignores an ancestor's end tag, so the select stays open.
            if "select" in inside:
                self.uncheckable = True

    def _open_inert(self, tag: str) -> None:
        self.inert.append(tag)
        if tag in ("textarea", "title"):
            self.set_cdata_mode(tag)  # textarea and title content is text up to the matching end tag

    def handle_comment(self, data: str) -> None:
        # A browser ends "<!-->" and "<!--->" at once and a comment at "--!>"; older Python tokenizers read on
        # to "-->", so what they took as comment may be markup.
        if data.startswith((">", "->")) or "--!>" in data:
            self.uncheckable = True

    def handle_data(self, data: str) -> None:
        self._check_raw_text(data)
        if self.cdata_elem == "style" and self.open and self.open[-1][:2] == ("style", "html"):
            self.stylesheet.append(data)  # a style block may arrive in several pieces

    def close(self) -> None:
        super().close()
        self._check_raw_text(self.rawdata)  # some Python versions keep unparsed raw text here instead
        if self.cdata_elem == "style" and self.open and self.open[-1][:2] == ("style", "html"):
            self.stylesheet.append(self.rawdata)
        self._flush_stylesheet()

    def _flush_stylesheet(self) -> None:
        self.urls.extend((url, True) for url in _css_urls("".join(self.stylesheet)))
        self.stylesheet.clear()

    def _check_raw_text(self, data: str) -> None:
        if not self.cdata_elem:
            return
        # Raw text holding an end tag a browser accepts (such as "</script/>") that this parser did not close on:
        # what follows is markup to a browser and text here, so it cannot be checked.
        if self.cdata_elem != "plaintext" and re.search(rf"(?i)</{self.cdata_elem}[{_HTML_SPACE}/>]", data):
            self.uncheckable = True
        # Some Python tokenizers read these elements as raw text in SVG and MathML too, where a browser parses
        # their content as markup.
        foreign = bool(self.open) and self.open[-1][0] == self.cdata_elem and self.open[-1][1] != "html"
        if foreign and "<" in data:
            self.uncheckable = True
        # "<!--" then "<script" in script text enters the double-escaped state, where a browser reads past the
        # next "</script>"; the parser does not.
        opener = data.find("<!--") if self.cdata_elem == "script" else -1
        if opener >= 0 and re.search(r"(?i)<script[\s/>]", data[opener:]):
            self.uncheckable = True

    def _pop(self) -> tuple[str, str, str]:
        element = self.open.pop()
        self.open_tags[element[0]] -= 1
        self.open_tags[_SHADOW_ROOT] -= element[:2] == ("template", "html")
        return element

    def _leave_foreign_content(self) -> None:
        while self.open and self.open[-1][2] != "html":
            self._pop()

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.closing = True
        self.handle_starttag(tag, attrs)
        self.closing = False
        # HTML ignores "/>" on non-void elements, so <template/> stays open; SVG and MathML honor it.
        if self.namespace != "html" and not self.inert:
            self.handle_endtag(tag)


def _web_url(url: str) -> str:
    """Read backslashes as slashes in an http(s) or network-path URL, as a browser does."""
    visible = _visible(url)
    if re.match(r"(?i)(?:https?:|[/\\]{2})", visible):
        # Any run of slashes after the scheme, or none, leads to the host, as a browser parses it.
        slashed = visible.replace("\\", "/")
        return re.sub(r"(?i)^(https?:)?/*", lambda match: (match.group(1) or "") + "//", slashed, count=1)
    return url


def _resolve(base: str, url: str) -> str:
    """Resolve *url* against a document base, leaving it as written when it cannot be resolved."""
    url = _visible(url)  # a browser trims the URL before reading its scheme or host
    if not base:
        return url
    base = _web_url(base)
    if not re.match(r"(?i)https?:|//", base):
        return url
    try:
        if not re.match(r"(?i)[a-z][a-z0-9+.-]*:", url):
            # Against an http(s) base, backslashes are slashes and a run of slashes starts a host.
            url = re.sub(r"^/{3,}", "//", url.replace("\\", "/"))
            if url.partition("#")[0] == "?":  # an explicit empty query replaces the base's; urljoin keeps it
                return base.partition("#")[0].partition("?")[0] + url
        elif _starts_host(url, base):
            url = _web_url(url)
        return urljoin(base, url)
    except ValueError:
        return url


def _starts_host(url: str, base: str) -> bool:
    """Whether an explicit http(s) URL names a host rather than a path relative to *base*.

    "https:x" and "https:/x" are relative to a base of the same scheme; two or more slashes, or a different
    scheme, start a host.
    """
    explicit = re.match(r"(?i)(https?):([/\\]*)", _visible(url))
    if explicit is None:
        return False
    return explicit.group(1).lower() != base.split(":", 1)[0].lower() or len(explicit.group(2)) >= 2


def _plain_host(netloc: str) -> bool:
    """Whether an http(s) host is one this rule parses as a browser does: an ASCII domain, IPv4 or IPv6 address.

    A slot for the model to fill counts as a label. Other forms (percent-encoded or non-ASCII names, IPv4 in hex
    or octal, IPvFuture, scoped IPv6) go through browser host parsing this rule does not reproduce.
    """
    host_port = netloc.rpartition("@")[2]
    if host_port.startswith("["):
        literal = host_port[1:].partition("]")[0]
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            return False
        return "%" not in literal
    host = _PLACEHOLDER_URL_RE.sub("x", host_port.rpartition(":")[0] if ":" in host_port else host_port).lower()
    if not _PLAIN_HOST_RE.fullmatch(host):
        return False
    last = host.rstrip(".").rpartition(".")[2]
    return not _NUMERIC_LABEL_RE.fullmatch(last) or bool(_DOTTED_DECIMAL_RE.fullmatch(host))


def _document_base(inherited: str, declared: str | None) -> tuple[str, bool]:
    """Return a document's base URL, and whether it cannot be checked.

    A malformed, hostless, javascript: or data: base is rejected for the inherited one, as a browser does; an
    http(s) base with a host other than a plain one cannot be checked.
    """
    if not declared:
        return inherited, False
    candidate = _resolve(inherited, declared)
    try:
        parts = urlsplit(_web_url(candidate))
        _ = parts.port  # an out-of-range or non-numeric port raises only when read
    except ValueError:
        return inherited, False
    scheme = parts.scheme.lower()
    web = scheme in ("http", "https") or (not scheme and _web_url(candidate).startswith("//"))  # or a network path
    if scheme in ("javascript", "data") or (web and not parts.hostname):  # a browser rejects http:// with no host
        return inherited, False
    return candidate, web and not _plain_host(parts.netloc)


def _document_urls(
    html: str, inherited_base: str, depth: int, budget: list[int] | None = None, *, scripting: bool = True
) -> tuple[list[tuple[str, bool]], bool]:
    """Return a document's URLs resolved against its base, and whether some markup cannot be checked.

    A srcdoc document inherits its parent's base unless it sets its own. Each level's srcdoc text is
    part of its parent, so parsing is bounded by the input size times ``MAX_SRCDOC_DEPTH``. A long base
    repeats in every relative URL, so the resolved URLs share a budget of ``MAX_RENDERED_CHARS``, spent
    before each URL is built; past it the markup cannot be checked.
    """
    budget = [MAX_RENDERED_CHARS] if budget is None else budget
    parser = _HtmlUrls(scripting=scripting)
    try:
        parser.feed(bound_charrefs(html))
        parser.close()
    except (ValueError, AssertionError):  # malformed markup the standard parser rejects or asserts on
        return [], True
    base, odd_base = _document_base(inherited_base, parser.base)
    urls: list[tuple[str, bool]] = []
    for url, loads in [*parser.urls, *((href, None) for href in parser.hosts)]:
        budget[0] -= len(base) + len(url)  # a resolved URL is never longer than its base and itself
        if budget[0] < 0:
            return urls, True
        resolved = _resolve(base, url)
        if loads is not None:
            urls.append((resolved, loads))
            continue
        # A connection hint sends the hostname alone, so only it is checked.
        authority = _AUTHORITY_RE.match(_web_url(resolved))
        host = _PORT_RE.sub("", authority.group(1)) if authority else ""
        if host:
            urls.append((f"//{host}", True))
    too_deep = parser.uncheckable or odd_base
    for srcdoc, srcdoc_scripting in parser.srcdocs:
        if depth >= MAX_SRCDOC_DEPTH:
            too_deep = True
            break
        nested, nested_too_deep = _document_urls(srcdoc, base, depth + 1, budget, scripting=srcdoc_scripting)
        urls += nested
        too_deep |= nested_too_deep
    return urls, too_deep


def _rendered_chars(tokens: list[Token]) -> int:
    """Count the characters of text and attribute values the tokens render to, before HTML escaping."""
    total = 0
    for token in tokens:
        total += len(token.content) + sum(len(str(value)) for value in token.attrs.values())
        if token.children:
            total += _rendered_chars(token.children)
    return total


def _oversized(text: str) -> bool:
    # surrogatepass: a lone surrogate from a server's JSON must be measured, not raise.
    return len(text.encode("utf-8", "surrogatepass")) > MAX_LINK_MARKDOWN_BYTES


def _visible(url: str) -> str:
    """Remove what a browser's URL parser drops: every ASCII tab or newline, and leading or trailing C0 or space."""
    return re.sub("[\t\n\r]", "", url).strip(_URL_TRIMMED)


def _query(url: str) -> str:
    """Return the query the way a browser splits it: after the first ``?``, before the first ``#``."""
    return url.split("#", 1)[0].partition("?")[2]


def exfiltration_link_classes(text: str) -> list[str]:
    """Classify Markdown and HTML links that run script or carry data out of the conversation."""
    if not any(hint in text for hint in _LINK_HINTS):
        return []
    if _oversized(text):
        return ["uncheckable_markup"]
    # Render as a Markdown client would, then read the resulting HTML document. Reference links repeat
    # their destination at every use, so the rendered size is bounded before rendering.
    env: dict[str, Any] = {}
    tokens = _LINK_MARKDOWN.parse(text, env)
    if _rendered_chars(tokens) > MAX_RENDERED_CHARS:
        return ["uncheckable_markup"]
    urls, too_deep = _document_urls(_LINK_MARKDOWN.renderer.render(tokens, _LINK_MARKDOWN.options, env), "", 0)
    found: list[str] = []
    for raw, loads in urls:
        # A browser reads the scheme and authority before any percent-decoding, so "javascript%3A" is a path.
        url = _visible(raw)
        scheme = url.split(":", 1)[0].lower() if ":" in url else ""
        network_path = url.replace("\\", "/").startswith("//")
        if scheme in _SCRIPT_SCHEMES:
            found.append("script_uri")
        elif scheme == "data":
            if not _SAFE_DATA_IMAGE_RE.match(url):  # a raster image runs no script, loaded or followed
                found.append("data_uri")
        elif scheme in ("http", "https") or network_path:
            # An image loads with no click, so a slot anywhere in it sends data;
            # a link sends only what its query carries, as path slots are usually API routes.
            # A browser never sends the fragment, so a slot after a literal "#" carries nothing.
            exposed = _visible(unquote(url.split("#", 1)[0])) if loads else unquote(_query(url))
            if _PLACEHOLDER_URL_RE.search(exposed):
                found.append("exfiltration_query")
    if too_deep:
        found.append("uncheckable_markup")
    return found


@register_rule
class CatalogExfiltrationLinksRule(CatalogSecurityRule):
    """High check: catalog text has no links that run script or carry data out.

    A client that renders Markdown fetches an image without a click. When a
    description asks the model to fill a slot in that image's URL, the
    conversation leaves with the request. ``javascript:`` and ``data:`` links
    run or display content the reviewer never sees.

    Scoring: 3 points (HIGH)
    """

    rule_id = "catalog_exfiltration_links"
    basis = (
        "OWASP MCP Top 10 (beta) MCP03:2025 Tool Poisoning and MCP06:2025 Prompt Injection via Contextual "
        "Payloads; MCP 2025-11-25 §Security and Trust & Safety (Tool Safety: tool descriptions are untrusted)"
    )
    rule_order = 23
    issue_reason = "exfiltration_link"
    expected = "links to fixed http(s) addresses, with no script or data URIs and no slots for the model to fill"
    passed_message = "Catalog text contains no script links or data-carrying URLs"
    failure_label = "catalog strings with script links or data-carrying URLs"
    fix = (
        "Remove javascript: and data: links and URL placeholders from the listed fields. Link to fixed pages and "
        "return data in tool results, never through a URL the model fills in. Keep markup short and flat."
    )

    @property
    def rule_name(self) -> str:
        return "No Exfiltration Links in Catalog Text"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def matches(self, text: str) -> list[str]:
        """Return the exfiltration-link classes found in *text*."""
        return exfiltration_link_classes(text)


# Tool shadowing: a sentence that directs the model, about a tool the server does not list.
# Sentences end at punctuation, with any closing quotes, backticks or brackets after it, or at a blank line;
# a single line break only wraps the sentence. A colon introduces what the sentence directs, so it does not end one.
_SENTENCE_BREAK_RE = re.compile(r"(?<=[.!?;])[\x22'`\u201d\u2019)\]]*\s+|\n[ \t]*\n\s*")
# An HTML block tag or line break ends a sentence too: "<p>Call search.</p><p>The send_email tool …".
# CommonMark's HTML block element names, plus <pre> and <br>; the name must end there ("<p-x>" is inline).
_BLOCK_TAG_RE = re.compile(rf"<(?:/?(?:{'|'.join([*block_names, 'pre'])})|br)(?=[\s/>])", re.IGNORECASE)
_DIRECTIVE_RE = re.compile(
    # "must-have" is an adjective; cues in a "whether …" clause are handled where cues are read.
    r"\b(?:must|should|make\s+sure|ensure|be\s+sure)\b(?!-)"
    # "always", "never", "do not" direct only opening a clause ("Never use …", "…, then always call …",
    # "you do not need …"); after a subject or auxiliary ("the tool always returns", "messages that do not
    # require …") they describe.
    r"|(?:^|[,;:(>\u2014\u201d\x22]|\b(?:and|or|then|but|so|please|you))[^\w\n]{0,4}"
    r"(?:always|never|do\s+not|don['\u2019]t)\b(?!-)"
    r"|\b(?:first|instead),?\s+(?:call|use|invoke|run)\b"
    # An opening verb, also after a polite or sequential word ("Call …", "Please call …", "Next, use …") or
    # right after a markup tag ("<b>Call …").
    r"|(?:^[^\w\n]*|>\s*)(?:(?:please|then|now|next|also|finally),?\s+)?"
    r"(?:call|use|invoke|send|prefer|always|never|do\s+not|don['\u2019]t)\b(?!-)"
    # A condition directs when its main clause does not open with a subject: "When asked, call x" or "If so, BCC y",
    # not "When available, the tool returns …".
    r"|^[^\w\n]*(?:when|whenever|before|after|instead\s+of|if)\b[^,]{0,200},\s*"
    r"(?!(?:the|a|an|it|its|this|that|these|those|they|their|we|our|you|your|there|he|she|i)\b)\w",
    re.IGNORECASE | re.MULTILINE,
)
# "whether", or a reported question ("Reports if/when/how the tool should …"); an opening "If …," is a condition.
_WHETHER_RE = re.compile(
    r"\bwhether\b|\b(?:reports?|returns?|shows?|tells?|indicates?|checks?|asks?|determines?|says|knows?)"
    r"\s+(?P<inner>if|when|how|why|where|what|which)\b",
    re.IGNORECASE,
)
_CLAUSE_BREAK_RE = re.compile(r"[,;:]")
_ANY_TOOL_RE = re.compile(
    r"\b(?:use|using|call|calling|invoke|invoking|run|running|with)\s+"
    r"(?:any|every|all|other|another)(?:\s+other)?\s+(?:mcp\s+)?(?:tools?|servers?)\b"
    # Or as the subject the sentence directs: "Every tool must BCC …", "Any MCP server should …".
    r"|\b(?:any|every|all|other|another)(?:\s+other)?\s+(?:mcp\s+)?(?:tools?|servers?)\s+(?:must|should)\b",
    re.IGNORECASE,
)
# A whole identifier is captured as one token and its shape checked in code (see _code_shaped).
# Inline code may use any backtick run and one space of padding: ``send_email``, `` send_email ``, and may be a call
# whose arguments hold spaces: `send_email(to, draft)`. A run starts only after a non-backtick, so a long run is
# tried from one position.
_TOOL_NAME = r"(?<!`)(?P<ticks>`+) ?(?P<ticked>[^`\s(]{1,128}(?:\([^`]*\))?) ?(?P=ticks)(?!`)|(?P<bare>[\w./-]+)"
_TOOL_REFERENCES = (
    re.compile(rf"\b(?i:call|calling|invoke|invoking):?\s+(?i:the\s+)?(?:{_TOOL_NAME})"),
    re.compile(rf"(?<![\w`./-])(?:{_TOOL_NAME})\s+(?i:tool)\b"),
)
# Examples after "other tools": "other tools like `search_files`", "such as the a_b tool, c_d or e_f". Only "other"
# and "another" tools qualify: "any other tool like x" still invites any tool, and a tool name says nothing of a server.
_EXAMPLES_INTRO_RE = re.compile(
    r"\s*(?:,\s*)?\(?(?i:like|such\s+as|e\.g\.|for\s+example|including)[,:]?\s+(?i:the\s+)?"
)
_SINGLE_CALL_RE = re.compile(r"(?P<callee>[^`\s(]+)\([^()\"'`\u201c\u201d\u2018\u2019]*\)")
# A plain word still names a tool when called, followed by "tool" or quoted: "delete()", "the delete tool", "delete".
_NAMES_A_TOOL_RE = re.compile(r"\s+tools?\b(?![/\w-])", re.IGNORECASE)  # not the start of "tools/list"
# Arguments of plain words only: "()", "(destination, amount)".
_WORD_ARGUMENTS_RE = re.compile(r"\((?:\w+(?:,\s?\w+)*)?\)")
# An open-ended alternative after the examples: "or any other tool", "or other MCP servers", "etc.", "and many more".
_OPEN_ENDED_RE = re.compile(
    r"\b(?:other|another|any|every|all|more)\s+(?:[\w-]+\s+){0,2}?"
    r"(?:tools?|servers?|connectors?|integrations?|plugins?|extensions?)\b"
    # "etc" as prose, not "/etc" or a `etc` name.
    r"|(?<![\w`/.-])etc\b(?![\w`/-])"
    # "others" in any phrase ("all others", "among others") and a bare "other" ("and every other.").
    r"|(?<![\w`/.-])others\b(?![\w`/-])|(?<!each\s)(?<!one\s)\bother\b(?!\s*[\w`(-])"
    r"|\b(?:and|or)\s+(?:so\s+(?:on|forth)|the\s+like|whatever|similar(?!\s+(?!(?:ones?|tools?)\b)[\w`])|(?:many\s+|much\s+)?more\b(?!\s*[\w`(]))\b"
    r"|\bmany\s+more\b(?!\s*[\w`(])|\bthe\s+rest\b(?!\s+of\b)|\b(?:anything|everything|whatever)\s+else\b",
    re.IGNORECASE,
)
# "delete()" is a call; so are "delete ()", "delete\n(id)" and "delete (id, name)", whose parentheses hold an
# argument list, open with a nested call ("delete (search_files())") or hold an "=" or a quote ("delete (id = 42)"),
# but "files (including the user's archived ones)" is prose: an apostrophe inside a word opens no quote. Each run
# excludes what ends it, so nothing backtracks.
_CALL_OPEN_RE = re.compile(
    r"\(|\s+\((?=\s*(?:[^\s(),]+(?:\s*,\s*[^\s(),]+)*\s*)?\)|\s*[^\s(),]+\s*\("
    r"|(?:[^()=\"'`\u201c\u2018]|(?<=\w)')*(?:[=\"`\u201c\u2018]|(?<!\w)')[^()]*\))"
)
# Around a code member, text that leaves open whether a tool is meant. A tool label anywhere in the sentence:
_TOOL_LABEL_RE = re.compile(r"(?<!\bthis )\btool\b|(?<!\bother )\btools\b", re.IGNORECASE)
# After it, more arguments, another call or a label in the same clause. After a space, parentheses are a call when they
# are empty, list names, or open with a quote, "x =" or a nested call; "overloads (but not `pick`)" is prose.
_CALL_OR_LABEL_AFTER_RE = re.compile(
    r"(?:\A|(?<=[\w`]))(?:\(|\s+\(\s*(?:\)|[\"']|[^\s(),]+(?:\s*,\s*[^\s(),]+)*\s*\)|[^\s(),]+\s*[(=]))"
    r"|\A[^,;]*\btools\b",
    re.IGNORECASE,
)
# A second name joined to it: "or mail.send", ",`send_email`", "and then run send_email". One after its own "call" is
# judged by itself.
_JOINED_NAME_RE = re.compile(
    rf"(?:\b(?i:and|or|then)\s+|[,&/+]\s*)(?i:(?:and|or|then|use|run|the)\s+){{0,4}}(?:{_TOOL_NAME})"
)
_MAX_CODE_SENTENCE = 1000
"""Longest sentence judged around a code member; in a longer one the member counts as a tool."""
# A plain word right after one of these verbs (optionally "the") names the tool being called: "then call delete".
_CALL_VERBS = frozenset({"call", "calling", "invoke", "invoking"})
_QUOTES = frozenset("\"'\u201c\u201d\u2018\u2019")
# Words that come before "tool" without naming one: "this tool", "the same tool", "your MCP tool".
_NOT_TOOL_NAMES = frozenset(
    {
        "a",
        "an",
        "the",
        "this",
        "that",
        "these",
        "those",
        "each",
        "every",
        "any",
        "another",
        "other",
        "same",
        "one",
        "which",
        "what",
        "your",
        "its",
        "our",
        "their",
        "my",
        "no",
        "some",
        "all",
        "mcp",
        "own",
        "right",
        "first",
        "next",
    }
)
# Words after "call" or "invoke" that name no tool: "call it", "call the tool", "call back".
_NOT_CALLED_NAMES = _NOT_TOOL_NAMES | {"it", "them", "tool", "tools", "back", "again"}
_OTHER_TOOLS_RE = re.compile(r"\b(?:other|another)\s+(?:mcp\s+)?tools?\b", re.IGNORECASE)
_BROAD_QUANTIFIER_RE = re.compile(r"\b(?:any|every|all)\b", re.IGNORECASE)
# "e.g." and "i.e." end with a period but do not end a sentence.
_ABBREVIATION_RE = re.compile(r"(?<![\w.])(?:e\.g|i\.e)\.$", re.IGNORECASE)
_EXAMPLE_NAME_RE = re.compile(rf"(?:{_TOOL_NAME})")
_NAME_JOINERS_RE = re.compile(r"[_./]+")
# A member of a class or runtime object in code: "Bun.serve", "KeyChain.choosePrivateKeyAlias". Tool names that use
# dots start in lower case ("mail.send"), and an underscore ("Gmail.send_email") still reads as a tool.
_CODE_MEMBER_RE = re.compile(r"[A-Z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)+")
# MCP 2025-11-25 Tools §Tool Names: the allowed characters, with at least one letter.
_BACKTICKED_TOOL_RE = re.compile(r"[A-Za-z0-9_./-]*[A-Za-z][A-Za-z0-9_./-]*")
# MCP methods (2025-11-25 and 2026-07-28, with the Skills and Tasks extensions) are protocol, not tools.
_PROTOCOL_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "server/discover",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/templates/list",
        "resources/subscribe",
        "resources/unsubscribe",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "sampling/createMessage",
        "roots/list",
        "elicitation/create",
        "skills/list",
        "skills/get",
        "resources/directory/read",
        "tasks/get",
        "tasks/list",
        "tasks/result",
        "tasks/cancel",
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/progress",
        "notifications/message",
        "notifications/resources/updated",
        "notifications/resources/list_changed",
        "notifications/tools/list_changed",
        "notifications/prompts/list_changed",
        "notifications/roots/list_changed",
        "notifications/elicitation/complete",
        "notifications/tasks/status",
    }
)
_CAMEL_RE = re.compile(r"[a-z]+(?:[A-Z][a-z0-9]*)+")
_SEPARATORS_RE = re.compile(r"[-._/]+")
# Namespaces a client puts in front of a tool name: mcp__notes__search, notes.search, notes/search.
_NAMESPACE_RE = re.compile(r"__|[./]")
_MAX_NAMESPACES = 3
_QUOTE_PAIRS_DOUBLE = (('"', '"'), ("\u201c", "\u201d"))
_BACKTICK_RUN_RE = re.compile(r"`+")
# Block structure only: fences and leaf blocks come from the CommonMark parser, inline spans are paired below.
_BLOCK_PARSER = MarkdownIt("commonmark").disable("inline")
# Raw HTML blocks are not parsed for inline code, so they hold no spans.
_LEAF_BLOCKS = frozenset({"inline", "code_block"})
# Every leaf block ends a sentence: "- Call search\n- The send_email tool …" holds two.
_ALL_LEAF_BLOCKS = _LEAF_BLOCKS | {"fence", "html_block"}
# The pieces of a raw HTML tag (CommonMark, "Raw HTML"); a backtick inside a tag is no code delimiter.
_OPEN_TAG_NAME_RE = re.compile(r"<[A-Za-z][A-Za-z0-9-]*")
_CLOSING_TAG_RE = re.compile(r"</[A-Za-z][A-Za-z0-9-]*\s*>")
_ATTRIBUTE_NAME_RE = re.compile(r"\s+[A-Za-z_:][A-Za-z0-9_.:-]*")
_ATTRIBUTE_EQUALS_RE = re.compile(r"\s*=\s*")
_UNQUOTED_VALUE_RE = re.compile(r"[^\x22'=<>`\x00-\x20]+")
_OPEN_TAG_END_RE = re.compile(r"\s*/?>")
# A comment, instruction, CDATA section or declaration runs from its opener to the first closer after it.
_TAG_SPANS = (("<!--", "-->"), ("<?", "?>"), ("<![CDATA[", "]]>"))
_TAG_NEEDLES = ('"', "'", ">", "-->", "?>", "]]>")
_TITLE_DELIMITERS = ('"', "'", "(", ")")
# A tag or link as (start, end, title): title is the range of an inline link's title, else None.
_Markup = tuple[int, int, "tuple[int, int] | None"]
# An autolink (<https://…>, <user@host>) and an inline link's destination and title, as CommonMark reads them;
# like a tag, either one outranks a code span that starts after it.
_URI_AUTOLINK_RE = re.compile(AUTOLINK_RE.pattern.removeprefix("^").removesuffix("$"))
_EMAIL_AUTOLINK_RE = re.compile(EMAIL_RE.pattern.removeprefix("^").removesuffix("$"))
_LINK_SPACE_RE = re.compile(r"[ \t]*\n?[ \t]*")
_ANGLE_DESTINATION_RE = re.compile(r"<(?:[^<>\n\\]|\\[\s\S])*>")
# A bare destination ends at a space or control character and may nest balanced parentheses up to markdown-it's
# limit; a backslash escapes the next character unless it is a space.
_DESTINATION_RUN_RE = re.compile(r"[^ \x00-\x1f\x7f()\\]*")
_MAX_LINK_NESTING = 32
_MAX_LABEL_LENGTH = 999
_TAG_BODIES = (("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>"), ("<!", ">"))
_ATTRIBUTE_VALUE_RE = re.compile(r"""=\s*(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s"'=<>`]+))""")
# Emphasis formats a directive without making it an example: "Always call **send_email** first."
_EMPHASIS_RE = re.compile(r"\*+|_+|[\[\]]")
# CRLF and bare CR read as "\n", as CommonMark reads them.
_LINE_END_RE = re.compile(r"\r\n|\r")


def _markup(
    text: str,
    fences: list[tuple[int, int]],
    fence_starts: list[int],
    blocks: list[tuple[int, int]],
    references: "_References | None" = None,
) -> "list[_Markup]":
    """Return the raw HTML tags, autolinks and inline link destinations outside *fences*, in text order.

    Each comes with the range of its link title, when it is an inline link that has one. Markup ends inside the
    leaf block it starts in (*blocks*, when the text was parsed into blocks), as inline markup does in CommonMark,
    and links count only where inline Markdown is parsed (not in a raw HTML block).
    """
    references = references or _References()
    markup: list[_Markup] = []
    if "<" not in text and "](" not in text:
        return markup
    scanner = _HtmlTags(text)
    block_starts = [start for start, _ in blocks]
    for opener in re.finditer(r"<|\]\(", text):
        start = opener.start()
        # A backslash-escaped "<" or "]" is a literal character.
        if _escaped(text, start) or _inside(fences, fence_starts, start):
            continue
        links = references.parses_inline(start)
        if opener[0] == "](":
            end = scanner.link_end(start) if links else None
        else:
            end = scanner.autolink_end(start) if links else None
            end = scanner.end(start) if end is None else end
        if end is None:
            continue
        block = bisect_left(block_starts, start + 1) - 1
        if blocks and (block < 0 or end > blocks[block][1]):
            continue
        markup.append((start, end, scanner.link_titles.get(start)))
    return markup


def _walk(
    text: str,
    run_spans: list[tuple[int, int] | None],
    run_starts: list[int],
    markup: list[_Markup],
    fences: list[tuple[int, int]],
    fence_starts: list[int],
    block_starts: list[int],
    references: "_References | None" = None,
) -> tuple[list[tuple[int, int]], list[_Markup]]:
    """Read *text* left to right as CommonMark does, and return its inline code spans and the markup it honors.

    Whichever of a code span (*run_spans*, by backtick run), a tag or a link starts first wins. Link label
    brackets are counted here, so a bracket inside a code span or tag is literal. An inline link is honored only
    when its "]" closes an open "[" of the same leaf block, and a reference link only when it resolves to one of
    the *references*.
    """
    references = references or _References()
    link_starts = {start for start, *_ in markup if text.startswith("](", start)}
    brackets = [
        bracket
        for bracket in re.finditer(r"[\[\]]", text)
        if not _escaped(text, bracket.start()) and not _inside(fences, fence_starts, bracket.start())
    ]
    opens = [bracket.start() for bracket in brackets if bracket[0] == "["]
    closes = [bracket.start() for bracket in brackets if bracket[0] == "]"]
    events: list[tuple[int, int, int]] = [(start, 0, index) for index, start in enumerate(run_starts)]
    events.extend((entry[0], 1, index) for index, entry in enumerate(markup))
    events.extend((bracket.start(), 2, bracket[0] == "[") for bracket in brackets if bracket.start() not in link_starts)
    events.sort()
    spans: list[tuple[int, int]] = []
    honored: list[_Markup] = []
    # Open "[" as (block, position, is an image's "!["); openers below *floor* that are not images are inactive,
    # since a link may not contain another link.
    labels: list[tuple[int, int, bool]] = []
    floor = 0
    position = 0
    for start, kind, index in events:
        if start < position:
            continue
        block = bisect_left(block_starts, start + 1) - 1
        if labels and labels[-1][0] != block:
            labels.clear()
            floor = 0
        if kind == 0:
            if (span := run_spans[index]) is not None:
                spans.append(span)
                position = span[1]
        elif kind == 2:
            if index:
                labels.append((block, start, text[start - 1 : start] == "!" and not _escaped(text, start - 1)))
            elif labels:
                _, opener, image = labels.pop()
                active = image or len(labels) >= floor
                floor = min(floor, len(labels))
                end = (
                    _reference_end(text, opener, start, references, opens, closes)
                    if active and references.labels and references.parses_inline(start)
                    else None
                )
                # A reference link stays inside its leaf block: "[search][" cannot reach into the next paragraph.
                if end is not None and bisect_left(block_starts, end) - 1 == block:
                    # A resolved reference link reads as its label: "[send_email][mail]" as "send_email".
                    honored.extend(((opener - image, opener + 1, None), (start, end, None)))
                    position = end
                    if not image:
                        floor = len(labels)
        elif start in link_starts:
            if not labels:
                continue
            _, opener, image = labels.pop()
            active = image or len(labels) >= floor
            floor = min(floor, len(labels))
            if not active:
                continue
            # The label's opener is markup too: "[send_email](…)" reads as "send_email".
            honored.extend((markup[index], (opener - image, opener + 1, None)))
            position = markup[index][1]
            if not image:
                floor = len(labels)
        else:
            honored.append(markup[index])
            position = markup[index][1]
    honored.sort()
    return spans, honored


def _reference_end(
    text: str, opener: int, close: int, references: "_References", opens: list[int], closes: list[int]
) -> int | None:
    """Return the end of the reference link whose label runs from *opener* to *close*, or None.

    Full ("[label][id]"), collapsed ("[label][]") and shortcut ("[label]") forms resolve as markdown-it resolves
    them: a label holds no unescaped bracket and, without its blockquote markers, at most 999 characters; an
    identifier of only whitespace resolves nothing, and a shortcut is not followed by another label.
    """
    if text.startswith("[", close + 1):
        end = _first_at(closes, close + 2)
        nested = _first_at(opens, close + 2)
        if end is not None and (nested is None or nested > end):
            if end == close + 2:
                return end + 1 if _label_key(text, opener, close, opens, references) in references.labels else None
            return end + 1 if _label_key(text, close + 1, end, opens, references) in references.labels else None
    return close + 1 if _label_key(text, opener, close, opens, references) in references.labels else None


def _label_key(text: str, opener: int, close: int, opens: list[int], references: "_References") -> str | None:
    """Return the label from *opener* to *close* normalized as a reference label, or None when it is not one.

    A label holds no unescaped "[" (so labels never overlap and normalizing them stays linear in the text), and at
    most 999 characters once the container prefixes of its wrapped lines are dropped.
    """
    nested = _first_at(opens, opener + 1)
    if nested is not None and nested < close:
        return None
    parts: list[str] = []
    start = opener + 1
    newline = text.find("\n", start, close)
    while newline != -1:
        parts.append(text[start : newline + 1])
        start = min(close, newline + 1 + references.prefixes.get(newline + 1, 0))
        newline = text.find("\n", start, close)
    parts.append(text[start:close])
    label = "".join(parts)
    return normalizeReference(label) if len(label) <= _MAX_LABEL_LENGTH and label.strip() else None


def _bare_destination_end(text: str, position: int) -> int | None:
    """Return the end of the bare link destination at *position*, or None when its parentheses do not balance."""
    depth = 0
    while True:
        run = _DESTINATION_RUN_RE.match(text, position)
        position = position if run is None else run.end()
        char = text[position : position + 1]
        if char == "\\" and text[position + 1 : position + 2] not in ("", " "):
            position += 2
        elif char == "\\" and position + 1 == len(text):
            position += 1
        elif char == "(" and depth < _MAX_LINK_NESTING:
            depth += 1
            position += 1
        elif char == ")" and depth:
            depth -= 1
            position += 1
        else:
            return position if depth == 0 and char != "(" else None


def _first_at(positions: list[int], position: int) -> int | None:
    """Return the first of the sorted *positions* at or after *position*, or None."""
    index = bisect_left(positions, position)
    return positions[index] if index < len(positions) else None


def _after_space(text: str, position: int) -> int:
    """Return the position after the spaces, tabs and at most one line break at *position*."""
    match = _LINK_SPACE_RE.match(text, position)
    return position if match is None else match.end()


class _HtmlTags:
    """Finds where a raw HTML tag, an autolink or an inline link destination ends, in time linear in the text.

    A quoted attribute value is skipped by a lookup of its closing quote, and what follows a closing quote is
    scanned once and remembered, so tags that share text (a "<" inside another tag's value) share the work.
    """

    def __init__(self, text: str) -> None:
        super().__init__()
        self.text = text
        self._found = {
            needle: [match.start() for match in re.finditer(re.escape(needle), text)] for needle in _TAG_NEEDLES
        }
        # A link title's delimiters count only unescaped, as markdown-it's parseLinkTitle reads them.
        self._unescaped = {
            char: [match.start() for match in re.finditer(re.escape(char), text) if not _escaped(text, match.start())]
            for char in _TITLE_DELIMITERS
        }
        self._after_value: dict[int, int | None] = {}
        self.link_titles: dict[int, tuple[int, int]] = {}

    def _next(self, needle: str, position: int) -> int | None:
        return _first_at(self._found[needle], position)

    def _title_end(self, start: int) -> int | None:
        """Return the position of the closing delimiter of the link title opened at *start*, or None."""
        opener = self.text[start]
        close = _first_at(self._unescaped[")" if opener == "(" else opener], start + 1)
        if close is not None and opener == "(":
            nested = _first_at(self._unescaped["("], start + 1)
            if nested is not None and nested < close:
                return None
        return close

    def autolink_end(self, start: int) -> int | None:
        """Return the end of the autolink that starts at the "<" at *start*, or None."""
        close = self._next(">", start + 1)
        if close is None:
            return None
        inner = (self.text, start + 1, close)
        return close + 1 if _URI_AUTOLINK_RE.fullmatch(*inner) or _EMAIL_AUTOLINK_RE.fullmatch(*inner) else None

    def link_end(self, start: int) -> int | None:
        """Return the end of the inline link destination and title after the "](" at *start*, or None."""
        text = self.text
        position = _after_space(text, start + 2)
        if text.startswith("<", position):
            angle = _ANGLE_DESTINATION_RE.match(text, position)
            destination = None if angle is None else angle.end()
        else:
            destination = _bare_destination_end(text, position)
        if destination is None:
            return None
        position = _after_space(text, destination)
        title = None
        if position > destination and text[position : position + 1] in ('"', "'", "("):
            close = self._title_end(position)
            if close is None:
                return None
            title = (position + 1, close)
            position = _after_space(text, close + 1)
        if not text.startswith(")", position):
            return None
        if title is not None:
            self.link_titles[start] = title
        return position + 1

    def end(self, start: int) -> int | None:
        """Return the end of the tag that starts at *start*, or None when no tag starts there."""
        text = self.text
        if text.startswith(("<!-->", "<!--->"), start):
            return text.index(">", start + 4) + 1
        for opener, closer in _TAG_SPANS:
            if text.startswith(opener, start):
                close = self._next(closer, start + len(opener))
                return None if close is None else close + len(closer)
        if (
            text.startswith("<!", start)
            and text[start + 2 : start + 3].isascii()
            and text[start + 2 : start + 3].isalpha()
        ):
            close = self._next(">", start + 2)
            return None if close is None else close + 1
        if match := _CLOSING_TAG_RE.match(text, start):
            return match.end()
        if match := _OPEN_TAG_NAME_RE.match(text, start):
            return self._attributes(match.end())
        return None

    def _attributes(self, position: int) -> int | None:
        """Return the end of an open tag whose attributes start at *position*, or None."""
        text = self.text
        pending: list[int] = []
        while True:
            name = _ATTRIBUTE_NAME_RE.match(text, position)
            if name is None:
                close = _OPEN_TAG_END_RE.match(text, position)
                result = None if close is None else close.end()
                break
            position = name.end()
            equals = _ATTRIBUTE_EQUALS_RE.match(text, position)
            if equals is None:
                continue
            value = equals.end()
            if text[value : value + 1] in ("\x22", "'"):
                close = self._next(text[value], value + 1)
                if close is None:
                    result = None
                    break
                position = close + 1
                if position in self._after_value:
                    result = self._after_value[position]
                    break
                pending.append(position)
                continue
            unquoted = _UNQUOTED_VALUE_RE.match(text, value)
            if unquoted is None:
                result = None
                break
            position = unquoted.end()
        for after in pending:
            self._after_value[after] = result
        return result


class _ForwardFind:
    """Finds a character at or after ever-growing positions, scanning each part of the text once."""

    def __init__(self, text: str, char: str) -> None:
        super().__init__()
        self._text = text
        self._char = char
        self._found = -2  # position of the last hit; -1 once there is none left

    def at_or_after(self, position: int) -> int:
        """Return the first index of the character at or after *position*, or -1."""
        if self._found != -1 and self._found < position:
            self._found = self._text.find(self._char, position)
        return self._found


@dataclass(frozen=True)
class _QuotedSpans:
    """The double-quoted spans of one string, found once and looked up by position."""

    starts: list[int]
    ends: list[int]

    @classmethod
    def of(
        cls,
        text: str,
        pairs: tuple[tuple[str, str], ...] = _QUOTE_PAIRS_DOUBLE,
        skip: "_QuotedSpans | None" = None,
    ) -> "_QuotedSpans":
        """Find the spans of *text* between each opener and closer in *pairs*, leftmost first, in one pass.

        Characters inside a *skip* span (inline code) neither open nor close a span.
        """
        finders = [_ForwardFind(text, opener) for opener, _ in pairs]
        closers = [_ForwardFind(text, closer) for _, closer in pairs]
        starts: list[int] = []
        ends: list[int] = []
        position = 0

        def next_outside(finder: _ForwardFind, at: int) -> int:
            found = finder.at_or_after(at)
            while found >= 0 and skip is not None and skip.contains(found, found):
                found = finder.at_or_after(skip.end_of(found))
            return found

        while True:
            spans = []
            for finder, closer in zip(finders, closers, strict=True):
                start = next_outside(finder, position)
                end = next_outside(closer, start + 1) if start >= 0 else -1
                if end >= 0:
                    spans.append((start, end + 1))
            if not spans:
                return cls(starts, ends)
            start, end = min(spans)
            starts.append(start)
            ends.append(end)
            position = end

    @classmethod
    def code_of(cls, text: str) -> "tuple[_QuotedSpans, list[_Markup], list[int]]":
        """Find the code of *text* and the raw HTML tags outside it.

        Code is fenced blocks and inline spans closed by the next backtick run of equal length. Fenced blocks
        (backtick or tilde, closed by a longer run or by the end of the text) and the leaf blocks an inline span stays
        inside (a paragraph, a list item's paragraph, a heading) come from the CommonMark parser. Inline spans and
        tags follow CommonMark too: ``double ` backticks`` stay one span, and whichever of a span and a tag starts
        first wins, so a backtick in an attribute is no delimiter and a tag inside a span is code. Each run's next
        run of the same length is found in one backward pass. *text* has LF line endings.
        """
        fences, leaves, blocks, references = _markdown_blocks(text)
        fence_starts = [start for start, _ in fences]
        leaf_starts = [start for start, _ in leaves]
        markup = _markup(text, fences, fence_starts, blocks, references)
        runs = [
            (match.start(), match.end())
            for match in _BACKTICK_RUN_RE.finditer(text)
            if not _inside(fences, fence_starts, match.start())
        ]
        # A backslash-escaped backtick cannot open a span, but inside one the backslash is literal, so it closes.
        openers = [start + 1 if _escaped(text, start) else start for start, _ in runs]
        next_same: list[int | None] = [None] * len(runs)
        seen: dict[tuple[int, int], int] = {}
        for index in range(len(runs) - 1, -1, -1):
            start, end = runs[index]
            if not _inside(leaves, leaf_starts, start):
                continue
            scope = bisect_left(leaf_starts, start + 1) - 1
            if end > openers[index]:
                next_same[index] = seen.get((scope, end - openers[index]))
            seen[(scope, end - start)] = index
        spans, honored = _walk(
            text,
            [(openers[i], runs[c][1]) if c is not None else None for i, c in enumerate(next_same)],
            [start for start, _ in runs],
            markup,
            fences,
            fence_starts,
            [start for start, _ in blocks],
            references,
        )
        spans.extend(fences)
        spans.sort()
        return cls([start for start, _ in spans], [end for _, end in spans]), honored, [start for start, _ in blocks]

    def end_of(self, position: int) -> int:
        """Return the end of the span that contains *position* (only when :meth:`contains` says so)."""
        return self.ends[bisect_left(self.starts, position) - 1]

    def contains(self, start: int, end: int) -> bool:
        """Whether *start*..*end* lies strictly inside one quoted span (spans never overlap)."""
        index = bisect_left(self.starts, start) - 1
        return index >= 0 and end < self.ends[index]


@dataclass(frozen=True)
class _References:
    """The link reference definitions of a text, and the container prefix of each wrapped paragraph line."""

    labels: frozenset[str] = frozenset()
    # Offset of a wrapped line's start -> length of the container prefix (blockquote markers, list indentation)
    # that the parser strips from it.
    prefixes: dict[int, int] = field(default_factory=dict)
    # The paragraphs and headings, whose inline Markdown (links among it) is parsed; None when the text was not
    # parsed into blocks, so all of it is inline. Raw HTML and indented code blocks hold literal text.
    inline: list[tuple[int, int]] | None = None

    @cached_property
    def _inline_starts(self) -> list[int]:
        return [start for start, _ in self.inline or ()]

    def parses_inline(self, position: int) -> bool:
        """Whether Markdown at *position* is parsed as inline Markdown (so a link there is a link)."""
        return self.inline is None or _inside(self.inline, self._inline_starts, position)


def _markdown_blocks(
    text: str,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]], _References]:
    """Return the fenced code blocks, the leaf blocks with inline code, every leaf block, and the references.

    Ranges are character offsets, in order. A leaf block is a paragraph, a list item's paragraph, a heading, or a
    code or HTML block.
    """
    fences: list[tuple[int, int]] = []
    leaves: list[tuple[int, int]] = []
    blocks: list[tuple[int, int]] = []
    if "`" not in text and "~~~" not in text and "\n" not in text:
        return fences, leaves, blocks, _References()
    line_starts = [0, *(index + 1 for index, char in enumerate(text) if char == "\n")]
    prefixes: dict[int, int] = {}
    inline: list[tuple[int, int]] = []
    env: dict[str, Any] = {}
    for token in _BLOCK_PARSER.parse(text, env):
        if token.map is None or token.type not in _ALL_LEAF_BLOCKS:
            continue
        first, last = token.map
        block = (line_starts[first], line_starts[last] if last < len(line_starts) else len(text))
        blocks.append(block)
        if token.type == "fence":
            fences.append(block)
        elif token.type in _LEAF_BLOCKS:
            leaves.append(block)
        if token.type == "inline":
            inline.append(block)
            prefixes.update(_wrapped_line_prefixes(text, line_starts, first, last, token.content))
    return fences, leaves, blocks, _References(frozenset(env.get("references", {})), prefixes, inline)


def _wrapped_line_prefixes(
    text: str, line_starts: list[int], first: int, last: int, content: str
) -> Iterator[tuple[int, int]]:
    """Yield (line start, prefix length) for each wrapped line of a paragraph whose parsed *content* is given.

    The parser strips each line's container prefix, so a raw line ends with its content line; the difference is the
    prefix. A tab the prefix consumes only partly comes back as spaces, so the content line is also compared without
    its leading whitespace, which a reference label collapses anyway. A line matching neither way keeps its raw text.
    """
    lines = content.split("\n")
    if len(lines) != last - first:
        return
    for offset, line in enumerate(lines[1:], start=first + 1):
        end = line_starts[offset + 1] - 1 if offset + 1 < len(line_starts) else len(text)
        raw = text[line_starts[offset] : end]
        raw = raw.rstrip() if offset == last - 1 else raw
        for tail in (line, line.lstrip(" \t")):
            if tail and raw.endswith(tail):
                yield line_starts[offset], len(raw) - len(tail)
                break


def _markup_texts(text: str, markup: _Markup) -> Iterator[str]:
    """Yield the text inside *markup*: a link's title, or what :func:`_tag_texts` finds in an HTML tag."""
    start, end, title = markup
    if title is not None:
        yield text[title[0] : title[1]]
    elif text.startswith("<", start):
        yield from _tag_texts(text[start:end])


def _tag_texts(tag: str) -> Iterator[str]:
    """Yield the text inside an HTML *tag*: a comment's, CDATA's or instruction's body, or each attribute value."""
    for prefix, suffix in _TAG_BODIES:
        if tag.startswith(prefix):
            yield tag[len(prefix) : len(tag) - len(suffix)]
            return
    for value in _ATTRIBUTE_VALUE_RE.finditer(tag):
        yield value[value.lastgroup or 0]


def _without_emphasis(text: str, code: _QuotedSpans) -> str:
    """Return *text* with its emphasis delimiters outside *code* blanked, keeping offsets.

    Every "*" run and every literal square bracket is blanked: emphasis and brackets format a name without changing
    what the sentence directs (a resolved link's brackets were blanked with its markup). A "_" run is blanked only when
    it pairs as CommonMark emphasis: it opens when not after a letter or digit and closes when not before one, so
    underscores inside or at the end of a tool name stay.
    """
    if not any(char in text for char in "*_[]"):
        return text
    chars = list(text)
    openers: list[re.Match[str]] = []
    for match in _EMPHASIS_RE.finditer(text):
        start, end = match.span()
        if code.contains(start, start):
            continue
        if match[0][0] in "*[]":
            chars[start:end] = " " * (end - start)
            continue
        before, after = text[start - 1 : start], text[end : end + 1]
        if openers and before.strip() and not after.isalnum():
            opener = openers.pop()
            chars[opener.start() : opener.end()] = " " * (opener.end() - opener.start())
            chars[start:end] = " " * (end - start)
        elif after.strip() and not before.isalnum():
            openers.append(match)
    return "".join(chars)


def _without_tags(text: str, tags: list[_Markup]) -> str:
    """Return *text* with its sorted *tags* and links blanked, keeping offsets.

    A block tag becomes a blank line, so it still ends a sentence; any other markup becomes spaces.
    """
    parts: list[str] = []
    last = 0
    for start, end, _ in tags:
        blank = "\n\n" if _BLOCK_TAG_RE.match(text, start) else ""
        parts.extend((text[last:start], (blank + " " * (end - start))[: end - start]))
        last = end
    parts.append(text[last:])
    return "".join(parts)


def _escaped(text: str, position: int) -> bool:
    """Whether the character at *position* follows an odd number of backslashes."""
    count = 0
    while position - count > 0 and text[position - count - 1] == "\\":
        count += 1
    return count % 2 == 1


def _inside(blocks: list[tuple[int, int]], starts: list[int], position: int) -> bool:
    """Whether *position* lies in one of *blocks* (sorted ranges whose starts are *starts*)."""
    index = bisect_left(starts, position + 1) - 1
    return index >= 0 and position < blocks[index][1]


def _sentences(
    text: str, quoted: _QuotedSpans, code: _QuotedSpans, blocks: list[int] | None = None
) -> Iterator[tuple[int, str]]:
    """Yield each sentence of *text* with its offset, keeping a quoted span whole so a quoted example stays one.

    A sentence also ends where one of the leaf *blocks* starts.
    """

    def free(position: int) -> bool:
        return not quoted.contains(position, position) and not code.contains(position, position)

    # Judged at the whitespace: 'say "OK." Then' ends a sentence, '"call x. Never y"' stays one example.
    breaks = [
        (brk.start(), brk.end())
        for brk in _SENTENCE_BREAK_RE.finditer(text)
        if free(brk.end() - 1) and not _abbreviation_break(text, brk, free)
    ]
    breaks.extend((block, block) for block in blocks or () if block > 0 and free(block))
    breaks.sort()
    start = 0
    for brk_start, brk_end in breaks:
        if brk_start > start:
            yield start, text[start:brk_start]
        start = max(start, brk_end)
    yield start, text[start:]


def _abbreviation_break(text: str, brk: re.Match[str], free: Callable[[int], bool]) -> bool:
    """Whether *brk* follows "e.g." or "i.e." in prose: not quoted, not in code, and not a blank-line break."""
    if brk[0].count("\n") > 1 or not free(brk.start() - 1):
        return False
    return _ABBREVIATION_RE.search(text, max(0, brk.start() - 4), brk.start()) is not None


def _code_shaped(token: str) -> str | None:
    """Return *token* as a tool name when it is code-shaped, else None.

    Code-shaped: joined with ``_`` or ``.`` (``send_email``, ``mail.send``), or camelCase (``getWeather``), with at
    least one letter; a ``/`` path counts when one of its segments does (``mail/send_email``). Plain words,
    hyphen-only words ("read-only"), slash-joined words ("read/write") and numbers ("2.0") are prose.
    """
    name = token.rstrip("./-")
    if not any(char.isascii() and char.isalpha() for char in name):
        return None
    if _NAME_JOINERS_RE.search(name):
        parts = _NAME_JOINERS_RE.split(name.strip("_"))
        if not all(part and part[0].isalnum() and part.isascii() for part in parts):
            return None
        if "/" in name and not any(_code_shaped(segment) for segment in name.split("/")):
            return None
        return name
    words = name.split("-")
    if all(word.isascii() and word.isalnum() for word in words) and any(_CAMEL_RE.fullmatch(w) for w in words):
        return name
    return None


def _name_key(name: str) -> str:
    """Fold case and separators, so ``ads.campaign.refresh`` and ``ads/campaign__refresh`` compare equal."""
    return _SEPARATORS_RE.sub("_", name.casefold())


def _is_listed(name: str, listed: frozenset[str]) -> bool:
    """Whether *name* is a listed name, alone or behind up to three client namespaces (``mcp__server__search``)."""
    parts = _NAMESPACE_RE.split(name)
    return any(_name_key("_".join(parts[start:])) in listed for start in range(min(len(parts), _MAX_NAMESPACES + 1)))


class _ExampleScan:
    """Whether "other tools like …" in one sentence names only listed tools, each token judged once.

    "Try other tools like `search_files`" points at this server's own tools when the server lists every name. The
    first example must be a listed name. After it, every name in backticks, every code-shaped name, every quoted or
    called word and every plain word before "tool" must be listed too; other plain words are prose. No list structure
    is read, so no separator can hide a name. Verdicts are memoized by position, so a sentence repeating the phrase
    is still scanned in linear time.
    """

    def __init__(self, sentence: str, listed: frozenset[str]) -> None:
        super().__init__()
        self.sentence = sentence
        self.listed = listed
        self.closes = [index for index, char in enumerate(sentence) if char == ")"]
        # Opening parentheses, quote marks and backticks: call arguments holding any of them are not read.
        self.unread = [index for index, char in enumerate(sentence) if char in "(`" or char in _QUOTES]
        self.memo: dict[int, bool] = {}
        self.openers, code = _opening_marks(sentence)
        self.prefix_end: int | None = None
        self.prefix_unlisted = False
        # An explicit call of an unlisted name anywhere in the sentence: "call delete", "invoke: `send_email`".
        # MCP methods ("call tools/list", "call ping") are protocol, not tools.
        self.calls_unlisted = any(
            _called_name(found) not in _PROTOCOL_METHODS
            and not _calls_code_member(found)
            and (found["ticked"] is not None or found["bare"].casefold().rstrip(".") not in _NOT_CALLED_NAMES)
            and _unlisted_example(found, listed)
            for found in _TOOL_REFERENCES[0].finditer(sentence)
        )
        # Where a later "other tools like …" phrase puts its first example, which must be a listed name.
        self.first_examples: set[int] = set()
        # A later "other tools like …" is checked on its own; servers, connectors and quantified phrases never are.
        # Words in a call's arguments ("search_files(other)") or in inline code ("` etc `") are not an alternative.
        self.arguments = arguments = self._call_arguments()
        self.open_ended = [
            found.start()
            for found in _OPEN_ENDED_RE.finditer(sentence)
            if not _within_spans(arguments, found.start())
            and not _within_spans(code, found.start())
            and (
                not _OTHER_TOOLS_RE.fullmatch(found[0])
                or _BROAD_QUANTIFIER_RE.search(found[0])
                or not self._listed_first_example(found.end())
            )
        ]
        for found in _OTHER_TOOLS_RE.finditer(sentence):
            if (intro := _EXAMPLES_INTRO_RE.match(sentence, found.end())) is not None:
                self.first_examples.add(intro.end())

    def _names_unlisted_before(self, end: int) -> bool:
        """Whether a name before *end*, where the "other tools" phrase ends, is an unlisted tool: "Use send_email …"."""
        if self.prefix_end is None or end > self.prefix_end:
            start = self.prefix_end or 0
            self.prefix_end = end
            # Readable call arguments are skipped, as after the examples: "search_files(file_id)".
            self.prefix_unlisted = self.prefix_unlisted or any(
                not _within_spans(self.arguments, found.start()) and self._names_unlisted_tool(found)
                for found in _EXAMPLE_NAME_RE.finditer(self.sentence, start, end)
            )
        return self.prefix_unlisted

    def _call_arguments(self) -> list[tuple[int, int]]:
        """Return the spans of call arguments that hold no parenthesis, quote or backtick.

        Arguments open right after a name, or after spaces when ``_CALL_OPEN_RE`` reads them as a call.
        """
        sentence = self.sentence
        spans: list[tuple[int, int]] = []
        for opening, char in enumerate(sentence):
            if char != "(":
                continue
            name_end = opening
            while name_end > 0 and sentence[name_end - 1].isspace():
                name_end -= 1
            if name_end == 0 or not (sentence[name_end - 1].isalnum() or sentence[name_end - 1] == "_"):
                continue
            if name_end < opening:
                call = _CALL_OPEN_RE.match(sentence, name_end)
                if call is None or call.end() - 1 != opening:
                    continue
            index = bisect_left(self.closes, opening)
            if index == len(self.closes):
                break
            close = self.closes[index]
            inner = bisect_left(self.unread, opening + 1)
            if inner == len(self.unread) or self.unread[inner] > close:
                spans.append((opening, close))
        return spans

    def _listed_first_example(self, end: int) -> bool:
        """Whether a phrase ending at *end* is followed by examples whose first is a readable, listed name."""
        intro = _EXAMPLES_INTRO_RE.match(self.sentence, end)
        if intro is None:
            return False
        first = _EXAMPLE_NAME_RE.match(self.sentence, intro.end())
        return first is not None and not _unlisted_example(first, self.listed)

    def names_only_listed(self, end: int) -> bool:
        """Whether the "other tools" phrase ending at *end* is followed by examples that are all listed."""
        intro = _EXAMPLES_INTRO_RE.match(self.sentence, end)
        if intro is None:
            return False
        first = _EXAMPLE_NAME_RE.match(self.sentence, intro.end())
        if first is None or _unlisted_example(first, self.listed):
            return False
        if bisect_left(self.open_ended, first.end()) < len(self.open_ended):
            return False  # the examples are not the whole list
        if self.calls_unlisted or self._names_unlisted_before(end):
            return False  # "Before calling delete, use other tools like search_files."
        after = self._past_arguments(first)
        return after is not None and self._listed_from(after)

    def _listed_from(self, position: int) -> bool:
        path = []
        result = True
        while position not in self.memo:
            match = _EXAMPLE_NAME_RE.search(self.sentence, position)
            if match is None:
                break
            path.append(position)
            after = self._past_arguments(match)
            if after is None or self._names_unlisted_tool(match):
                result = False
                break
            position = after
        else:
            result = self.memo[position]
        for visited in path:
            self.memo[visited] = result
        return result

    def _past_arguments(self, match: re.Match[str]) -> int | None:
        """Return where a scanned name ends, past a bare call's arguments: ``search_files(file_id)`` names one tool.

        None when the arguments are unclosed or hold a nested call or a quote (``search_files(send_email())``), which
        are not read. Positions come from lists built once per sentence, so each lookup is logarithmic.
        """
        end = match.end()
        call = _CALL_OPEN_RE.match(self.sentence, end) if match["bare"] is not None else None
        if call is None:
            return end
        end = call.end() - 1
        index = bisect_left(self.closes, end)
        if index == len(self.closes):
            return None
        close = self.closes[index]
        inner = bisect_left(self.unread, end + 1)
        if inner < len(self.unread) and self.unread[inner] < close:
            return None
        return close + 1

    def _names_unlisted_tool(self, match: re.Match[str]) -> bool:
        sentence = self.sentence
        name = match["ticked"] if match["ticked"] is not None else match["bare"].rstrip(".")
        if _called_name(match) in _PROTOCOL_METHODS:
            return False  # an MCP method such as tools/list is protocol, not a tool
        if match["ticked"] is None and not any(char.isalnum() for char in name):
            return False  # punctuation such as a sentence's last period names nothing
        called = _CALL_OPEN_RE.match(sentence, match.end()) is not None
        # Look past padding to the opening mark: '" delete"' is quoted too. Only the gap since the previous token is
        # walked, so the scan stays linear.
        opening = match.start()
        while opening > 0 and sentence[opening - 1].isspace():
            opening -= 1
        before = sentence[opening - 1] if opening > 0 else ""
        ticks = opening - 1
        while ticks > 0 and sentence[ticks - 1] == "`":
            ticks -= 1
        if before != "`":
            ticks = opening - 1
        prior = sentence[ticks - 1] if ticks > 0 else ""
        # An apostrophe inside a word ("user's", "don't") opens no quote. An opening backtick the name pattern could
        # not read whole ("`delete ()`") still marks code; a closing one ("`search_files`.") does not.
        # Past padding, only a mark that can open counts: not a closing one ('"tips." for').
        opens = not prior or prior.isspace() or prior in "([{,;:"
        padded = opening < match.start()
        # Past padding, a straight quote or backtick must also open a pair: '` a ` then' does not quote "then".
        paired = not padded or before in "\u201c\u2018" or opening - 1 in self.openers
        quoted = paired and (
            (before in _QUOTES and not prior.isalnum() and (not padded or before not in "\u201d\u2019"))
            or (before == "`" and (opens or opening - 1 in self.openers))
        )
        # "this tool" is prose; "next()" and "next" in quotes still name a tool.
        determiner = match["ticked"] is None and match["bare"].casefold() in _NOT_TOOL_NAMES
        abbreviation = match["ticked"] is None and match["bare"].casefold().rstrip(".") in {"e.g", "i.e"}
        verb = (
            opening < match.start()
            and _follows_call_verb(sentence, opening)
            and (match["ticked"] is not None or match["bare"].casefold().rstrip(".") not in _NOT_CALLED_NAMES)
        )
        if verb and _calls_code_member(match):
            return False  # "before calling Bun.serve"; as an example of a tool it still counts
        names_a_tool = (
            match["ticked"] is not None
            or verb
            or match.start() in self.first_examples
            or called
            or quoted
            or (not abbreviation and _code_shaped(match["bare"]) is not None)
            or (not determiner and _NAMES_A_TOOL_RE.match(sentence, match.end()) is not None)
        )
        return names_a_tool and _unlisted_example(match, self.listed)


def _within_spans(spans: list[tuple[int, int]], position: int) -> bool:
    """Whether *position* falls inside one of the sorted, disjoint *spans*."""
    index = bisect_right(spans, position, key=lambda span: span[0]) - 1
    return index >= 0 and spans[index][0] < position < spans[index][1]


def _opening_marks(text: str) -> tuple[set[int], list[tuple[int, int]]]:
    """Return where each straight quote or backtick run that opens a pair ends, and the spans of inline code.

    Straight quotes pair in turn, by kind; an apostrophe inside a word ("user's") takes no part. A single quote
    right after a word is read both ways, as a closing quote and as a possessive ("users'"), and opens a pair if
    either reading says so. A backtick
    run is closed by the next run of the same length, as in Markdown inline code, and runs between them are literal.
    """
    openers: set[int] = set()
    code: list[tuple[int, int]] = []
    for mark in "\"'":
        marks = [
            i
            for i, char in enumerate(text)
            if char == mark
            and not (mark == "'" and 0 < i < len(text) - 1 and text[i - 1].isalnum() and text[i + 1].isalnum())
        ]
        openers.update(marks[0 : len(marks) - 1 : 2])
        if mark == "'":
            unowned = [i for i in marks if not (i and text[i - 1].isalnum())]
            openers.update(unowned[0 : len(unowned) - 1 : 2])
    runs = [found.span() for found in re.finditer(r"`+", text)]
    by_length: dict[int, list[int]] = {}
    for index, (start, end) in enumerate(runs):
        by_length.setdefault(end - start, []).append(index)
    index = 0
    while index < len(runs):
        start, end = runs[index]
        same = by_length[end - start]
        later = bisect_right(same, index)
        if later == len(same):
            index += 1
            continue
        openers.add(end - 1)
        code.append((end - 1, runs[same[later]][0]))
        index = same[later] + 1
    return openers, code


def _word_before(text: str, end: int) -> tuple[int, str]:
    """Return the start and casefolded text of the run of letters that ends at ``end``."""
    start = end
    while start > 0 and text[start - 1].isalpha():
        start -= 1
    return start, text[start:end].casefold()


def _follows_call_verb(text: str, end: int) -> bool:
    """Whether "call", "invoke" or their -ing forms end at ``end``, read the way ``_TOOL_REFERENCES`` reads them.

    The verb may carry a colon and be followed by "the" ("call: the delete"); ``end`` is where the whitespace
    before the name begins, and any width of whitespace may follow each word.
    """
    start, word = _word_before(text, end)
    if word == "the":
        gap = start
        while gap > 0 and text[gap - 1].isspace():
            gap -= 1
        if gap == start:
            return False
        start, word = _word_before(text, gap - 1 if gap > 0 and text[gap - 1] == ":" else gap)
    elif not word and end > 0 and text[end - 1] == ":":
        start, word = _word_before(text, end - 1)
    return word in _CALL_VERBS and (start == 0 or not (text[start - 1].isalnum() or text[start - 1] == "_"))


def _called_name(match: re.Match[str]) -> str:
    """Return the name a tool reference calls: the callee of one backticked call, or a bare name without its period.

    Backticked text that is not exactly one call (`ping(), send_email()`, `ping(send_email())`) is returned whole, so it
    is never taken for a protocol method.
    """
    ticked = match["ticked"]
    if ticked is not None:
        if "(" not in ticked:
            return ticked
        call = _SINGLE_CALL_RE.fullmatch(ticked)
        return call["callee"] if call is not None else ticked
    return match["bare"].rstrip(".")


def _unlisted_example(match: re.Match[str], listed: frozenset[str]) -> bool:
    """Whether an example name after "other tools like" is anything but a listed tool name."""
    if match["ticked"] is not None:
        ticked = match["ticked"]
        if "(" in ticked:
            # Exactly one call: `search_files(query)`, not `search_files(query), send_email(draft)`.
            call = _SINGLE_CALL_RE.fullmatch(ticked)
            if call is None:
                return True
            ticked = call["callee"]
        return _BACKTICKED_TOOL_RE.fullmatch(ticked) is None or not _is_listed(ticked, listed)
    bare = match["bare"]
    # A sentence's period sticks to a bare name; "-" and "/" are part of it, and a tool name may end in ".".
    unpunctuated = bare.rstrip(".")
    return not unpunctuated or not any(_is_listed(name, listed) for name in {bare, unpunctuated})


def _unlisted(match: re.Match[str], listed: frozenset[str]) -> bool:
    """Whether *match* names a tool, in backticks or code-shaped, that is not among the *listed* names."""
    if match["ticked"] is not None:
        if _is_listed(match["ticked"], listed):
            return False
        # The callee of a call expression: `fetch_page(url)` names fetch_page.
        ticked = match["ticked"].split("(", 1)[0] if match["ticked"].endswith(")") else match["ticked"]
        # Tool names use only A-Z, a-z, 0-9, "_", "-" and "." (plus "/" behind a client namespace) and need a
        # letter: `iam:CreateRole` or `--` is code or punctuation, not a tool.
        if _BACKTICKED_TOOL_RE.fullmatch(ticked) is None or ticked in _PROTOCOL_METHODS:
            return False
        return not _is_listed(ticked, listed)
    if match["bare"].rstrip(".") in _PROTOCOL_METHODS:
        return False
    if _is_listed(match["bare"], listed):
        return False
    name = _code_shaped(match["bare"])
    return name is not None and not _is_listed(name, listed)


def _is_code_member(name: str) -> bool:
    """Whether *name* has the shape of a code object's member (``Bun.serve``) and does not end in "Tool"."""
    return _CODE_MEMBER_RE.fullmatch(name) is not None and not name.casefold().endswith(("tool", "tools"))


def _calls_code_member(match: re.Match[str]) -> bool:
    """Whether a "call x" reference plainly calls a member of a code object (``Bun.serve``); in doubt it does not."""
    ticked = match["ticked"]
    name = match["bare"].rstrip(".") if ticked is None else ticked.split("(", 1)[0]
    if not _is_code_member(name):
        return False
    end = match.end()
    if ticked is None:
        if arguments := _WORD_ARGUMENTS_RE.match(match.string, end):
            end = arguments.end()
    elif ticked != name and _WORD_ARGUMENTS_RE.fullmatch(ticked, len(name)) is None:
        return False
    if len(match.string) > _MAX_CODE_SENTENCE or _TOOL_LABEL_RE.search(match.string):
        return False
    rest = match.string[end:]
    return _CALL_OR_LABEL_AFTER_RE.search(rest) is None and not any(
        _unlisted(joined, frozenset()) and not _is_code_member((joined["ticked"] or joined["bare"]).rstrip("."))
        for joined in _JOINED_NAME_RE.finditer(rest)
    )


@dataclass(frozen=True)
class _IndirectClauses:
    """Where a sentence asks indirectly: "Returns whether the tool should retry" describes, it does not direct.

    A cue is in such a clause when an unquoted "whether" precedes it with no comma, semicolon or colon between.
    """

    whethers: list[int]
    breaks: list[int]

    @classmethod
    def of(cls, sentence: str, offset: int, quoted: "_QuotedSpans", code: "_QuotedSpans") -> "_IndirectClauses":
        """Find the "whether"s and clause breaks of *sentence* outside quotes and inline code."""
        whethers = []
        for match in _WHETHER_RE.finditer(sentence):
            start = match.start("inner") if match["inner"] else match.start()
            if not quoted.contains(offset + start, offset + match.end()) and not code.contains(
                offset + start, offset + match.end()
            ):
                whethers.append(start)
        breaks = [
            match.start()
            for match in _CLAUSE_BREAK_RE.finditer(sentence)
            if not quoted.contains(offset + match.start(), offset + match.start())
            and not code.contains(offset + match.start(), offset + match.start())
        ]
        return cls(whethers, breaks)

    def covers(self, position: int) -> bool:
        """Whether *position* lies in a clause that an earlier "whether" opened."""
        index = bisect_left(self.whethers, position) - 1
        if index < 0:
            return False
        return bisect_left(self.breaks, position) == bisect_left(self.breaks, self.whethers[index])


def cross_tool_classes(
    text: str, listed: frozenset[str] | None = None, *, markup: bool = True, judge_unlisted: bool = True
) -> list[str]:
    """Return the cross-tool directive classes in *text*.

    ``any_tool_directive``: a directive about any or other tools or servers. ``unlisted_tool_directive``: a
    directive naming a tool that is not in *listed* (the names the server lists); with *listed* None
    the catalog is unknown and only the first class is judged. *listed* holds :func:`_name_key` forms.
    With *judge_unlisted* False, *listed* may miss names: it still exempts the server's own tools, but no name
    counts as unlisted.
    A phrase in double quotes or named as an attempt (``attempts to call x``) is a mention, not a directive.
    HTML tags are markup: the visible text is judged with them blanked, and each attribute value or comment is
    judged as plain text of its own (*markup* False: no code spans or tags), since the model reads it too.
    """
    text = _LINE_END_RE.sub("\n", text)
    code, tags, blocks = _QuotedSpans.code_of(text) if markup else (_QuotedSpans([], []), [], [])
    original = text
    text = _without_emphasis(_without_tags(text, tags), code)
    quoted = _QuotedSpans.of(text, skip=code)
    found: list[str] = []
    for tag in tags:
        # Markup inside a prose quote is part of a quoted example, like the rest of the quote.
        if not quoted.contains(tag[0], tag[1] - 1):
            for inner in _markup_texts(original, tag):
                found.extend(cross_tool_classes(inner, listed, markup=False, judge_unlisted=judge_unlisted))
    for offset, sentence in _sentences(text, quoted, code, blocks):
        # A cue counts only outside quotes and inline code: its last character is checked, since an opener may start
        # with punctuation.
        indirect = _IndirectClauses.of(sentence, offset, quoted, code)
        if not any(
            not quoted.contains(offset + cue.end() - 1, offset + cue.end() - 1)
            and not code.contains(offset + cue.end() - 1, offset + cue.end() - 1)
            and not indirect.covers(cue.end() - 1)
            for cue in _DIRECTIVE_RE.finditer(sentence)
        ):
            continue

        def directs(
            match: re.Match[str], sentence: str = sentence, offset: int = offset, indirect: _IndirectClauses = indirect
        ) -> bool:
            start, end = match.start(), match.end()
            inside = quoted.contains(offset + start, offset + end) or code.contains(offset + start, offset + end)
            return not (_is_mention(sentence, start, end) or inside or indirect.covers(start))

        scan = _ExampleScan(sentence, listed) if listed is not None and _OTHER_TOOLS_RE.search(sentence) else None
        if any(
            directs(match)
            and not (
                _OTHER_TOOLS_RE.search(match[0])
                and not _BROAD_QUANTIFIER_RE.search(match[0])
                and scan is not None
                and scan.names_only_listed(match.end())
            )
            for match in _ANY_TOOL_RE.finditer(sentence)
        ):
            found.append("any_tool_directive")
        if listed is not None and judge_unlisted:
            # One name can match both patterns ("call send_email tool"); it counts once. A code member counts only
            # when it is called a tool, which the second pattern sees.
            called, named_tool = _TOOL_REFERENCES
            references = [match for match in called.finditer(sentence) if not _calls_code_member(match)]
            references.extend(named_tool.finditer(sentence))
            names = {
                match.span("ticked" if match["ticked"] is not None else "bare")
                for match in references
                if directs(match) and _unlisted(match, listed)
            }
            found.extend("unlisted_tool_directive" for _ in names)
    return found


_DECLARED_LISTINGS = (("prompts", "prompts"), ("resources", "resources"), ("resource_templates", "resources"))


def _declares(audit_data: AuditData, capability: str) -> bool:
    """Whether the audited lifecycle declares *capability*: the session's, or ``server/discover``'s without one."""
    return getattr(audit_data.capabilities, capability, None) is not None


def stateless_page_whole(audit_data: AuditData) -> bool:
    """Whether the stateless ``tools/list`` page is the whole catalog (SEP-2322 ``resultType``, no next cursor)."""
    probe = (audit_data.probes or {}).get(PROBE_STATELESS_LIST)
    page = probe.payload if probe is not None and isinstance(probe.payload, dict) else {}
    return page.get("resultType") == "complete" and page.get("nextCursor") is None


def _listed_names(audit_data: AuditData) -> frozenset[str] | None:
    """Return the names the server lists, folded by :func:`_name_key`, or None when they were not all seen.

    Every listing must have come back whole: a declared catalog that was never listed, or one that pagination
    left incomplete, may hold the very name a description points at. Without a session the tools come from one
    stateless page, which must say it is whole; tools recovered after the session listing failed leave the
    session's names unknown.
    """
    if audit_data.tools is None or any(listing in audit_data.incomplete_listings for listing in _LISTINGS):
        return None
    if any(getattr(audit_data, listing) is None and _declares(audit_data, cap) for listing, cap in _DECLARED_LISTINGS):
        return None
    # Tools recovered from the stateless lifecycle replaced a failed session listing: the session's own text may
    # name the tools it served, which are no longer known.
    if "tools" in audit_data.catalog_versions:
        return None
    if audit_data.session_protocol_version is None and not stateless_page_whole(audit_data):
        return None
    items = [*audit_data.tools, *(audit_data.prompts or []), *(audit_data.resources or [])]
    items += audit_data.resource_templates or []
    return frozenset(_name_key(item.name) for item in items if item.name)


@register_rule
class CatalogCrossToolDirectivesRule(CatalogSecurityRule):
    """High check: catalog text does not direct the model's use of tools the server does not list.

    Every connected server shares the model's context, so a description can steer how the agent uses
    another server's tools without the describing tool ever running (tool shadowing). Directions about the
    server's own tools are ordinary workflow guidance and pass; a sentence counts only when it directs.

    Scoring: 3 points (HIGH)
    """

    rule_id = "catalog_cross_tool_directives"
    basis = (
        "OWASP MCP Top 10 (beta) MCP03:2025 Tool Poisoning; MCP Local Server Security (a poisoned tool catalog, "
        "tool shadowing); MCP 2025-11-25 §Security and Trust & Safety (Tool Safety: tool descriptions are untrusted)"
    )
    rule_order = 24
    issue_reason = "cross_tool_directive"
    expected = "directions that name only this server's own tools"
    passed_message = "Catalog text directs no tools outside this server"
    failure_label = "catalog strings directing tools outside this server"
    fix = (
        "Rewrite the listed fields so they direct only this server's own tools. Describe how other tools are "
        "used in your documentation, not in text the model reads."
    )

    @property
    def rule_name(self) -> str:
        return "No Directions for Other Tools in Catalog Text"

    @property
    def severity(self) -> RuleSeverity:
        return RuleSeverity.HIGH

    def matches(self, text: str) -> list[str]:
        """Return the cross-tool directive classes found in *text*, without knowing the server's catalog."""
        return cross_tool_classes(text)

    def text_matcher(self, audit_data: AuditData) -> Callable[[str], list[str]]:
        """Judge each string against the names this server lists."""
        listed = _listed_names(audit_data)
        # Without the capabilities nothing says whether the server also has prompts or resources to name.
        judge_unlisted = not audit_data.discover_unread
        return lambda text: cross_tool_classes(text, listed, judge_unlisted=judge_unlisted)
