import asyncio
from copy import deepcopy
import json
import logging
import ssl
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if TYPE_CHECKING:
    from mcp_types import InitializeResult, Prompt, Resource, ResourceTemplate, Tool


from mcp import StdioServerParameters
from pydantic import ValidationError

from .apps import collect_apps, pointer_targets
from .catalog_cost import catalog_cost
from .config import SKIP_REASON_DISABLED_BY_CONFIG, RuleConfig
from .credential_challenge import challenge_summary, has_credential, redact_tree
from .diagnostics import entity_label, nesting_exceeds, validation_diagnostics
from .enums import MCPTransportType
from .mcp_client import MCPClient
from .pacing import ThrottleMark, interruptions_since, throttle_mark
from .packages import PackageCoordinate, PackageOutcome, fetch_package_metadata
from .probes import (
    AUTH_GATED_STATUSES,
    PROBE_AUTH_METADATA,
    PROBE_DISCOVER,
    PROBE_PROMPTS_INVALID_CURSOR,
    PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR,
    PROBE_RESOURCES_INVALID_CURSOR,
    PROBE_STATELESS_LIST,
    PROBE_TOOLS_INVALID_CURSOR,
    PROBE_UNAUTHENTICATED,
    ProbeOutcome,
    ProbeResult,
    credential_refused,
    detect_era,
    has_modern_support,
    not_applicable_results,
    probe_gated,
    run_all_probes,
    run_stdio_probes,
    stateless_session,
)
from .report_evidence import report_evidence
from .rules import AuditData, BaseRule, RuleResult, RuleSeverity, SkippedRule, create_all_rules
from .rules.base import (
    READINESS_GROUP,
    SKIP_REASON_INSUFFICIENT_DATA,
    SKIP_REASON_NOT_APPLICABLE,
    SKIP_REASON_RULE_ERROR,
    rule_sort_key,
)
from .rules.packaging import PACKAGING_GROUP
from .skills import SkillsEvidence, collect_skills, declared_settings, skills_report, stateless_first_page
from .spec import DRAFT, LATEST, Era, is_version_identifier
from .throttling import THROTTLED_STATUSES

logger = logging.getLogger(__name__)

BLOCKING_SEVERITY = RuleSeverity.HIGH
"""Failed rules at or above this severity are listed in the report's ``blocking_failures``."""

TLS_PROBE_TIMEOUT_S = 10
"""Timeout for probing the negotiated TLS version of an HTTPS server."""

MAX_JSON_NESTING = 201
"""Deepest JSON nesting the SDK session's message parser accepts (pydantic-core's limit).

A stateless probe payload is a JSON-RPC ``result``, one level below the message, so
it is held to one level less to judge both lifecycles by the same bound.
"""


def has_authorization_credential(headers: dict[str, str] | None) -> bool:
    """Whether the header set carries a non-blank Authorization credential.

    The predicate behind the report's ``authenticated`` flag. Other custom
    headers, API keys included, never set it, and a blank value
    (``--header 'Authorization:'``) is no credential either.
    """
    return any(name.lower() == "authorization" and value.strip() for name, value in (headers or {}).items())


DISCOVER_FIELDS = frozenset({"server_info", "capabilities", "instructions"})
"""AuditData fields that ``server/discover`` supplies when there is no session."""

SERVER_INFO_META_KEY = "io.modelcontextprotocol/serverInfo"
"""Where 2026-07-28 puts serverInfo, on every result (schema: `ResultMetaObject`)."""


def _meta_server_info(payload: dict) -> tuple[object, ...]:
    """Return the serverInfo a modern result carries in ``_meta``, or nothing."""
    meta = payload.get("_meta")
    info = meta.get(SERVER_INFO_META_KEY) if isinstance(meta, dict) else None
    return () if info is None else (info,)


def _discover_server_info_candidates(payload: dict) -> tuple[object, ...]:
    """Return serverInfo candidates from a DiscoverResult, spec location first.

    2026-07-28 carries it at ``_meta["io.modelcontextprotocol/serverInfo"]``;
    the top-level ``serverInfo`` key is the legacy ``initialize`` shape, kept
    as a fallback for servers that mirror it.

    Both are returned rather than just the preferred one, so the caller can
    fall through when the spec-located value is present but unusable (a
    string, or an object missing ``name``/``version``). Preferring a
    *malformed* spec value over a *valid* legacy one would discard identity
    the server did supply — and this fallback exists precisely to be
    tolerant of servers that have not moved the field yet.
    """
    legacy = payload.get("serverInfo")
    return _meta_server_info(payload) + (() if legacy is None else (legacy,))


class MCPAuditor:
    """Orchestrates the MCP server audit process.

    This class manages the complete audit workflow:
    - Collects initialization data from the MCP server
    - Executes all registered audit rules
    - Tracks audit results and scoring
    - Provides audit summary and reporting

    The auditor uses a rule-based system where each rule checks specific
    aspects of MCP compliance and contributes to an overall audit score.
    """

    def __init__(self, headers: dict[str, str] | None = None, config: RuleConfig | None = None) -> None:
        """Initialize a new MCPAuditor instance.

        Args:
            headers: Extra HTTP headers for the sessionless probe phase, e.g.
                an ``Authorization`` bearer to probe an auth-gated server.
                Should match the headers passed to the MCPClient. Sensitive —
                never logged or included in the report (only the boolean
                ``authenticated`` flag is reported).
            config: A per-project rule configuration (rules turned off,
                re-ranked, and an optional severity gate). Applied only when
                given: the backend never passes one, so the website and the
                badge stay canonical. With None the audit and its report are
                identical to an unconfigured run.

        Sets up the auditor with:
        - Empty audit data container
        - All registered audit rules
        - Zero initial score
        - Empty results list

        """
        super().__init__()
        self.headers: dict[str, str] | None = headers or None
        self.config: RuleConfig | None = config
        self.config_defaults: dict[str, RuleSeverity] = {}
        """Own severity of every re-ranked rule that ran, for the report's ``from``."""
        self.mcp_client: MCPClient | None = None
        self.audit_data: AuditData = AuditData()
        self.throttle_interruptions: list[int] = []
        """The throttled status of each request the run's deadlines cut off while retrying it."""
        self._throttle_mark = throttle_mark()
        self.score: int = 0
        self.max_score: int = 0
        self.rules: list[BaseRule] = list(create_all_rules())
        self.results: list[RuleResult] = []
        self.skipped_rules: list[SkippedRule] = []

        # Readiness axis: rules in the READINESS_GROUP score here. For
        # legacy servers this stays informative, not punitive; for
        # modern-lifecycle full audits the same points are ALSO counted in
        # the main score (readiness promotion — see _run_all_rules).
        self.readiness_score: int = 0
        self.readiness_max: int = 0
        self.readiness_results: list[RuleResult] = []

        self.last_probes: dict[str, ProbeResult] | None = None
        """Probe observations from the most recent modern-only attempt, kept even
        when that attempt declined — they are the evidence that a server which
        refused the legacy handshake is auth-gated rather than unreachable."""

        self.era: Era | None = None
        """Lifecycle era(s) the server was observed to support (set during audit)."""

        self.readiness_promoted: bool = False
        """Whether this run counted readiness in the main score (modern-lifecycle
        server, full audit). Recomputed per run in _run_all_rules."""

    async def audit(self, client: MCPClient) -> tuple[int, int]:
        """Execute the complete audit process for an MCP server.

        Args:
            client: Connected MCPClient instance to audit

        Returns:
            Final audit score (positive for passed rules, negative for failed rules)

        The audit process:
        1. Collects server initialization data
        2. Runs all registered audit rules
        3. Calculates and returns the final score

        """
        self.mcp_client = client
        self._reset_run_state()

        await self._collect_transport_metadata()
        await self._collect_init_result()
        if self.audit_data.capabilities is not None:
            if self.audit_data.capabilities.tools is not None:
                await self._collect_tools()
            if self.audit_data.capabilities.resources is not None:
                await self._collect_resources()
                await self._collect_resource_templates()
            if self.audit_data.capabilities.prompts is not None:
                await self._collect_prompts()
            await self._collect_skills()
        await self._collect_probes()
        await self._collect_session_cursor_probes()
        self._recover_tools_from_stateless_probe()
        await self._collect_apps()
        self.era = detect_era(self.audit_data.protocol_version, self.audit_data.probes)
        await self._collect_discover_declared_skills()
        await self._collect_stateless_skills_listing()
        self._mark_partial_when_tools_gated()
        self._run_all_rules()

        return self.score, self.max_score

    def _mark_partial_when_tools_gated(self) -> None:
        """Mark the audit partial when the server refused the whole tools listing for a credential.

        The session is open, so its other rules still run, but a score without a single tool judged is not
        comparable to a full audit's. A catalog recovered from the stateless lifecycle keeps the audit full.
        """
        error = self.audit_data.listing_errors.get("tools", {})
        if self.audit_data.tools is not None or error.get("credential_refusal") is not True:
            return
        status = error.get("http_status")
        gate = f"HTTP {status}" if status is not None else f"JSON-RPC error {error.get('error_code')}"
        self.audit_data.partial = True
        self.audit_data.partial_reason = (
            f"Server refused tools/list with the provided credentials ({gate}); scored only what it showed without "
            "its tools — check that the credentials are valid and may list tools."
            if has_credential(self.headers)
            else f"Server requires a credential for tools/list ({gate}); scored only what it showed without its "
            "tools — pass a credential to audit them."
        )

    def _reset_run_state(self, throttle_start: ThrottleMark | None = None) -> None:
        """Reset all per-run state so a reused auditor never leaks a prior run.

        Both audit entry points call this first: scores, results, skipped
        rules, the readiness axis, the detected era, and the collected audit
        data are all per-run.
        """
        self.audit_data = AuditData()
        self.throttle_interruptions = []
        # An entry point that sent requests before resetting passes the mark it took first.
        self._throttle_mark = throttle_start or throttle_mark()
        self.score = 0
        self.max_score = 0
        self.results = []
        self.skipped_rules = []
        self.readiness_score = 0
        self.readiness_max = 0
        self.readiness_results = []
        self.era = None
        self.readiness_promoted = False

    async def audit_package(self, coordinate: PackageCoordinate) -> tuple[int, int]:
        """Score a package from its registry metadata. Nothing is downloaded or run.

        Half the MCP registry ships as an npm or PyPI package with no remote
        endpoint, so a URL-only auditor can say nothing about it. This path
        fetches the package's published metadata and judges how the server is
        packaged — whether it resolves, whether the pinned version exists,
        whether it is withdrawn, and whether it declares a source repository,
        a license and a description.

        It deliberately does **not** execute the package: no tarball or wheel is
        downloaded, no install hook runs. That makes it safe on any surface,
        including a public web service, and it is the whole reason this path
        exists separately from ``--stdio`` (which does run the server, under the
        user's own privileges, and judges the protocol instead).

        Args:
            coordinate: The package to look up.

        Returns:
            (score, max_score) over the packaging rules only. This is NOT
            comparable to a server audit's score — the rule sets are disjoint
            and so are their denominators.

        """
        self._reset_run_state()
        metadata = await fetch_package_metadata(coordinate)
        self.audit_data.package = metadata
        # No session, no transport, no negotiated version: a package coordinate
        # names something installable, not something running. Every rule that
        # would read those fields is out of this run's rule set entirely.
        logger.info("📦 Auditing package %s", coordinate.display)
        if metadata.outcome is PackageOutcome.ERROR:
            logger.warning(
                "Could not read %s metadata for %s: %s",
                coordinate.registry.value,
                coordinate.identifier,
                metadata.error,
            )
        elif metadata.resolved_version:
            logger.info("Resolved version: %s", metadata.resolved_version)

        self._run_all_rules()
        return self.score, self.max_score

    async def audit_modern_only(self, target: str | StdioServerParameters) -> bool:
        """Audit a modern-only HTTP or stdio server without a legacy session.

        A server speaking only the 2026-07-28 stateless lifecycle rejects the
        legacy initialize handshake, so the SDK session cannot connect at all.
        This path probes the endpoint or launches a fresh stdio process
        directly. When the server shows modern support, the audit proceeds
        with session-equivalent data extracted from probe payloads (server
        info and capabilities from server/discover, tools from the stateless
        tools/list).

        Args:
            target: The HTTP endpoint URL or fully resolved stdio launch
                parameters retained from the failed handshake.

        Returns:
            True when modern support was observed and the audit ran; False
            when it was not, or when the stateless listing hit an auth gate
            (the caller should treat the original connection failure as
            genuine, and score a gated server as partial)

        """
        mark = throttle_mark()
        if isinstance(target, str):
            url: str | None = target
            if not url.startswith(("http://", "https://")):
                return False
            probes = await run_all_probes(url, headers=self.headers)
            transport = MCPTransportType.STREAMABLE_HTTP
        else:
            url = None
            # A failed SDK initialize may mean either a modern-only server or
            # simply a dead/non-MCP command. Gate the sequential stdio suite
            # on modern support so the latter does not accumulate every probe
            # timeout before the CLI can report the original connection error.
            probes = await run_stdio_probes(target, require_modern_support=True)
            transport = MCPTransportType.STDIO
        self.last_probes = probes
        if not has_modern_support(probes):
            return False
        # An open server/discover does not make the server open: when the
        # listing itself is gated, a full audit would score the 401/403s.
        if probe_gated(probes.get(PROBE_STATELESS_LIST)):
            return False

        self._reset_run_state(mark)

        self.audit_data.probes = probes
        self.audit_data.transport_type = transport
        if url is not None:
            self.audit_data.url = url
            if url.startswith("https://"):
                # The probes completed over HTTPS with certificate verification
                # (httpx default) — an invalid certificate would have failed them.
                self.audit_data.tls_verified = True
                self.audit_data.tls_version = await self._probe_tls_version(url)
            else:
                self.audit_data.tls_verified = False
                self.audit_data.tls_version = None

        self._populate_from_probe_payloads()
        self.era = detect_era(None, probes)
        await self._collect_skills_stateless(target)
        await self._collect_apps_stateless(target)
        self._run_all_rules()
        return True

    async def audit_partial(self, url: str, reason: str) -> bool:
        """Run a partial audit of an HTTP server without a server session.

        For a server that could not be connected to and shows no modern
        support (typically because it is auth-gated), this still scores the
        rules observable without a session: the auth-posture, TLS, transport,
        and discovery rules. Session-dependent rules (server info,
        capabilities, tools, resources, prompts) are skipped as
        insufficient-data rather than failed — the report is marked partial and
        its score is NOT comparable to a full audit's.

        Args:
            url: The MCP endpoint URL (http:// or https://)
            reason: Human-readable reason the full audit was not possible
                (e.g. the connection failure message), recorded in the report.

        Returns:
            True when the partial audit ran; False for a non-HTTP url.

        """
        if not url.startswith(("http://", "https://")):
            return False

        self._reset_run_state()
        self.audit_data.partial = True
        self.audit_data.partial_reason = reason
        self.audit_data.url = url
        # No session connected, so the transport is not verified — leave it
        # None. The transport rule skips rather than claiming a transport we
        # could not confirm (see StreamableHTTPTransportRule.skip_reason).
        self.audit_data.probes = await run_all_probes(url, headers=self.headers)
        if url.startswith("https://"):
            # The probes reached the server over HTTPS with certificate
            # verification (httpx default), so TLS is verified even though no
            # MCP session was established.
            self.audit_data.tls_verified = True
            self.audit_data.tls_version = await self._probe_tls_version(url)
        else:
            self.audit_data.tls_verified = False
            self.audit_data.tls_version = None

        self.era = detect_era(None, self.audit_data.probes)
        self._run_all_rules()
        return True

    def _first_parseable(self, model: type, candidates: tuple[object, ...]):
        """Parse candidates in order, returning the first that validates.

        Used for serverInfo, where the spec location is preferred but a
        malformed value there must not shadow a usable legacy one.
        """
        for candidate in candidates:
            parsed = self._parse_payload_model(model, candidate)
            if parsed is not None:
                return parsed
        return None

    def _populate_from_probe_payloads(self) -> None:
        """Extract session-equivalent audit data from probe payloads (best-effort).

        server/discover carries serverInfo, capabilities, and instructions;
        the stateless tools/list carries the tools. Anything that fails to
        parse stays None — the corresponding rules then report it missing,
        which is accurate from the client's perspective.

        Note where serverInfo lives: 2026-07-28 moved it into the result's
        ``_meta`` under ``io.modelcontextprotocol/serverInfo`` (DiscoverResult
        has no top-level ``serverInfo`` field at all). The legacy top-level
        key is still accepted as a fallback, since servers mirroring the
        ``initialize`` shape are common in the wild and reading it costs
        nothing.
        """
        from mcp_types import Implementation, ServerCapabilities

        probes = self.audit_data.probes or {}

        discover = probes.get(PROBE_DISCOVER)
        if discover is not None and discover.payload is not None:
            payload = discover.payload
            supported = discover.details.get("supported_versions")
            # Only YYYY-MM-DD identifiers are versions: the value is server-controlled and reaches the report.
            versions = [v for v in supported if is_version_identifier(v)] if isinstance(supported, list) else []
            if versions:
                self.audit_data.protocol_version = max(versions)
            else:
                self.audit_data.protocol_version = (DRAFT or LATEST).version
            server_info_candidates = _discover_server_info_candidates(payload)
            self.audit_data.capabilities = self._parse_payload_model(ServerCapabilities, payload.get("capabilities"))
            instructions = payload.get("instructions")
            self.audit_data.instructions = instructions if isinstance(instructions, str) else None
        else:
            # No discover payload, but the stateless gateway answered — the
            # server effectively speaks the probes' target version.
            self.audit_data.protocol_version = (DRAFT or LATEST).version
            server_info_candidates = ()
            self._note_unread_discover(discover)

        stateless = probes.get(PROBE_STATELESS_LIST)
        # Every modern result may carry serverInfo in `_meta`, so tools/list supplies it when discover did not.
        if stateless is not None and stateless.payload is not None:
            server_info_candidates += _meta_server_info(stateless.payload)
        self.audit_data.server_info = self._first_parseable(Implementation, server_info_candidates)
        if stateless is not None:
            # On this path the probe is the tools listing (resources and prompts are never
            # listed). Record the attempt on the server's answer, not on a usable one: a
            # server that declares tools and does not answer tools/list must fail, not skip.
            if stateless.outcome in (ProbeOutcome.SUPPORTED, ProbeOutcome.UNSUPPORTED):
                self.audit_data.listings_attempted |= {"tools"}
            if stateless.payload is not None:
                self.audit_data.tools = self._tools_from_stateless_payload(stateless.payload)

    def _note_unread_discover(self, discover: ProbeResult | None) -> None:
        """Record a ``server/discover`` that was refused for a credential or throttled.

        What it would have said is unknown, so the rules that need it skip. A refusal also makes the audit partial;
        a throttled one is already reported as throttled.
        """
        if discover is None:
            return
        status = discover.details.get("http_status")
        gated = probe_gated(discover)
        self.audit_data.discover_unread = gated or status in THROTTLED_STATUSES
        if not gated:
            return
        gate = (
            f"HTTP {status}"
            if status in AUTH_GATED_STATUSES
            else f"JSON-RPC error {discover.details.get('error_code')}"
        )
        self.audit_data.partial = True
        self.audit_data.partial_reason = (
            f"Server refused server/discover with the provided credentials ({gate}); its capabilities and "
            "instructions were not scored — check that the credentials are valid."
            if has_credential(self.headers)
            else f"Server requires a credential for server/discover ({gate}); its capabilities and instructions "
            "were not scored — pass a credential to audit them."
        )

    def _record_stateless_tools_error(self, error: dict[str, Any]) -> None:
        """Record why the stateless tools catalog could not be read.

        The session listing's own failure stays the primary diagnostic, except a credential refusal: that says
        nothing about the catalog, and this answer does.
        """
        if self.audit_data.listing_errors.get("tools", {}).get("credential_refusal") is True:
            del self.audit_data.listing_errors["tools"]
        self.audit_data.listing_errors.setdefault("tools", error)

    def _tools_from_stateless_payload(self, payload: dict) -> "list[Tool] | None":
        """Parse the stateless ``tools/list`` payload into a catalog, or None.

        A malformed payload records a sanitized listing error (see
        ``_record_stateless_tools_error``).
        """
        from mcp_types import Tool

        # Containers below the payload root, inside the message's own two levels.
        if nesting_exceeds(payload, MAX_JSON_NESTING - 2):
            self._record_stateless_tools_error(
                {
                    "outcome": "invalid_response",
                    "page_index": 0,
                    "issues": [
                        {
                            "path": "/tools",
                            "reason": "nesting_too_deep",
                            "expected": f"JSON nested at most {MAX_JSON_NESTING} levels",
                        }
                    ],
                    "issues_total": 1,
                    "issues_omitted": 0,
                },
            )
            logger.info("Stateless tools/list response nests deeper than %d levels; not parsed", MAX_JSON_NESTING)
            return None
        raw_tools = payload.get("tools")
        if isinstance(raw_tools, list):
            # Retain the all-or-nothing catalog semantics while keeping
            # the failing item's catalog index in sanitized diagnostics.
            parsed_tools = []
            for index, raw_tool in enumerate(raw_tools):
                try:
                    parsed_tools.append(Tool.model_validate(raw_tool))
                except ValidationError as error:
                    self._record_stateless_tools_error(
                        {"page_index": 0, **validation_diagnostics(error, prefix=("tools", index))},
                    )
                    logger.info("Invalid tools catalog response from the stateless probe")
                    return None
            return parsed_tools
        # The probe outcome remains unsupported. Retain only the
        # field's shape, never the malformed catalog's raw value.
        missing = "tools" not in payload
        self._record_stateless_tools_error(
            {
                "outcome": "invalid_response",
                "page_index": 0,
                "issues": [
                    {
                        "path": "/tools",
                        "reason": "missing" if missing else "list_type",
                        "expected": "a required array" if missing else "an array",
                    }
                ],
                "issues_total": 1,
                "issues_omitted": 0,
            },
        )
        return None

    def _recover_tools_from_stateless_probe(self) -> None:
        """Audit the modern tools catalog when the legacy session listing failed or broke off.

        A dual-era server may serve ``tools/list`` on the stateless lifecycle
        and refuse it on the negotiated legacy session (a tool with an output
        schema the older revision forbids does exactly that), or serve it only
        up to a broken page. The tools rules then judge the catalog the server
        does serve whole, on the revision it was served on; the legacy failure
        stays in ``listing_errors`` for the capability rule, which still fails
        when the negotiated session served nothing at all.
        """
        if "tools" not in self.audit_data.listings_attempted:
            return
        legacy_partial = self.audit_data.tools is not None
        if legacy_partial and "tools" not in self.audit_data.incomplete_listings:
            return
        probes = self.audit_data.probes or {}
        stateless = probes.get(PROBE_STATELESS_LIST)
        # A result without a tools array is still read when the server speaks the modern lifecycle, so that it is
        # reported as an invalid catalog. From a legacy-only server it says nothing about the catalog.
        if stateless is None or stateless.payload is None or probe_gated(stateless):
            return
        if stateless.outcome is not ProbeOutcome.SUPPORTED and not has_modern_support(probes):
            return
        # Without the mandatory resultType completeness stays unproven (the
        # readiness_2026_result_type rule reports the omission itself); an
        # incomplete session catalog is only ever replaced by a complete one.
        complete = stateless.details.get("result_type") == "complete"
        if legacy_partial and not complete:
            return
        tools = self._tools_from_stateless_payload(stateless.payload)
        if tools is None:
            return
        version = (DRAFT or LATEST).version
        self.audit_data.tools = tools
        self.audit_data.catalog_versions["tools"] = version
        if complete:
            # The legacy listing marked the catalog incomplete; a complete
            # modern result replaces it whole, so completeness rules may judge it.
            self.audit_data.incomplete_listings -= {"tools"}
        logger.info(
            "Legacy tools/list %s; auditing the %d tool(s) served on the %s stateless lifecycle instead",
            "was incomplete" if legacy_partial else "failed",
            len(tools),
            version,
        )

    @staticmethod
    def _parse_payload_model(model: type, value: object):
        """Validate a probe-payload fragment into an MCP model, or None."""
        if not isinstance(value, dict):
            return None
        try:
            return model.model_validate(value)
        except ValidationError:
            logger.info("Could not parse %s from probe payload: invalid response", model.__name__)
            return None

    def _skipped_for_unread_session_data(self, rule: BaseRule) -> bool:
        """Whether a rule must be skipped because the audit opened no session and could not read what one supplies.

        That is a partial audit without a session, or an unread ``server/discover``. Such an audit never collected
        session data, so any rule whose every
        ``@requires_*`` field went uncollected (all ``None``) cannot judge and
        must be skipped as insufficient-data — otherwise it would pass or fail
        the server on absent data (e.g. the error-response rules auto-pass on a
        missing observation, inflating the partial score). Rules that still
        have data to work with (e.g. TLS, which has the url) run normally, and
        full-data rules (auth-posture) gate themselves via skip_reason.
        """
        if self.audit_data.session_protocol_version is not None:
            return False
        if not (self.audit_data.partial or self.audit_data.discover_unread):
            return False
        names = self._required_fields(rule)
        if not names or "full_data" in names:
            return False
        missing = {name for name in names if getattr(self.audit_data, name, None) is None}
        # A field that server/discover would have supplied is unknown, whatever else the rule could read.
        if self.audit_data.discover_unread and missing & DISCOVER_FIELDS:
            return True
        return len(missing) == len(set(names))

    @staticmethod
    def _required_fields(rule: BaseRule) -> tuple[str, ...]:
        """Return the AuditData field names a rule's ``check`` declared via ``@requires_*``."""
        requires = getattr(rule.check, "_requires", None)
        return (requires,) if isinstance(requires, str) else tuple(requires or ())

    def _evidence_spans_lifecycles(self, rule: BaseRule) -> bool:
        """Whether a rule would compare a recovered catalog with session-only evidence.

        A catalog recovered from the stateless lifecycle and the fields the
        legacy ``initialize`` returned describe two lifecycles the server may
        configure differently, so a rule needing both cannot judge either.
        """
        names = set(self._required_fields(rule))
        recovered = {name for name in names if name in self.audit_data.catalog_versions}
        return bool(recovered) and bool(names - recovered)

    def _applicability_version(self, rule: BaseRule) -> str | None:
        """Return the protocol revision a rule's evidence was observed on.

        Modern probe evidence is judged on the latest revision. A catalog
        recovered from the stateless lifecycle is judged on the revision it
        was served on, not the session's — a rule scoped to the older
        revision must not fail a shape the newer one allows. Everything else
        is judged on the negotiated version.
        """
        if rule.uses_modern_probe_evidence and self.era in (Era.MODERN, Era.DUAL):
            return LATEST.version
        for name in self._required_fields(rule):
            if name in self.audit_data.catalog_versions:
                return self.audit_data.catalog_versions[name]
        return self.audit_data.protocol_version

    def _rules_for_target(self) -> list[BaseRule]:
        """Return the rules that apply to the kind of target this run audited.

        A package audit and a server audit judge different things, so they run
        disjoint rule sets rather than one set with half of it skipped. Listing
        six ``not-applicable`` packaging skips on every HTTPS report would be
        noise — the server has no package and never could — and the reverse
        holds for a package, which has no session, transport or TLS to judge.

        The two scores therefore share no denominator, which is the honest
        result: a package audit says how well a server is *published*, not
        whether it speaks MCP.
        """
        auditing_package = self.audit_data.package is not None
        return [rule for rule in self.rules if (rule.group_name == PACKAGING_GROUP) == auditing_package]

    def _run_all_rules(self) -> None:
        """Execute all applicable audit rules and update the audit score.

        Iterates through all rules, executes each one, logs the results,
        and updates the overall audit score based on rule severity and pass/fail status.

        Rules whose spec-version range excludes the server's negotiated
        protocol version — or whose skip_reason reports missing/redundant
        observations — are skipped: they contribute to neither score nor
        max_score, and are recorded in skipped_rules so the report shows they
        were considered.

        Rules in the READINESS_GROUP score on the separate readiness axis
        (readiness_score/readiness_max); everything else scores on the main axis.
        A separator line is logged before the first readiness rule so the two
        sections are visually distinct in the streamed output.

        A rule that raises is recorded in skipped_rules with reason
        ``rule-error``, and the remaining rules still run.
        """
        # Every entry point collects before it runs the rules, so this ends the run's throttle accounting.
        self.throttle_interruptions = interruptions_since(self._throttle_mark)
        # Readiness promotion (methodology.mdx): a server on the modern lifecycle has its
        # readiness rules counted in the main score; legacy-only servers keep them
        # informative. Partial audits are never promoted.
        self.readiness_promoted = self.era in (Era.MODERN, Era.DUAL) and not self.audit_data.partial

        readiness_header_emitted = False
        for rule in sorted(self._rules_for_target(), key=rule_sort_key):
            if rule.group_name == READINESS_GROUP and not readiness_header_emitted:
                readiness_header_emitted = True
                logger.info("")
                logger.info(
                    "🔭 Readiness checks for MCP %s (%s):",
                    (DRAFT or LATEST).version,
                    "counted in the main score — modern-lifecycle server"
                    if self.readiness_promoted
                    else "informative — not part of the main score",
                )

            # Rule code runs in skip_reason() as well as check(), so both sit inside the guard.
            try:
                skip_reason = self._skip_reason(rule)
                if skip_reason is not None:
                    logger.info("⏭️ Skipping rule '%s': %s", rule.rule_id, skip_reason)
                    self._record_skip(rule, skip_reason)
                    continue
                res: RuleResult = rule.check(self.audit_data)
            except Exception as exc:  # noqa: BLE001 — one broken rule must not abort the audit
                # The exception text may repeat server data, so only its type is logged.
                logger.warning("⚠️ Rule '%s' could not run: internal error (%s)", rule.rule_id, type(exc).__name__)
                self._record_skip(rule, SKIP_REASON_RULE_ERROR)
                continue
            res.rule_id = rule.rule_id
            if rule.basis and (res.details is None or "basis" not in res.details):
                res.details = {**(res.details or {}), "basis": rule.basis}
            self._apply_rerank(res)
            logger.info(res.message)
            self._log_guidance(res)

            if rule.group_name == READINESS_GROUP:
                self.readiness_max += res.severity.value
                if res.passed:
                    self.readiness_score += res.severity.value
                self.readiness_results.append(res)
                if self.readiness_promoted:
                    # Same points also count toward the main score; the
                    # readiness sub-report stays populated as the transparent
                    # breakdown of this share of the score.
                    self.max_score += res.severity.value
                    if res.passed:
                        self.score += res.severity.value
            else:
                self.max_score += res.severity.value
                if res.passed:
                    self.score += res.severity.value
                self.results.append(res)

    def _record_skip(self, rule: BaseRule, reason: str) -> None:
        """Record *rule* in skipped_rules with *reason*."""
        self.skipped_rules.append(
            SkippedRule(rule_id=rule.rule_id, rule_name=rule.rule_name, reason=reason, group_name=rule.group_name)
        )

    def _skip_reason(self, rule: BaseRule) -> str | None:
        """Return why *rule* must not run on this audit, or None when it should run."""
        if not rule.applies_to(self._applicability_version(rule)):
            return SKIP_REASON_NOT_APPLICABLE
        if self._skipped_for_unread_session_data(rule) or self._evidence_spans_lifecycles(rule):
            return SKIP_REASON_INSUFFICIENT_DATA
        skip_reason = rule.skip_reason(self.audit_data)
        # A rule the configuration turned off does not run. Checked last so
        # a canonical reason wins when both apply: the report should say
        # why the engine could not judge, not merely that nobody asked.
        if skip_reason is None and self._disabled_by_config(rule):
            return SKIP_REASON_DISABLED_BY_CONFIG
        return skip_reason

    def _disabled_by_config(self, rule: BaseRule) -> bool:
        return (
            self.config is not None
            and rule.rule_id in self.config.overrides
            and self.config.overrides[rule.rule_id] is None
        )

    @staticmethod
    def _log_guidance(res: RuleResult) -> None:
        """Render bounded failure evidence without changing result or scoring state."""
        if not res.passed and res.suggested_fix:
            logger.info("  Fix: %s", res.suggested_fix)
            for issue in (res.details or {}).get("issues", []):
                location = entity_label(issue.get("entity_kind"))
                if issue.get("entity_index") is not None:
                    location += f" index {issue['entity_index']}"
                logger.info(
                    "  %s · %s · expected %s",
                    location,
                    json.dumps(issue.get("path", "path omitted"))[1:-1],
                    issue.get("expected"),
                )

            for issue in (res.details or {}).get("collection_error", {}).get("issues", []):
                logger.info(
                    "  Response %s · expected %s",
                    json.dumps(issue.get("path", "path omitted"))[1:-1],
                    issue.get("expected"),
                )

    def _apply_rerank(self, res: RuleResult) -> None:
        """Give a result its configured severity, recording the rule's own in ``details``.

        The configured severity is what the result earns and what it adds to
        the maximum: re-ranking is a change of weight, nothing else. The
        default is kept in ``details.severity_default`` so a report is
        self-explaining without the configuration file beside it.
        """
        if self.config is None:
            return
        configured = self.config.overrides.get(res.rule_id)
        if configured is None or configured == res.severity:
            return
        self.config_defaults[res.rule_id] = res.severity
        res.details = {**(res.details or {}), "severity_default": res.severity.name}
        res.severity = configured

    def config_gate_failures(self) -> list[str]:
        """Return the rule ids whose failed result is at or above the configured ``[gate] fail_on`` threshold.

        Empty when no gate is configured. Only results that count toward the
        main score can trip the gate: readiness results are included only when
        this run promoted them, matching how ``--fail-under`` treats them; the
        informative axis never fails a build.
        """
        if self.config is None or self.config.fail_on is None:
            return []
        return [res.rule_id for res in self.failed_at_or_above(self.config.fail_on)]

    def failed_at_or_above(self, threshold: RuleSeverity) -> list[RuleResult]:
        """Return the failed results that count toward the main score with a severity at or above *threshold*.

        Readiness results count only when this run promoted them into the main
        score, as ``--fail-under`` treats them. Severities are the configured
        ones, so a re-ranked rule is judged at its new level.
        """
        counted = list(self.results)
        if self.readiness_promoted:
            counted.extend(self.readiness_results)
        return [res for res in counted if not res.passed and res.severity >= threshold]

    def blocking_failures(self) -> list[dict]:
        """Return the counted HIGH and CRITICAL failures, most severe first, for the report's ``blocking_failures``."""
        failed = sorted(self.failed_at_or_above(BLOCKING_SEVERITY), key=lambda res: -res.severity)
        return [{"rule_id": res.rule_id, "rule_name": res.rule_name, "severity": res.severity.name} for res in failed]

    def _config_report(self, config: RuleConfig) -> dict:
        """Build the additive ``config`` block: what was applied, so a configured score explains itself."""
        by_id = {rule.rule_id: rule for rule in self.rules}
        reranked = {}
        for rule_id, severity in config.reranked.items():
            default = self.config_defaults.get(rule_id)
            if default is None and rule_id in by_id:
                default = by_id[rule_id].severity
            reranked[rule_id] = {"from": default.name if default is not None else None, "to": severity.name}
        block: dict = {
            "source": config.source,
            "sha256": config.sha256,
            "disabled": list(config.disabled),
            "reranked": reranked,
            "unknown": list(config.unknown),
        }
        if config.fail_on is not None:
            block["gate"] = {"fail_on": config.fail_on.name, "failed": self.config_gate_failures()}
        return block

    async def _collect_transport_metadata(self) -> None:
        """Collect transport and connection metadata from the MCP client.

        Populates audit data with:
        - Transport type (STDIO, HTTP, SSE)
        - URL (for HTTP/SSE connections)
        - TLS information (for HTTPS connections)
        - Connection timing

        This data is used by security and transport audit rules.
        """
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        # Collect transport metadata from client
        self.audit_data.transport_type = self.mcp_client.transport_type
        self.audit_data.url = self.mcp_client.url
        self.audit_data.connection_time_ms = self.mcp_client.connection_time_ms

        # For HTTPS connections, check TLS
        if self.mcp_client.url and self.mcp_client.url.startswith("https://"):
            # If we successfully connected via HTTPS, TLS is verified
            # (httpx would have failed the connection if cert validation failed)
            self.audit_data.tls_verified = True
            self.audit_data.tls_version = await self._probe_tls_version(self.mcp_client.url)
        elif self.mcp_client.url and self.mcp_client.url.startswith("http://"):
            self.audit_data.tls_verified = False
            self.audit_data.tls_version = None

    @staticmethod
    async def _probe_tls_version(url: str) -> str | None:
        """Probe the TLS version negotiated with an HTTPS server.

        Opens a short-lived TLS connection to the server and reads the
        negotiated protocol version (e.g. "TLSv1.3") from the SSL object.

        Returns:
            The negotiated TLS version string, or None if it could not be
            determined (the TLS rules treat an unknown version leniently).

        """
        parsed = urlparse(url)
        host = parsed.hostname
        if host is None:
            return None
        port = parsed.port or 443

        writer = None
        try:
            context = ssl.create_default_context()
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context),
                timeout=TLS_PROBE_TIMEOUT_S,
            )
            ssl_object = writer.get_extra_info("ssl_object")
            return ssl_object.version() if ssl_object is not None else None
        except Exception as e:  # noqa: BLE001 — probe failure must not abort the audit
            logger.info("Could not probe TLS version for %s: %s", url, e)
            return None
        finally:
            if writer is not None:
                writer.close()

    async def _collect_probes(self) -> None:
        """Run the sessionless probes and store their observations.

        Probes observe spec behaviors outside the negotiated session (e.g.
        2026-07-28 stateless-lifecycle support) — see mcpscore.probes.

        Both transports are probed. The modern lifecycle is stateless, so
        "does this server speak 2026-07-28?" is a JSON-RPC question, not an
        HTTP one, and a stdio server answers it perfectly well; only the
        probes whose subject is an HTTP construct stay NOT_APPLICABLE there.
        A stdio audit that could not be probed at all (the connection failed,
        or a test injected a bare client without launch parameters) records
        NOT_APPLICABLE for everything, so rules can still distinguish "not
        probed" from "not collected". Retained parameters alone do not prove
        a connection: modern-only fallback owns failed-connect probing.
        """
        url = self.audit_data.url
        if url is not None and url.startswith(("http://", "https://")):
            self.audit_data.probes = await run_all_probes(url, headers=self.headers)
            return

        stdio_params = self.mcp_client.stdio_params if self.mcp_client is not None else None
        if self.audit_data.transport_type is MCPTransportType.STDIO and stdio_params is not None:
            self.audit_data.probes = await run_stdio_probes(stdio_params)
            return

        self.audit_data.probes = not_applicable_results(reason="no probeable transport was established")

    async def _collect_session_cursor_probes(self) -> None:
        """Replace stateless cursor probes with observations from the live session.

        Stateful legacy servers cannot validate a cursor before initialization,
        while modern-only servers have no SDK session. The sessionless probe
        runner covers the latter; this phase makes the same evidence fair for
        legacy and dual-era audits by using their established session.
        """
        capabilities = self.audit_data.capabilities
        probes = self.audit_data.probes
        probe_runner = getattr(self.mcp_client, "probe_invalid_cursors", None)
        if capabilities is None or probes is None or probe_runner is None:
            return

        requested: dict[str, str] = {}
        if capabilities.tools is not None:
            requested["tools"] = PROBE_TOOLS_INVALID_CURSOR
        if capabilities.resources is not None:
            requested["resources"] = PROBE_RESOURCES_INVALID_CURSOR
            requested["resource_templates"] = PROBE_RESOURCE_TEMPLATES_INVALID_CURSOR
        if capabilities.prompts is not None:
            requested["prompts"] = PROBE_PROMPTS_INVALID_CURSOR
        if requested:
            probes.update(await probe_runner(requested))

    async def _collect_init_result(self) -> None:
        """Collect initialization data from the MCP server.

        Retrieves the server's initialization result and populates the audit data
        with protocol version, server info, capabilities, and instructions.

        This data is then used by all audit rules to perform their checks.
        """
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        init_result: InitializeResult | None = await self.mcp_client.initialize()
        if init_result is None:
            logger.error("No Init Result to audit")
            return
        else:
            protocol_version = str(init_result.protocol_version)
            self.audit_data.protocol_version = protocol_version
            self.audit_data.session_protocol_version = protocol_version
            self.audit_data.server_info = init_result.server_info
            self.audit_data.capabilities = init_result.capabilities
            self.audit_data.instructions = init_result.instructions

    def _capture_listing_completeness(self, listing: str) -> None:
        """Record whether THIS audit's fetch of ``listing`` was complete.

        Reads only the just-attempted listing from the client's cumulative
        ``incomplete_listings`` set: a client reused across audits may carry
        markers for listings this audit never fetched (e.g. the capability is
        absent on this server), and those must not leak into the report or
        skip uniqueness rules without cause.
        """
        errors = getattr(self.mcp_client, "listing_errors", {})
        if isinstance(errors, dict) and listing in errors:
            self.audit_data.listing_errors[listing] = deepcopy(errors[listing])
        if listing in getattr(self.mcp_client, "incomplete_listings", frozenset()):
            self.audit_data.incomplete_listings |= {listing}

    async def _collect_tools(self) -> None:
        """Collect the list of Tools from the MCP server.

        Retrieves the server's Tools and populates the audit data with
        information about them.

        This data is then used by all audit rules to perform their checks.
        """
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        self.audit_data.listings_attempted |= {"tools"}
        tools: list[Tool] | None = await self.mcp_client.list_tools()
        self._capture_listing_completeness("tools")
        if tools is None:
            logger.error("No Tools to audit")
            return
        else:
            self.audit_data.tools = tools

    async def _collect_resources(self) -> None:
        """Collect the list of Resources from the MCP server.

        Retrieves the server's Resources and populates the audit data with
        information about them.

        This data is then used by all audit rules to perform their checks.
        """
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        self.audit_data.listings_attempted |= {"resources"}
        resources: list[Resource] | None = await self.mcp_client.list_resources()
        self._capture_listing_completeness("resources")
        if resources is None:
            logger.error("No Resources to audit")
            return
        else:
            self.audit_data.resources = resources

    async def _collect_prompts(self) -> None:
        """Collect the list of Prompts from the MCP server.

        Retrieves the server's Prompts and populates the audit data with
        information about them.

        This data is then used by all audit rules to perform their checks.
        """
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        self.audit_data.listings_attempted |= {"prompts"}
        prompts: list[Prompt] | None = await self.mcp_client.list_prompts()
        self._capture_listing_completeness("prompts")
        if prompts is None:
            logger.error("No prompts to audit")
            return
        else:
            self.audit_data.prompts = prompts

    async def _collect_resource_templates(self) -> None:
        """Collect the complete resource-template catalog from the MCP server."""
        if self.mcp_client is None:
            logger.error("No MCP client to audit")
            return

        listing = "resource_templates"
        self.audit_data.listings_attempted |= {listing}
        templates: list[ResourceTemplate] | None = await self.mcp_client.list_resource_templates()
        self._capture_listing_completeness(listing)
        if templates is None:
            logger.error("No resource templates to audit")
            return
        self.audit_data.resource_templates = templates

    async def _collect_apps(self) -> None:
        """Read the ``ui://`` resources the server's tools point at (MCP Apps), on the lifecycle that listed them.

        Tools recovered from the stateless catalog are read there too, so pointers and reads match.
        """
        if self.mcp_client is None or not pointer_targets(self.audit_data.tools):
            return
        if "tools" in self.audit_data.catalog_versions:
            url = self.audit_data.url
            target = url if url and url.startswith(("http://", "https://")) else self.mcp_client.stdio_params
            if target is not None:
                await self._collect_apps_stateless(target)
                return
        self.audit_data.apps = await collect_apps(self.mcp_client, self.audit_data.tools)

    async def _collect_apps_stateless(self, target: str | StdioServerParameters) -> None:
        """Read the tools' ``ui://`` resources on the stateless lifecycle, for a server with no session to call."""
        if not pointer_targets(self.audit_data.tools):
            return
        try:
            async with stateless_session(target, self.headers) as session:
                self.audit_data.apps = await collect_apps(session, self.audit_data.tools)
        except Exception as exc:  # noqa: BLE001 — a lost connection leaves the apps rules without data
            logger.warning("Could not read MCP Apps UI resources on the stateless lifecycle (%s)", type(exc).__name__)

    async def _collect_skills(self) -> None:
        """Collect Skills extension evidence when the server declares the extension (SEP-2640)."""
        settings = declared_settings(self.audit_data.capabilities)
        if settings is None or self.mcp_client is None:
            return
        self.audit_data.skills = await collect_skills(self.mcp_client, settings)

    async def _collect_skills_stateless(self, target: str | StdioServerParameters) -> None:
        """Collect Skills evidence on the stateless lifecycle for a server with no session to call."""
        settings = declared_settings(self.audit_data.capabilities)
        if settings is None:
            return
        try:
            async with stateless_session(target, self.headers) as session:
                self.audit_data.skills = await collect_skills(session, settings, stateless=True)
        except Exception as exc:  # noqa: BLE001 — a lost connection leaves the skills rules without data
            logger.warning("Could not collect skills on the stateless lifecycle (%s)", type(exc).__name__)

    async def _collect_stateless_skills_listing(self) -> None:
        """Read one stateless ``skills/list`` page of a dual-era HTTP server for its caching attributes.

        The skills were collected over the legacy session, whose results carry no ``ttlMs``/``cacheScope``;
        the readiness check needs a listing from the lifecycle that requires them.
        """
        evidence = self.audit_data.skills
        url = self.audit_data.url
        if evidence is None or evidence.stateless or self.era is not Era.DUAL:
            return
        if not url or not url.startswith(("http://", "https://")):
            return
        if self._discover_skills_settings() is None:
            # The lifecycles may expose different capabilities: a stateless refusal is legitimate without it.
            return
        try:
            async with stateless_session(url, self.headers) as session:
                hints, evidence.stateless_count, evidence.stateless_whole = await stateless_first_page(session)
                evidence.stateless_list = hints
        except Exception as exc:  # noqa: BLE001 — the readiness check then has nothing to judge
            logger.warning("Could not list skills on the stateless lifecycle (%s)", type(exc).__name__)

    async def _collect_discover_declared_skills(self) -> None:
        """Collect the skills of a dual-era server that declares the extension only in ``server/discover``.

        The 2025-11-25 ``initialize`` result has no ``extensions`` field, so such a server's session never
        declares it. Its skills are collected and judged on the stateless lifecycle that declared them; a session
        that declared the extension keeps its own evidence.
        """
        if self.audit_data.skills is not None or self.era is not Era.DUAL or self.mcp_client is None:
            return
        settings = self._discover_skills_settings()
        url = self.audit_data.url
        target = url if url and url.startswith(("http://", "https://")) else self.mcp_client.stdio_params
        if settings is None or target is None:
            return
        self.audit_data.skills = await self._collect_skills_on(target, settings)

    async def _collect_skills_on(
        self, target: str | StdioServerParameters, settings: dict[str, Any]
    ) -> SkillsEvidence | None:
        """Collect skills on the stateless lifecycle, or return None when it could not be reached."""
        try:
            async with stateless_session(target, self.headers) as session:
                return await collect_skills(session, settings, stateless=True)
        except Exception as exc:  # noqa: BLE001 — the other lifecycle's evidence stands
            logger.warning("Could not collect skills on the stateless lifecycle (%s)", type(exc).__name__)
            return None

    def _discover_skills_settings(self) -> dict[str, Any] | None:
        """Return the Skills extension settings ``server/discover`` declared, or None when it did not declare it."""
        from mcp_types import ServerCapabilities

        discover = (self.audit_data.probes or {}).get(PROBE_DISCOVER)
        payload = discover.payload if discover is not None and isinstance(discover.payload, dict) else {}
        capabilities = self._parse_payload_model(ServerCapabilities, payload.get("capabilities"))
        return None if capabilities is None else declared_settings(capabilities)

    def get_audit_report(self) -> dict:
        """Generate a machine-readable report of the full audit.

        Returns:
            Dictionary containing:
            - score: Achieved audit score
            - max_score: Maximum possible score
            - summary: Aggregate pass/fail counts (see get_audit_summary)
            - results: Per-rule results keyed by stable rule_id
              (see RuleResult.to_dict)
            - skipped_rules: Rules considered but not executed (with reason),
              e.g. rules outside the server's spec-version range
            - listing_errors: Detached, sanitized collection diagnostics keyed by listing name.
            - incomplete_listings: Listings (tools/resources/prompts) whose
              pagination did not complete, so completeness-dependent rules
              were skipped
            - server_info: Server name and version observed during discovery
              or initialization, or None when unavailable
            - spec: Negotiated/latest/readiness-target spec versions and the
              observed lifecycle era (legacy / modern / dual-era)
            - readiness: Independent readiness score for the next spec
              revision, with its per-rule results and the counted_in_main flag
            - enterprise_managed_auth: Whether the authorization server
              advertises the ID-JAG grant (not scored), or None without its metadata
            - credential_challenge: The non-standard credential refusal an
              anonymous request received (not scored), or None

        """
        report: dict = {
            "score": self.score,
            "max_score": self.max_score,
            # True when the audit sent an Authorization credential (--token or
            # an explicit Authorization --header). Other custom headers (e.g.
            # tracing) do not mark the audit authenticated. Only the flag is
            # reported — header values are never included.
            "authenticated": has_authorization_credential(self.headers),
            # A partial audit ran without a server session, or with a session whose
            # tools/list was refused for a credential: rules that need what the
            # gate hides were skipped as insufficient-data. The score is NOT comparable to
            # a full audit's — partial_reason says why.
            "partial": self.audit_data.partial,
            "partial_reason": self.audit_data.partial_reason,
            # Listings whose pagination failed part-way (error, cursor loop, or
            # page bound): their items were judged, but completeness-dependent
            # rules were skipped as insufficient-data.
            # Probes and listings left unobserved because the server kept throttling
            # (408/429/503); None when nothing was. The score covers what was observed.
            "throttled": self.throttled_report(),
            "incomplete_listings": sorted(self.audit_data.incomplete_listings),
            "listing_errors": deepcopy(self.audit_data.listing_errors),
            # Keep this deliberately narrower than the SDK's Implementation
            # model. Reports need stable server identity for baselines; copying
            # the whole model would silently grow the public schema and could
            # embed large icon data or future vendor fields.
            "server_info": (
                {
                    "name": self.audit_data.server_info.name,
                    "version": self.audit_data.server_info.version,
                }
                if self.audit_data.server_info is not None
                else None
            ),
            # Present only for a package audit (mcpscore --package), and its
            # presence is the marker that this report's score comes from the
            # packaging rules alone — a different denominator from a server
            # audit's, since the two rule sets are disjoint.
            "package": self._package_report(),
            # Facts about a server's skills that the score leaves out; None when it declares no skills.
            "skills": report_evidence(skills_report(self.audit_data.skills)) if self.audit_data.skills else None,
            # Size of the tool list as a model sees it; None when no tool was listed.
            "catalog_cost": catalog_cost(
                self.audit_data.tools,
                self.audit_data.instructions,
                complete="tools" not in self.audit_data.incomplete_listings,
            ),
            "enterprise_managed_auth": self._enterprise_managed_auth_report(),
            "credential_challenge": self._credential_challenge_report(),
            "summary": self.get_audit_summary(),
            "blocking_failures": self.blocking_failures(),
            "results": [res.to_dict() for res in self.results],
            "skipped_rules": [s.to_dict() for s in self.skipped_rules],
            "spec": {
                "negotiated_version": report_evidence(self.audit_data.protocol_version),
                "session_protocol_version": report_evidence(self.audit_data.session_protocol_version),
                "latest_version": LATEST.version,
                "readiness_target": (DRAFT or LATEST).version,
                "era": self.era.value if self.era is not None else None,
                # Catalogs judged on a revision other than the negotiated one
                # (recovered from the stateless lifecycle after the legacy
                # listing failed), keyed by listing name.
                "catalog_versions": dict(self.audit_data.catalog_versions),
            },
            "readiness": {
                "score": self.readiness_score,
                "max_score": self.readiness_max,
                # True when this server negotiates the modern lifecycle and
                # these points are included in the top-level score/max_score
                # (never true for partial audits).
                "counted_in_main": self.readiness_promoted,
                "results": [res.to_dict() for res in self.readiness_results],
                "assessed": len(self.readiness_results),
                "skipped": sum(1 for s in self.skipped_rules if s.group_name == READINESS_GROUP),
                "total": len(self.readiness_results)
                + sum(1 for s in self.skipped_rules if s.group_name == READINESS_GROUP),
            },
        }
        # Present only when a configuration was applied, so an unconfigured
        # report is byte-identical to one from an engine without this feature.
        if self.config is not None:
            report["config"] = self._config_report(self.config)
        # A server may echo a supplied credential in any text it returns.
        return redact_tree(report, self.headers)

    def _enterprise_managed_auth_report(self) -> dict | None:
        """Report whether the authorization server advertises the ID-JAG grant, without scoring it.

        Enterprise-managed authorization is an opt-in MCP extension, so not advertising it is
        never a defect. Returns None when no authorization server metadata was found.
        """
        probe = (self.audit_data.probes or {}).get(PROBE_AUTH_METADATA)
        if probe is None or probe.details.get("auth_server_metadata_present") is not True:
            return None
        advertised = probe.details.get("auth_server_id_jag_profile") is True
        jwt_bearer = probe.details.get("auth_server_jwt_bearer_grant") is True
        return {
            "authorization_server": report_evidence(probe.details.get("auth_server_issuer")),
            "id_jag_advertised": advertised,
            "jwt_bearer_grant": jwt_bearer,
            "issue": (
                "authorization_grant_profiles_supported lists the ID-JAG profile, but grant_types_supported "
                "does not include urn:ietf:params:oauth:grant-type:jwt-bearer, which an ID-JAG token request uses"
                if advertised and not jwt_bearer
                else None
            ),
            "basis": (
                "draft-ietf-oauth-identity-assertion-authz-grant-06 §7.2 (Resource Authorization Server "
                "Metadata); MCP Enterprise-Managed Authorization 2026-07-28 §6 (Discovery)"
            ),
        }

    def throttled_report(self) -> dict | None:
        """Count what throttling left unobserved, and the statuses; None if nothing was.

        ``interrupted`` counts requests a deadline cut off while they waited to retry, or retried, a throttled answer.
        """
        statuses: set[int] = set()
        probes = 0
        for result in (self.audit_data.probes or {}).values():
            status = result.details.get("http_status")
            if result.outcome is ProbeOutcome.ERROR and status in THROTTLED_STATUSES:
                probes += 1
                statuses.add(status)
        listings: list[str] = []
        for name, error in self.audit_data.listing_errors.items():
            if error.get("http_status") in THROTTLED_STATUSES:
                listings.append(name)
                statuses.add(error["http_status"])
        skills = self.audit_data.skills
        if skills is not None:
            errors = (skills.list_error, skills.list_page_error, (skills.stateless_list or {}).get("error"))
            throttled = [error["http_status"] for error in errors if error and error.get("outcome") == "throttled"]
            if throttled:
                listings.append("skills")
                statuses.update(throttled)
        calls = 0
        for status in self._extension_call_statuses():
            if status in THROTTLED_STATUSES:
                calls += 1
                statuses.add(status)
        # Every request passes the pacer, so this also catches a cut-off retry no check could attribute.
        interrupted = len(self.throttle_interruptions)
        statuses.update(self.throttle_interruptions)
        if not probes and not listings and not calls and not interrupted:
            return None
        return {
            "probes": probes,
            "listings": sorted(listings),
            "calls": calls,
            "interrupted": interrupted,
            "statuses": sorted(statuses),
        }

    def _extension_call_statuses(self) -> list[int | None]:
        """Return the HTTP status of each failed skills and MCP Apps call after the listings."""
        errors: list[dict[str, Any] | None] = []
        if (skills := self.audit_data.skills) is not None:
            errors += [get.error for get in skills.gets]
            errors += [skills.unknown_get.error] if skills.unknown_get is not None else []
            errors += [read.error or read.page_error for read in skills.directory_reads]
            errors += [{"http_status": file.http_status} for file in skills.files.values()]
        if (apps := self.audit_data.apps) is not None:
            errors += [read.error for read in apps.reads.values()]
        return [error.get("http_status") for error in errors if error]

    def _credential_challenge_report(self) -> dict | None:
        """Report a credential refusal sent as a JSON-RPC error instead of HTTP 401/403, without scoring it.

        MCP authorization is optional, so the challenge is allowed; spec-following clients cannot
        recognise it, and users must configure the credential by hand. None when the anonymous
        request was not refused this way.
        """
        probe = (self.audit_data.probes or {}).get(PROBE_UNAUTHENTICATED)
        if probe is None:
            return None
        status = probe.details.get("http_status")
        error = {"code": probe.details.get("error_code"), "message": probe.details.get("error_message")}
        if status in AUTH_GATED_STATUSES or not credential_refused(probe.details):
            return None
        return {
            "http_status": status,
            **challenge_summary(error, self.headers),
            "basis": "MCP Authorization 2025-11-25 §Protocol Requirements (authorization is OPTIONAL)",
        }

    def _package_report(self) -> dict | None:
        """Serialize the audited package coordinate and what the registry said.

        Deliberately narrower than PackageMetadata: the report carries identity
        and the facts the rules judged, not the publisher's full document. A
        packument can be megabytes, and copying it would grow the public report
        schema by everything npm chooses to add.
        """
        package = self.audit_data.package
        if package is None:
            return None
        return {
            "registry": package.coordinate.registry.value,
            "identifier": package.coordinate.identifier,
            "requested_version": package.coordinate.version,
            "resolved_version": package.resolved_version,
            "outcome": package.outcome.value,
            "error": package.error,
            "repository_url": package.repository_url,
            "license": package.license,
            "published_at": (package.published_at.isoformat() if package.published_at is not None else None),
            "withdrawn": package.yanked,
            # Metadata only: a package audit never downloads or executes the
            # package, so this score judges publishing, not protocol behavior.
            "executed": False,
        }

    def get_audit_summary(self) -> dict:
        """Generate a comprehensive summary of the audit results.

        Returns:
            Dictionary containing:
            - total: Total number of main-axis rules executed
            - passed: Number of main-axis rules that passed
            - failed: Number of main-axis rules that failed
            - skipped: Number of main-axis rules considered but not executed
              (readiness-group skips are counted in the report's readiness
              section instead, keeping the summary internally consistent)
            - by_severity: Breakdown by severity level (CRITICAL, HIGH, MEDIUM, LOW)
              with counts for total, passed, and failed rules in each category

        """
        return {
            "total": len(self.results),
            "passed": sum(1 for r in self.results if r.passed),
            "failed": sum(1 for r in self.results if not r.passed),
            "skipped": sum(1 for s in self.skipped_rules if s.group_name != READINESS_GROUP),
            "by_severity": {
                severity.name: {
                    "total": sum(1 for r in self.results if r.severity == severity),
                    "passed": sum(1 for r in self.results if r.severity == severity and r.passed),
                    "failed": sum(1 for r in self.results if r.severity == severity and not r.passed),
                }
                for severity in RuleSeverity
            },
        }
