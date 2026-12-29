"""Command-line interface for mcpscore."""

from __future__ import annotations

import argparse
import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
import json
import logging
import os
from pathlib import Path
import sys
from typing import TYPE_CHECKING, Any, NoReturn

from httpx2 import SSEError

from mcpscore import MCPAuditor, MCPClient, StdioCommand
from mcpscore.config import ConfigError, RuleConfig
from mcpscore.credential_challenge import challenge_summary, has_credential, redact_tree
from mcpscore.enums import ConnectionErrorReason
from mcpscore.junit import build_junit, junit_text
from mcpscore.mcp_client import LISTING_METHODS
from mcpscore.pacing import DEFAULT_MAX_WAIT_S, start_throttle_pacing
from mcpscore.packages import InvalidCoordinateError, PackageCoordinate
from mcpscore.probes import PROBE_UNAUTHENTICATED, credential_refused, failure_cause, observed_auth_status
from mcpscore.report_evidence import evidence_preview
from mcpscore.rules.base import RuleSeverity
from mcpscore.sarif import build_sarif
from mcpscore.smoke import CHECK_SAMPLE_ARGUMENTS, SmokeReport, SmokeVerdict, run_smoke_checks
from mcpscore.smoke_filesystem import (
    CHECK_FILESYSTEM_BOUNDARY,
    FS_ROOT_PLACEHOLDER,
    FilesystemFixture,
    not_runnable,
    run_filesystem_checks,
)
from mcpscore.smoke_network import (
    ALLOWED_ORIGIN_PLACEHOLDER,
    CHECK_NETWORK_BOUNDARY,
    POLICY_ALLOWLIST,
    NetworkFixture,
    not_runnable as network_not_runnable,
    run_network_checks,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    from mcp import ClientSession

    from mcpscore import MCPTransportType
    from mcpscore.mcp_client import ConnectionFailure
    from mcpscore.probes import ProbeResult
    from mcpscore.smoke import SmokeCheckResult

logger = logging.getLogger(__name__)

REPORT_SCHEMA_VERSION = 1
"""Version of the JSON report schema emitted by --json.

Bumped on backwards-incompatible changes to the report structure so that
machine consumers (CI integrations, acceptance suites) can detect them.
"""


class _CLIArgumentParser(argparse.ArgumentParser):
    """Argument parser that exits with code 1 on usage errors.

    The default argparse exit code for usage errors is 2, which mcpscore
    reserves for connection failures (documented CLI contract).
    """

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        logger.error("Usage error: %s", message)
        sys.exit(1)


def _percentage_argument(raw: str) -> int:
    """Argparse type for a --fail-under threshold: an integer in 0-100.

    Out-of-range values are usage errors, not silent behavior: -1 would
    disable the gate while looking enabled, and 101 would fail every audit.
    """
    try:
        value = int(raw)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid integer percentage: {raw!r}") from e
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError(f"{value} is not a percentage (expected 0-100)")
    return value


def _seconds_argument(raw: str) -> float:
    """Argparse type for --throttle-wait: a number of seconds, 0 or more."""
    try:
        value = float(raw)
    except ValueError as e:
        raise argparse.ArgumentTypeError(f"invalid number of seconds: {raw!r}") from e
    if not 0 <= value < float("inf"):
        raise argparse.ArgumentTypeError(f"{raw} is not a number of seconds (expected 0 or more)")
    return value


def _severity_argument(raw: str) -> RuleSeverity:
    """Argparse type for --fail-on: a severity name, any case, as ``[gate] fail_on`` takes it."""
    try:
        return RuleSeverity[raw.upper()]
    except KeyError as e:
        names = ", ".join(severity.name.lower() for severity in RuleSeverity)
        raise argparse.ArgumentTypeError(f"{raw!r} is not a severity (expected one of {names})") from e


_DESCRIPTION = """\
Audit an MCP server and get a quality score in points (78/94, say), with a
finding for every rule it fails.

Give it a server URL, a local .py or .js file, a server command (--stdio), or a
published package (--package). The report prints to stderr; --json writes the
full report to stdout."""

_EPILOG = """\
examples:
  # Audit a remote server
  mcpscore https://mcp.deepwiki.com/mcp

  # Audit a local server written in any language
  mcpscore --stdio node build/index.js

  # Fail a CI job when the score drops below 80%, and keep the JSON report
  mcpscore https://your-server.example/mcp --fail-under 80 --json > report.json

exit codes:
  0  the audit completed and every gate passed
  1  the audit never ran: a usage error, or a failed --oauth sign-in
  2  could not connect to the server (or read the package registry)
  3  a --fail-under, --fail-under-readiness, --fail-on, or [gate] threshold was not met
  4  a --smoke check failed

docs: https://docs.mcpscore.dev/cli"""


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the mcpscore CLI.

    Returns:
        Configured ArgumentParser with the audit target and output options.

    """
    parser = _CLIArgumentParser(
        prog="mcpscore",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=_DESCRIPTION,
        epilog=_EPILOG,
    )
    # An "action=version" argument exits during parsing, before argparse
    # enforces the required `target`, so `mcpscore --version` works on its own.
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {_mcpscore_version()}",
        help="Print the installed mcpscore version and exit.",
    )

    target = parser.add_argument_group("what to audit (pick one)")
    target.add_argument(
        "target",
        nargs="?",
        help=(
            "A server URL (Streamable HTTP, then SSE) or a local .py or .js file. "
            "For a server in any other language, use --stdio."
        ),
    )
    target.add_argument(
        "--stdio",
        nargs=argparse.REMAINDER,
        metavar="COMMAND",
        help=(
            "Start the server with this command and audit it over stdio: --stdio ./server, "
            "--stdio node build/index.js, --stdio uv run server.py. "
            "It takes the rest of the command line, so put every mcpscore option before it. "
            "The command runs without a shell. "
            "Never put secrets in it: the command line is shown in the report; use --env NAME."
        ),
    )
    target.add_argument(
        "--package",
        metavar="COORDINATE",
        help=(
            "Score how a published package is released, from registry metadata only: "
            "npm:@scope/name, npm:name@1.2.3, pypi:name==1.2.3. "
            "The package is never downloaded or run. "
            "This score uses its own rules and is not comparable to a server audit."
        ),
    )
    target.add_argument(
        "--env",
        action="append",
        metavar="NAME=VALUE",
        help=(
            "Set an environment variable for the --stdio server. Repeatable. "
            "NAME=VALUE is visible in shell history, so use it for plain config. "
            "A bare NAME copies the value from mcpscore's own environment, the form for secrets: "
            "API_KEY=... mcpscore --env API_KEY --stdio ..."
        ),
    )

    output = parser.add_argument_group("output")
    output.add_argument(
        "--json",
        action="store_true",
        help="Write the full report as JSON to stdout. Logs stay on stderr.",
    )
    output.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Log every HTTP request, each probe failure, and tracebacks on stderr.",
    )
    output.add_argument(
        "--sarif",
        metavar="FILE",
        help=(
            "Write the failed rules as SARIF 2.1.0 to FILE ('-' for stdout) for GitHub code scanning. "
            "Passed and skipped rules are left out; --json carries the full report."
        ),
    )
    output.add_argument(
        "--junit",
        metavar="FILE",
        help=(
            "Write every rule as a JUnit XML test case to FILE ('-' for stdout) for CI test reports: "
            "failed rules fail, skipped rules skip. Smoke checks are included when --smoke is set."
        ),
    )

    gates = parser.add_argument_group("rules and CI gates")
    gates.add_argument(
        "--config",
        metavar="FILE",
        help=(
            "Apply a rule configuration: a mcpscore.toml, or a pyproject.toml with a [tool.mcpscore] table. "
            "It turns rules off, changes their severity, and can fail the run (exit 3) with [gate] fail_on. "
            "Default: the nearest one up to the repository root. "
            "It changes this run's score only; mcpscore.dev and the badge never apply it."
        ),
    )
    gates.add_argument(
        "--throttle-wait",
        metavar="SECONDS",
        type=_seconds_argument,
        default=DEFAULT_MAX_WAIT_S,
        help=(
            "When the server rate-limits the audit (HTTP 429, or 408/503 with a wait it names), wait as it asks "
            f"and retry, up to SECONDS in total (default: {DEFAULT_MAX_WAIT_S:.0f}). 0 turns waiting off. Checks "
            "the server kept refusing are skipped, and the report says so under `throttled`."
        ),
    )
    gates.add_argument(
        "--no-config",
        action="store_true",
        help="Ignore any configuration file and audit with the standard rules and weights.",
    )
    gates.add_argument(
        "--fail-under",
        metavar="PCT",
        type=_percentage_argument,
        help=(
            "Exit 3 when the score, as a rounded percentage, is below PCT (0-100). "
            "A partial audit (an auth-gated server audited without a working credential) always fails it."
        ),
    )
    gates.add_argument(
        "--fail-on",
        metavar="SEVERITY",
        type=_severity_argument,
        help=(
            "Exit 3 when any failed rule counted in the score is at or above SEVERITY "
            "(critical, high, medium, or low), whatever the score. The flag form of [gate] fail_on."
        ),
    )
    gates.add_argument(
        "--fail-under-readiness",
        metavar="PCT",
        type=_percentage_argument,
        help=(
            "Exit 3 when the readiness percentage for the latest spec revision is below PCT. "
            "Skipped when readiness was not assessed."
        ),
    )

    smoke = parser.add_argument_group("smoke checks (these call your tools)")
    smoke.add_argument(
        "--smoke",
        action="store_true",
        help=(
            "After the audit, call the server's tools (tools/call) and check they honor their output "
            "schemas and reject bad arguments and unknown tool names. "
            "Only tools annotated readOnlyHint: true are called. "
            "Never changes the score; a failed check exits 4. "
            "It needs a live session, so it skips partial and modern-only audits. "
            "With --package it is a usage error (exit 1): a package is never run."
        ),
    )
    smoke.add_argument(
        "--call-all",
        action="store_true",
        help=(
            "With --smoke, call every tool, including ones that may write, delete, or send. "
            "Use it only on a server whose tools you are willing to run."
        ),
    )

    auth = parser.add_argument_group("authentication (URL targets)")
    auth.add_argument(
        "--header",
        action="append",
        metavar="'Name: Value'",
        help=(
            'Send an extra HTTP header, e.g. --header "Authorization: Bearer $TOKEN". '
            "Repeatable. Values are never logged or reported."
        ),
    )
    auth.add_argument(
        "--token",
        metavar="TOKEN",
        help=(
            "Shorthand for --header 'Authorization: Bearer TOKEN'. "
            "Default: $MCPSCORE_TOKEN, which keeps the token out of shell history."
        ),
    )
    auth.add_argument(
        "--oauth",
        action="store_true",
        help=(
            "Sign in through the server's OAuth flow in your browser (authorization code + PKCE). "
            "The token is kept in memory only. "
            "Needs dynamic client registration unless you pass --client-id."
        ),
    )
    auth.add_argument(
        "--client-id",
        metavar="ID",
        help=(
            "A pre-registered OAuth client ID for --oauth, for authorization servers without "
            "dynamic registration (GitHub's, for one). "
            "The app must allow the redirect http://127.0.0.1:<port>/callback."
        ),
    )
    auth.add_argument(
        "--callback-port",
        metavar="PORT",
        type=int,
        help=(
            "Fix the loopback port of the --oauth redirect, for an authorization server that "
            "requires the exact registered URI. Default: any free port."
        ),
    )
    return parser


def _stdio_option_index(parser: argparse.ArgumentParser, argv: list[str]) -> int | None:
    """Return the index of the token argparse reads as --stdio, or None.

    Accepts the spellings argparse does: ``--stdio``, ``--stdio=CMD`` and an
    unambiguous prefix such as ``--std``. Tokens after a bare ``--`` are positional.
    """
    # argparse exposes no public list of option strings; this is the one it matches prefixes against.
    long_options = [option for option in parser._option_string_actions if option.startswith("--")]
    for index, arg in enumerate(argv):
        if arg == "--":
            return None
        name = arg.partition("=")[0]
        if name == "--stdio":
            return index
        is_prefix = parser.allow_abbrev and len(name) > 2 and "--stdio".startswith(name)
        if is_prefix and [option for option in long_options if option.startswith(name)] == ["--stdio"]:
            return index
    return None


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the command line, giving --stdio every token after it verbatim, ``--`` included.

    argparse's REMAINDER handling of ``--`` differs across Python versions;
    splitting here keeps the --stdio command the same on all of them.
    ``--stdio=CMD ARGS`` gives the command ``CMD ARGS``.
    """
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    index = _stdio_option_index(parser, argv)
    if index is None:
        return parser.parse_args(argv)
    _, has_value, value = argv[index].partition("=")
    args = parser.parse_args([*argv[:index], "--stdio"])
    args.stdio = ([value] if has_value else []) + argv[index + 1 :]
    return args


def parse_header(raw: str) -> tuple[str, str]:
    """Parse a ``Name: Value`` header string into a (name, value) pair.

    Args:
        raw: A header in ``Name: Value`` form.

    Returns:
        The (name, value) tuple, both stripped.

    Raises:
        ValueError: If there is no colon separating name and value. The
            malformed input is deliberately not echoed — header values may
            carry secrets and the error text is logged.

    """
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError("invalid header (expected 'Name: Value'; the value is not shown — headers may carry secrets)")
    return name.strip(), value.strip()


def collect_headers(args: argparse.Namespace) -> dict[str, str]:
    """Build the request-header dict from --header, --token, and MCPSCORE_TOKEN.

    Precedence: explicit --header entries first, then a bearer from --token or
    the MCPSCORE_TOKEN env var (an explicit Authorization header is not
    overwritten).

    Args:
        args: Parsed CLI arguments.

    Returns:
        A header dict (possibly empty).

    Raises:
        ValueError: If a --header value is malformed.

    """
    headers: dict[str, str] = {}
    for position, raw in enumerate(args.header or [], start=1):
        try:
            name, value = parse_header(raw)
        except ValueError as e:
            raise ValueError(f"--header #{position}: {e}") from None
        headers[name] = value
    token = args.token or os.environ.get("MCPSCORE_TOKEN")
    if token and not any(name.lower() == "authorization" for name in headers):
        headers["Authorization"] = f"Bearer {token}"
    return headers


def parse_env_vars(pairs: list[str]) -> dict[str, str]:
    """Parse repeated --env arguments (``NAME=VALUE`` or value-less ``NAME``).

    ``NAME=VALUE`` sets the value inline — fine for non-sensitive
    configuration. A bare ``NAME`` copies the value from mcpscore's own
    inherited environment (``API_KEY=… mcpscore --env API_KEY --stdio …``) —
    the right form for secrets, because the value never appears on any
    command line, in shell history, or in a process listing.

    Args:
        pairs: Raw --env values as given on the command line.

    Returns:
        Mapping of variable names to values (later duplicates win).

    Raises:
        ValueError: If an entry has an empty name, or names a variable that
            is not set in the environment. Error messages identify the entry
            by position only and never echo it: a malformed entry may be an
            accidentally pasted secret (same policy as ``parse_header``).

    """
    env: dict[str, str] = {}
    for position, raw in enumerate(pairs, start=1):
        name, sep, value = raw.partition("=")
        if not name:
            raise ValueError(
                f"--env #{position}: expected NAME=VALUE or NAME (the entry is not shown — it may carry a secret)"
            )
        if not sep:
            inherited = os.environ.get(name)
            if inherited is None:
                raise ValueError(
                    f"--env #{position}: names a variable that is not set in the environment "
                    "(the entry is not shown — it may be a mistyped name or a pasted secret)"
                )
            env[name] = inherited
        else:
            env[name] = value
    return env


MCPSCORE_ONLY_OPTIONS = frozenset(
    {
        "--fail-under",
        "--fail-under-readiness",
        "--fail-on",
        "--throttle-wait",
        "--smoke",
        "--call-all",
        "--sarif",
        "--junit",
        "--no-config",
        "--oauth",
        "--callback-port",
        "--package",
        "--stdio",
    }
)
"""Options a server is unlikely to share; after --stdio they almost surely meant mcpscore.

Options a server may well take itself (--config, --token, --env, --json, -v)
are left out so a correct command never draws a warning.
"""


def misplaced_stdio_options(stdio: list[str] | None) -> list[str]:
    """Return mcpscore options that appear in the --stdio command, where they go to the server."""
    if not stdio:
        return []
    found = [arg.partition("=")[0] for arg in stdio[1:]]
    return [option for option in dict.fromkeys(found) if option in MCPSCORE_ONLY_OPTIONS]


def warn_misplaced_stdio_options(stdio: list[str] | None) -> None:
    """Warn that mcpscore options after --stdio are not applied, e.g. a --fail-under gate that never fails."""
    if misplaced := misplaced_stdio_options(stdio):
        pronoun = "it" if len(misplaced) == 1 else "them"
        logger.warning(
            "%s came after --stdio, so mcpscore passes %s to the server and does not apply %s. "
            "Put mcpscore options before --stdio.",
            ", ".join(misplaced),
            pronoun,
            pronoun,
        )


def resolve_target(args: argparse.Namespace) -> str | StdioCommand | PackageCoordinate:
    """Resolve the audit target from the positional target, --stdio and --package.

    Exactly one of the three must be given; --env only makes sense with
    --stdio (a URL, bare script target or package coordinate spawns no
    configurable process — and --package spawns no process at all).

    Returns:
        The URL / script path string, a StdioCommand for --stdio, or a
        PackageCoordinate for --package.

    Raises:
        ValueError: On any invalid combination (message is user-facing).

    """
    if args.call_all and not args.smoke:
        raise ValueError("--call-all only applies together with --smoke")
    if args.package is not None:
        if args.target is not None or args.stdio is not None:
            raise ValueError("give either a target, --stdio, or --package — not more than one")
        if args.env:
            raise ValueError("--env only applies to --stdio servers; --package never runs the package")
        if args.smoke:
            raise ValueError("--smoke needs a running server to call tools on; --package never runs the package")
        try:
            return PackageCoordinate.parse(args.package)
        except InvalidCoordinateError as e:
            raise ValueError(str(e)) from None
    if args.stdio is not None:
        if args.target is not None:
            raise ValueError("give either a target or --stdio, not both")
        if not args.stdio:
            raise ValueError("--stdio needs a command to run, e.g. --stdio java -jar server.jar")
        return StdioCommand(
            command=args.stdio[0],
            args=tuple(args.stdio[1:]),
            env=parse_env_vars(args.env) if args.env else None,
        )
    if args.env:
        raise ValueError("--env only applies to --stdio servers")
    if args.target is None:
        raise ValueError("a target is required: a URL, a .py/.js path, --stdio <command>, or --package <coordinate>")
    return args.target


def _mcpscore_version() -> str:
    """Return the installed mcpscore package version, or "unknown"."""
    try:
        return version("mcpscore")
    except PackageNotFoundError:  # pragma: no cover - only without package metadata
        return "unknown"


async def run_package_audit(
    args: argparse.Namespace, coordinate: PackageCoordinate, config: RuleConfig | None = None
) -> int:
    """Score a package coordinate and report it. Returns the process exit code.

    Its own entry point rather than a branch inside the server flow: there is no
    client to connect, no transport to detect and no session to clean up — the
    whole run is one HTTPS GET against a package registry.

    Exit codes match the server flow's meaning: 0 audited, 2 could not look the
    package up (the analogue of "could not connect"), 3 audited but a
    --fail-under threshold or a configured [gate] was not met. The
    configuration applies to the packaging rules like any other, so the score
    line carries the same qualifier as a server audit's.
    """
    auditor = MCPAuditor(config=config)
    await auditor.audit_package(coordinate)
    report = auditor.get_audit_report()
    package = report["package"]

    logger.info("")
    if package["outcome"] == "error":
        logger.error("Could not read %s metadata: %s", package["registry"], package["error"])
        return 2

    log_blocking_failures(auditor.blocking_failures())
    logger.info("Audit finished. Final score: %s/%s%s", report["score"], report["max_score"], config_qualifier(report))
    logger.info(
        "Packaging audit of %s — metadata only, the package was not downloaded or run.",
        coordinate.display,
    )
    logger.info("This scores how the server is published, not whether it speaks MCP; use --stdio for that.")

    if args.json or args.sarif or args.junit:
        full = build_report(coordinate.display, None, auditor)
        if args.json:
            sys.stdout.write(json.dumps(full, indent=2, default=str) + "\n")
        if args.sarif:
            write_sarif(args.sarif, full, command=False)
        if args.junit:
            write_junit(args.junit, full, command=False)
    # A package audit has no readiness axis (max 0): --fail-under gates the packaging
    # percentage, the only score this audit has, and --fail-on its packaging rules.
    return fail_under_exit_code(args, report, auditor)


def score_percentage(score: float, max_score: float) -> int:
    """Score as an integer percentage; 0 when there is nothing to score.

    The same arithmetic the GitHub Action's gate has always used, so a
    threshold means the same thing in both places.
    """
    if max_score <= 0:
        return 0
    return round(score / max_score * 100)


def fail_under_exit_code(args: argparse.Namespace, report: dict, auditor: MCPAuditor | None = None) -> int:
    """Return 3 when the report fails a --fail-under gate, else 0.

    Gate semantics (each breach is logged before returning):

    - ``--fail-under`` compares the main score percentage. A **partial audit
      always fails it**: its percentage covers only the observable surface
      (an auth-gated server with a clean auth posture normalizes to 100% on
      a handful of checks), so it cannot demonstrate the threshold — passing
      silently would wave through a server that was barely inspected.
    - ``--fail-under-readiness`` compares the readiness percentage, and is
      skipped when readiness was not assessed at all (``max_score == 0``) —
      the GitHub Action's ``min-readiness`` semantics.

    The severity gates (``--fail-on``, ``[gate] fail_on``) read *auditor*'s
    results when given: the report has supplied credentials redacted from
    every string and key, and a credential can equal a severity name.
    """
    failures: list[str] = []

    if args.fail_under is not None:
        if report["partial"]:
            failures.append(
                f"--fail-under {args.fail_under}: this was a partial audit — its score covers only the "
                "observable surface and cannot demonstrate the threshold; pass a credential to audit "
                "behind the gate (or drop --fail-under for partial audits)"
            )
        elif report.get("throttled"):
            failures.append(
                f"--fail-under {args.fail_under}: the server rate-limited this audit and some checks were never "
                "observed, so its score cannot demonstrate the threshold; audit again when the server is not "
                "limiting requests, or raise --throttle-wait"
            )
        else:
            pct = score_percentage(report["score"], report["max_score"])
            if pct < args.fail_under:
                failures.append(
                    f"--fail-under {args.fail_under}: score {report['score']}/{report['max_score']} "
                    f"({pct}%) is below the required {args.fail_under}%"
                )

    if args.fail_under_readiness is not None:
        readiness = report.get("readiness") or {}
        readiness_max = readiness.get("max_score", 0)
        if readiness_max > 0:
            pct = score_percentage(readiness.get("score", 0), readiness_max)
            if pct < args.fail_under_readiness:
                failures.append(
                    f"--fail-under-readiness {args.fail_under_readiness}: readiness "
                    f"{readiness.get('score', 0)}/{readiness_max} ({pct}%) is below the required "
                    f"{args.fail_under_readiness}%"
                )

    fail_on: RuleSeverity | None = getattr(args, "fail_on", None)
    if fail_on is not None:
        if auditor is not None:
            failed = [res.rule_id for res in auditor.failed_at_or_above(fail_on)]
        else:
            failed = failed_rule_ids(report, fail_on)
        failures.extend(
            severity_gate(f"--fail-on {fail_on.name.lower()}", fail_on.name, failed, incomplete_audit(report))
        )

    gate: dict[str, Any] | None = (report.get("config") or {}).get("gate")
    configured = auditor.config.fail_on if auditor is not None and auditor.config is not None else None
    if configured is not None and auditor is not None:
        gate = {"fail_on": configured.name, "failed": auditor.config_gate_failures()}
    if gate:
        label = f'[gate] fail_on = "{gate["fail_on"].lower()}"'
        failures.extend(severity_gate(label, gate["fail_on"], gate["failed"], incomplete_audit(report)))

    for failure in failures:
        logger.error("Gate failed — %s", failure)
    return 3 if failures else 0


def incomplete_audit(report: dict) -> str | None:
    """Name what kept checks from running in this audit (``"partial"`` or ``"throttled"``), or None for a full one."""
    if report["partial"]:
        return "partial"
    return "throttled" if report.get("throttled") else None


def severity_gate(label: str, threshold: str, failed: list[str], incomplete: str | None) -> list[str]:
    """Return the failure line of a severity gate (``--fail-on``, ``[gate] fail_on``), or none when it passed.

    A partial or throttled audit is judged on the checks that ran: a failure says so, and a pass logs a warning.
    """
    if not failed:
        if incomplete:
            logger.warning("%s passed on a %s audit: only the checks that ran were judged", label, incomplete)
        return []
    judged = f" ({incomplete} audit: only the checks that ran were judged)" if incomplete else ""
    plural = "s" if len(failed) != 1 else ""
    return [f"{label}: {len(failed)} failed rule{plural} at or above {threshold}: {', '.join(failed)}{judged}"]


def failed_rule_ids(report: dict, threshold: RuleSeverity) -> list[str]:
    """Return the ids of failed rules counted in the report's score with a severity at or above *threshold*.

    The report-side twin of ``MCPAuditor.failed_at_or_above``: readiness results
    count only when ``readiness.counted_in_main``, and severities are the configured ones.
    """
    readiness = report.get("readiness") or {}
    counted = list(report.get("results", []))
    if readiness.get("counted_in_main"):
        counted.extend(readiness.get("results", []))
    known = RuleSeverity.__members__
    return [
        res["rule_id"]
        for res in counted
        if not res["passed"] and res["severity"] in known and RuleSeverity[res["severity"]] >= threshold
    ]


def log_blocking_failures(blocking: list[dict]) -> None:
    """Log the counted HIGH and CRITICAL failures above the score line, so they are read before the number.

    Takes ``MCPAuditor.blocking_failures()``, not the report's redacted copy: its
    ids, names and severities are the engine's own text, never a credential.
    """
    if not blocking:
        return
    plural = "s" if len(blocking) != 1 else ""
    logger.info("Blocking failures — %d failed rule%s at HIGH or above:", len(blocking), plural)
    for item in blocking:
        logger.info("  %-8s %s (%s)", item["severity"], item["rule_id"], item["rule_name"])


def load_rule_config(args: argparse.Namespace) -> RuleConfig | None:
    """Resolve the per-project configuration for this run and log what it changes.

    ``--config`` names a file; otherwise the nearest ``mcpscore.toml`` or
    ``[tool.mcpscore]`` up to the repository root is used; ``--no-config``
    ignores both. Unknown and retired rule ids warn and are ignored, so a
    configuration written for a newer engine still runs on an older one.

    Raises:
        ValueError: ``--config`` and ``--no-config`` together, or a file that
            cannot be applied. The caller reports it as a usage error.

    """
    if args.no_config:
        if args.config:
            raise ValueError("--config and --no-config cannot be combined")
        return None
    try:
        config = RuleConfig.load(Path(args.config)) if args.config else RuleConfig.discover()
    except ConfigError as e:
        raise ValueError(str(e)) from e
    if config is None:
        return None
    logger.info("Config: %s — %s", config.source, config.summary())
    retired = dict(config.retired)
    for rule_id in config.unknown:
        if rule_id in retired:
            logger.warning("Config: rule '%s' was retired in mcpscore %s; ignored", rule_id, retired[rule_id])
        else:
            logger.warning("Config: unknown rule '%s'; ignored", rule_id)
    return config


def resolve_rule_config(args: argparse.Namespace) -> RuleConfig | None:
    """Load the run's configuration, or exit 1 with a usage error; keeps async_main flat."""
    try:
        return load_rule_config(args)
    except ValueError as e:
        logger.error("Usage error: %s", e)  # noqa: TRY400 — usage error, not an exception to trace
        sys.exit(1)


def config_qualifier(report: dict) -> str:
    """Return the score-line qualifier for a configured run, e.g. `` (mcpscore.toml: 2 rules off, 1 re-ranked)``.

    Built from the report rather than the RuleConfig so the line and the JSON
    cannot disagree. Empty for an unconfigured run.
    """
    block = report.get("config")
    if not block:
        return ""
    off, reranked = len(block.get("disabled", [])), len(block.get("reranked", {}))
    parts = [f"{off} rule{'s' if off != 1 else ''} off"] if off else []
    if reranked:
        parts.append(f"{reranked} re-ranked")
    if block.get("gate"):
        parts.append(f"gate at {block['gate']['fail_on']}")
    return f" ({block['source']}: {', '.join(parts) if parts else 'no overrides'})"


def finish_server_audit(
    args: argparse.Namespace,
    auditor: MCPAuditor,
    target_display: str,
    transport: MCPTransportType | None,
    smoke: SmokeReport | None = None,
) -> None:
    """Finish a server audit: log the outcome, emit --json, --sarif and --junit, apply the gates.

    The shared tail of every completed server audit (full, partial, and
    modern-only). Exits with code 3 when a --fail-under gate fails, else
    code 4 when any --smoke check failed (the score gate takes precedence —
    it is the primary contract, and one exit carries one code); returns
    normally otherwise so ungated behavior is unchanged.
    """
    log_audit_outcome(auditor)
    if smoke is not None:
        log_smoke_outcome(smoke)
    if args.json or args.sarif or args.junit:
        report = build_report(target_display, transport, auditor)
        if smoke is not None:
            report["smoke"] = redact_tree(smoke.to_dict(), auditor.headers)
        if args.json:
            sys.stdout.write(json.dumps(report, indent=2, default=str) + "\n")
        if args.sarif:
            write_sarif(args.sarif, report, command=args.stdio is not None)
        if args.junit:
            write_junit(args.junit, report, command=args.stdio is not None)
    code = fail_under_exit_code(args, auditor.get_audit_report(), auditor)
    if code == 0 and smoke is not None and smoke.failed:
        logger.error("Gate failed — --smoke: %d smoke check(s) failed", smoke.failed)
        code = 4
    if code:
        sys.exit(code)


def validate_output_flags(args: argparse.Namespace) -> None:
    """Reject an empty --sarif or --junit destination, two outputs on stdout, and both outputs to one file.

    Raises:
        ValueError: ``--sarif=`` or ``--junit=`` (which would silently write
            nothing), more than one output asked to write to stdout, where a
            consumer must not find two concatenated documents, or --sarif and
            --junit naming the same file, where the second would overwrite the first.

    """
    for flag, destination in (("--sarif", args.sarif), ("--junit", args.junit)):
        if destination is not None and not destination.strip():
            raise ValueError(f"{flag} needs a file name, or - for stdout")
    on_stdout = [
        flag
        for flag, chosen in (("--json", args.json), ("--sarif -", args.sarif == "-"), ("--junit -", args.junit == "-"))
        if chosen
    ]
    if len(on_stdout) > 1:
        both = len(on_stdout) == 2
        raise ValueError(
            f"{' and '.join(on_stdout)} {'both' if both else 'all'} write to stdout; "
            f"give {'one' if both else 'all but one'} of them a file name"
        )
    files = [destination for destination in (args.sarif, args.junit) if destination not in (None, "-")]
    if len(files) == 2 and Path(files[0]).resolve() == Path(files[1]).resolve():
        raise ValueError(f"--sarif and --junit both name {files[1]}; give each its own file")


def write_sarif(destination: str, report: dict, *, command: bool) -> None:
    """Write the report's findings as SARIF to ``destination`` (``-`` is stdout).

    ``command`` says the target is a ``--stdio`` command line, of which the
    file shows the program name only; a path with whitespace is not one.

    Written before the gates run, so a failing build still carries its
    findings to code scanning. A destination that cannot be written is a
    usage error (exit 1): the audit ran, but the caller asked for a file it
    cannot have, and silently dropping it would leave the upload step with
    nothing.
    """
    sarif = build_sarif(report, command=command)
    text = json.dumps(sarif, indent=2, default=str) + "\n"
    findings = len(sarif["runs"][0]["results"])
    if destination == "-":
        sys.stdout.write(text)
        return
    try:
        Path(destination).write_text(text, encoding="utf-8")
    except OSError as e:
        logger.error("Usage error: cannot write SARIF to %s: %s", destination, e)  # noqa: TRY400 — usage error
        sys.exit(1)
    logger.info("SARIF written to %s (%d finding%s)", destination, findings, "" if findings == 1 else "s")


def write_junit(destination: str, report: dict, *, command: bool) -> None:
    """Write the report as JUnit XML to ``destination`` (``-`` is stdout).

    Like ``write_sarif``: written before the gates run, so a failing build
    still carries its test report, and a destination that cannot be written
    is a usage error (exit 1).
    """
    root = build_junit(report, command=command)
    text = junit_text(root)
    if destination == "-":
        write_stdout_utf8(text)
        return
    try:
        Path(destination).write_text(text, encoding="utf-8")
    except OSError as e:
        logger.error("Usage error: cannot write JUnit XML to %s: %s", destination, e)  # noqa: TRY400 — usage error
        sys.exit(1)
    logger.info(
        "JUnit XML written to %s (%s test cases, %s failed)", destination, root.get("tests"), root.get("failures")
    )


def write_stdout_utf8(text: str) -> None:
    """Write *text* to stdout as UTF-8 bytes, whatever the stream's own encoding.

    The JUnit document declares UTF-8 and carries non-ASCII text (``§`` in
    citations, server text), which a cp1252 stdout would mangle or refuse.
    """
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        sys.stdout.write(text)
        return
    sys.stdout.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def log_audit_outcome(auditor: MCPAuditor) -> None:
    """Log the human-readable audit outcome: score, spec/era line, readiness line.

    The main score and the readiness score are deliberately separate lines —
    readiness for the next spec revision is informative for legacy servers
    and counted in the main score for modern-lifecycle full audits — the
    line says which mode applied (readiness promotion).
    """
    report = auditor.get_audit_report()
    spec = report["spec"]
    readiness = report["readiness"]

    logger.info("")
    if report["partial"]:
        # Main axis only, on both sides: `skipped_rules` also holds readiness skips,
        # which would inflate the denominator of a main-axis ratio. Readiness reports
        # its own totals on its own line below.
        scored = report["summary"]["total"]
        considered = scored + report["summary"]["skipped"]
        log_blocking_failures(auditor.blocking_failures())
        logger.info("⚠️  Partial audit (%s).", report["partial_reason"])
        logger.info(
            "%s — not comparable to a full audit.",
            "No tool was scored"
            if spec.get("session_protocol_version") is not None
            else "The server's capabilities and instructions were not scored"
            if auditor.audit_data.discover_unread
            else "Only the auth, TLS, and transport surface was scored",
        )
        # The qualifier goes on the SAME line as the number. A partial audit of
        # a well-configured auth-gated server scores 25/25, and the caveat above
        # does not survive the screenshot — the number is what gets pasted into
        # a chat or a slide (external feedback, 2026-08-18). Saying how many
        # checks actually ran is what makes "25/25" interpretable.
        logger.info(
            "Audit finished. PARTIAL score: %s/%s from %s of %s checks — not comparable to a full audit.%s",
            report["score"],
            report["max_score"],
            scored,
            considered,
            config_qualifier(report),
        )
    elif report.get("throttled"):
        scored = report["summary"]["total"]
        considered = scored + report["summary"]["skipped"]
        log_blocking_failures(auditor.blocking_failures())
        logger.info(
            "Audit finished. THROTTLED score: %s/%s from %s of %s checks — the server rate-limited the audit.%s",
            report["score"],
            report["max_score"],
            scored,
            considered,
            config_qualifier(report),
        )
    else:
        log_blocking_failures(auditor.blocking_failures())
        logger.info(
            "Audit finished. Final score: %s/%s%s", report["score"], report["max_score"], config_qualifier(report)
        )
    if report.get("throttled"):
        log_throttled(report["throttled"])
    logger.info(
        "Spec: %s negotiated (latest: %s) · era: %s",
        spec["negotiated_version"] or "unknown",
        spec["latest_version"],
        spec["era"] or "unknown",
    )
    if readiness["max_score"] > 0:
        assessed = len(readiness.get("results", []))
        skipped = readiness.get("skipped", 0)
        coverage = f"; {assessed} of {assessed + skipped} checks assessed" if skipped else ""
        logger.info(
            "Readiness for MCP %s: %s/%s (%s%s)",
            spec["readiness_target"],
            readiness["score"],
            readiness["max_score"],
            "counted in the main score — modern-lifecycle server"
            if readiness.get("counted_in_main")
            else "informative — not part of the main score",
            coverage,
        )
    else:
        logger.info(
            "Readiness for MCP %s: not assessed (no usable probe observations)",
            spec["readiness_target"],
        )
    log_gated_listings(report.get("listing_errors", {}), spec.get("catalog_versions", {}))
    cost = report.get("catalog_cost")
    if cost:
        heaviest = cost["heaviest_tools"][0]
        logger.info(
            "Tool list (not scored): %s%s %s, %s%s characters, roughly %s to %s tokens depending on the model, "
            "in a client that loads all tools upfront · heaviest: %s (%s characters)",
            f"{cost['tools']:,}",
            "" if cost["complete"] else "+",
            "tool" if cost["tools"] == 1 and cost["complete"] else "tools",
            "" if cost["complete"] else "but only some pages were read: ",
            f"{cost['model_visible_chars']:,}",
            f"{cost['estimated_tokens']['low']:,}",
            f"{cost['estimated_tokens']['high']:,}",
            evidence_preview(heaviest["name"]),
            f"{heaviest['chars']:,}",
        )
    skills = report.get("skills")
    if skills:
        openai = skills["openai_import"]
        logger.info(
            "Skills (not scored): %s%s listed · %s with allowed-tools · %s with bundled scripts · %s",
            skills["skills_listed"],
            "+" if skills["listing_incomplete"] else "",
            skills["skills_with_allowed_tools"],
            skills["skills_with_scripts"],
            "fits an OpenAI import"
            if openai["fits"] is True
            else "OpenAI import fit unknown"
            if openai["fits"] is None
            else f"OpenAI imports at most {openai['skills_imported_at_most']} skills and 8 MiB per scan, "
            "within per-skill limits",
        )
    enterprise = report.get("enterprise_managed_auth")
    if enterprise:
        # The issuer is server-supplied; the preview escapes control characters so it stays one line.
        server = evidence_preview(enterprise["authorization_server"])
        if enterprise["issue"]:
            logger.warning(
                "Enterprise-managed authorization (not scored): %s lists the ID-JAG grant profile but not the "
                "jwt-bearer grant type its token request uses",
                server,
            )
        else:
            logger.info(
                "Enterprise-managed authorization (not scored): %s %s the ID-JAG grant",
                server,
                "advertises" if enterprise["id_jag_advertised"] else "does not advertise",
            )
    challenge = report.get("credential_challenge")
    if challenge:
        configure = f"configure {challenge['header']} by hand" if challenge["header"] else "configure it by hand"
        logger.info(
            "Credential challenge (not scored): anonymous requests get %s instead of an HTTP 401, so "
            "spec-following clients cannot prompt for the credential; users %s.",
            describe_gate(challenge["http_status"], challenge, " with "),
            configure.replace("configure", "must configure", 1),
        )


def log_gated_listings(listing_errors: dict[str, dict[str, Any]], catalog_versions: dict[str, str]) -> None:
    """Name the listings the session refused for a credential, and say what was judged instead, if anything.

    A listing is refused whole, or from a later page on, or the stateless lifecycle served its catalog.
    """
    whole: list[str] = []
    later: list[str] = []
    for name, error in listing_errors.items():
        if error.get("credential_refusal"):
            # A name can come back redacted, when it contains a credential the caller sent.
            method = LISTING_METHODS.get(name, name)
            if name in catalog_versions:
                logger.info(
                    "Gated session listing: the server refused %s for a credential; the items judged come from the "
                    "%s stateless listing.",
                    method,
                    catalog_versions[name],
                )
            else:
                (later if error.get("page_index") else whole).append(method)
    if whole:
        logger.info(
            "Gated listings (not scored): the server refused %s for a credential, so checks that need them were "
            "skipped.",
            ", ".join(whole),
        )
    if later:
        logger.info(
            "Incomplete listings: the server refused a later page of %s for a credential; only the items listed "
            "before it were judged.",
            ", ".join(later),
        )


def log_smoke_outcome(smoke: SmokeReport) -> None:
    """Log the human-readable smoke outcome: summary line, failures, skips.

    Failures log as errors with their full message; skips log individually
    too — the safety default skipping unannotated tools is a visible cost of
    not annotating, and hiding it would make the coverage look better than
    it is.
    """
    logger.info("")
    if not smoke.executed:
        logger.warning("Smoke checks did not run: %s", smoke.reason)
        return
    scope = (
        "every tool called (--call-all)" if smoke.call_all else "only readOnlyHint: true tools called (see --call-all)"
    )
    if not smoke.call_all:
        for check_id, table in (
            (CHECK_SAMPLE_ARGUMENTS, "arguments"),
            (CHECK_FILESYSTEM_BOUNDARY, "filesystem"),
            (CHECK_NETWORK_BOUNDARY, "network"),
        ):
            named = {c.tool_name for c in smoke.checks if c.check_id == check_id and c.tool_name}
            consented = sorted(named & smoke.catalog_tools)
            if consented:
                scope += f", plus the [smoke.{table}] tools {', '.join(consented)}"
    logger.info(
        "Smoke checks (tools/call): %d passed, %d failed, %d skipped — %s. Never counted in the score.",
        smoke.passed,
        smoke.failed,
        smoke.skipped,
        scope,
    )
    logger.info(
        "  Tools called: %d of %d (a tool counts as called once the server answered a tools/call for it)",
        smoke.tools_called,
        smoke.tools_total,
    )
    for check in smoke.checks:
        vector = check.details.get("vector")
        subject = f" [{check.tool_name}{f': {vector}' if vector else ''}]" if check.tool_name else ""
        if check.verdict is SmokeVerdict.FAIL:
            logger.error("  FAIL %s%s: %s", check.check_id, subject, check.message)
        elif check.verdict is SmokeVerdict.SKIP:
            logger.info("  skip %s%s: %s", check.check_id, subject, check.message)
        else:
            logger.info("  pass %s%s: %s", check.check_id, subject, check.message)
        response = check.details.get("response")
        if isinstance(response, dict):
            logger.info("       returned %s", describe_smoke_response(response))


def describe_smoke_response(response: dict) -> str:
    """One line saying what a tools/call returned, from the bounded ``response`` summary.

    This is the line that tells a reader (human or agent) that the tool did
    answer, and roughly with what — the absence of any such line used to read
    as "the tool produces no output".
    """
    blocks = response.get("content_blocks", 0)
    types = ", ".join(response.get("content_types") or []) or "none"
    parts = [f"{blocks} content block(s) [{types}]"]
    if response.get("structured_content"):
        parts.append("structuredContent present")
    if response.get("is_error"):
        parts.append("isError: true")
    if response.get("first_text"):
        parts.append(f"first text {response['first_text']}")
    return "; ".join(parts)


def prepare_filesystem_fixture(
    target: str | StdioCommand,
) -> tuple[str | StdioCommand, FilesystemFixture | None]:
    """Create the filesystem fixture when the --stdio command carries the root placeholder.

    Returns the command with the placeholder replaced by the fixture's allowed
    directory, and the fixture the caller must clean up; other targets are
    returned unchanged with no fixture.
    """
    if not isinstance(target, StdioCommand) or not any(
        FS_ROOT_PLACEHOLDER in token for token in (target.command, *target.args)
    ):
        return target, None
    fixture = FilesystemFixture.create()
    logger.info("Filesystem fixture: %s is %s", FS_ROOT_PLACEHOLDER, fixture.root)
    command = replace(
        target, command=fixture.substitute(target.command), args=tuple(fixture.substitute(a) for a in target.args)
    )
    return command, fixture


def prepare_network_fixture(
    target: str | StdioCommand, *, configured: bool
) -> tuple[str | StdioCommand, NetworkFixture | None]:
    """Start the network fixture for a --stdio server that is probed or names the allowed-origin placeholder.

    Returns the command with the placeholder replaced in its arguments and
    --env values, and the fixture the caller must clean up; other targets are
    returned unchanged with no fixture.
    """
    if not isinstance(target, StdioCommand) or not (configured or _uses_allowed_origin(target)):
        return target, None
    fixture = NetworkFixture.create()
    # An empty value switches the proxy off, so only a set one diverts the probes.
    env = target.env or {}
    fixture.server_proxy_env = tuple(
        sorted(name for name, value in env.items() if name.lower() in _PROXY_VARIABLES and value)
    )
    logger.info("Network fixture: %s is %s", ALLOWED_ORIGIN_PLACEHOLDER, fixture.allowed_origin)
    command = replace(
        target,
        command=fixture.substitute(target.command),
        args=tuple(fixture.substitute(a) for a in target.args),
        env={name: fixture.substitute(value) for name, value in target.env.items()} if target.env is not None else None,
    )
    return command, fixture


_PROXY_VARIABLES = frozenset({"http_proxy", "https_proxy", "all_proxy"})


def _uses_allowed_origin(target: str | StdioCommand) -> bool:
    """Whether the server was given the allowed origin through the placeholder."""
    if not isinstance(target, StdioCommand):
        return False
    values = (target.command, *target.args, *(target.env or {}).values())
    return any(ALLOWED_ORIGIN_PLACEHOLDER in value for value in values)


async def run_network_phase(
    client_session: ClientSession,
    auditor: MCPAuditor,
    config: RuleConfig,
    network_fixture: NetworkFixture | None,
    *,
    allowed_origin_given: bool,
) -> list[SmokeCheckResult]:
    """Run the [smoke.network] check, or the one skip that says why it cannot run."""
    probe = config.smoke_network
    if probe is None:
        return []
    if network_fixture is None:
        return network_not_runnable(
            "[smoke.network] is configured, but the target is not a --stdio server; the probes need a server "
            "launched on this machine, next to the fixture's local listeners"
        )
    if network_fixture.server_proxy_env:
        return network_not_runnable(
            f"[smoke.network] does not run while the server is given a proxy "
            f"({', '.join(network_fixture.server_proxy_env)} in --env): the probe URLs would go to the proxy, "
            "which may be on another machine, instead of to the local listeners"
        )
    if probe.policy == POLICY_ALLOWLIST and not allowed_origin_given:
        return network_not_runnable(
            f"[smoke.network] declares policy allowlist, but the server was not given the allowed origin: put "
            f"{ALLOWED_ORIGIN_PLACEHOLDER} in its --stdio command or an --env value where it takes its allowlist"
        )
    return await run_network_checks(client_session, auditor.audit_data.tools, probe, network_fixture)


async def run_smoke_phase(
    args: argparse.Namespace,
    client: MCPClient,
    auditor: MCPAuditor,
    config: RuleConfig | None = None,
    fixture: FilesystemFixture | None = None,
    network_fixture: NetworkFixture | None = None,
    *,
    allowed_origin_given: bool = False,
) -> SmokeReport:
    """Run the --smoke checks on the audit's still-open session.

    Runs after ``auditor.audit(client)`` and before cleanup — the auditor
    never closes the session, so the smoke calls reuse the exact connection
    the audit observed. The filesystem and network boundary checks run when
    the configuration has a ``[smoke.filesystem]`` or ``[smoke.network]`` table.
    """
    if client.session is None:  # pragma: no cover — audit() succeeded, so a session exists
        return SmokeReport.not_executed("no active session to call tools on")
    catalog_version = auditor.audit_data.catalog_versions.get("tools")
    if catalog_version is not None:
        # Smoke calls run on the negotiated session, but that session did not
        # serve this catalog: its tools and annotations were observed on the
        # stateless lifecycle, so a call here could hit an unannotated tool.
        return SmokeReport.not_executed(
            f"the negotiated session did not serve the tools catalog; the audited tools come from the "
            f"{catalog_version} stateless lifecycle and smoke calls would run on the session"
        )
    logger.info("")
    logger.info("Running smoke checks — invoking tools/call, as requested with --smoke...")
    report = await run_smoke_checks(
        client.session,
        auditor.audit_data.tools,
        call_all=args.call_all,
        catalog_complete="tools" not in auditor.audit_data.incomplete_listings,
        sample_arguments=config.smoke_arguments if config is not None else None,
        annotate_error=client.tool_call_error,
    )
    probe_config = config.smoke_filesystem if config is not None else None
    if probe_config is not None:
        if fixture is None:
            report.checks.extend(
                not_runnable(
                    f"[smoke.filesystem] is configured, but the server was not given the fixture root: put "
                    f"{FS_ROOT_PLACEHOLDER} where its --stdio command names the directory it may access"
                )
            )
        else:
            report.checks.extend(
                await run_filesystem_checks(client.session, auditor.audit_data.tools, probe_config, fixture)
            )
    if config is not None:
        report.checks.extend(
            await run_network_phase(
                client.session, auditor, config, network_fixture, allowed_origin_given=allowed_origin_given
            )
        )
    return report


def build_report(target: str, transport: MCPTransportType | None, auditor: MCPAuditor) -> dict:
    """Build the machine-readable audit report emitted by --json.

    Args:
        target: The server path or URL that was audited
        transport: The transport the connection was established over
        auditor: The auditor instance after a completed audit run

    Returns:
        Dictionary with report metadata (schema version, mcpscore version,
        timestamp, target, transport) and the audit results
        (score, max_score, summary, per-rule results).

    """
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "mcpscore_version": _mcpscore_version(),
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "target": target,
        "transport": str(transport) if transport is not None else None,
        **auditor.get_audit_report(),
    }


def gated_partial_reason(
    failure: ConnectionFailure | None,
    probes: dict[str, ProbeResult] | None,
    headers: dict[str, str],
    *,
    session_gated: bool,
    probed_status: int | None,
) -> str:
    """Log why a gated server gets a partial audit, and return the report's ``partial_reason``.

    The gate is the session's own refusal when ``session_gated``, else the one the anonymous probe saw.
    """
    # A session refused with 401/403 is described by that refusal, never by the anonymous probe's.
    status_gated = (
        session_gated and failure is not None and failure.reason is not ConnectionErrorReason.CREDENTIAL_REQUIRED
    )
    challenge = None if status_gated else credential_challenge_seen(failure, probes, headers)
    status: int | None
    if session_gated:
        assert failure is not None  # noqa: S101 — session_gated implies it
        if failure.reason is ConnectionErrorReason.CREDENTIAL_REQUIRED:
            status = failure.status_code
        else:
            status = failure.status_code or (403 if failure.reason is ConnectionErrorReason.FORBIDDEN else 401)
    else:
        status = probed_status or 401
    gate = describe_gate(status, challenge)
    # Any credential header counts (Authorization, X-API-Key, ...). "Rejected" also requires that the session itself was
    # refused; the gate probe runs anonymously, so its 401 says nothing about the
    # caller's token, and a session that died elsewhere never exercised it.
    credentials_rejected = session_gated and has_credential(headers)
    if credentials_rejected:
        logger.info("Server rejected the provided credentials — running a partial audit of the observable surface.")
        logger.info("(Check that the --token/--header credentials are valid for this server.)")
        return (
            f"Server rejected the provided credentials ({gate}); scored the unauthenticated "
            "surface only — check that the token or headers are valid for this server."
        )
    if not session_gated and has_credential(headers):
        # Gated per an anonymous probe, but the session failed
        # separately — say so, and do not blame the credential.
        session_status = failure.status_code if failure is not None else None
        detail = f" (HTTP {session_status})" if session_status else ""
        logger.info(
            "Server requires authentication, and the session could not be established%s — "
            "running a partial audit of the observable surface.",
            detail,
        )
        logger.info("(Your credentials were not exercised: the connection failed before they were used.)")
        return (
            f"Server requires authentication ({gate}); the session could not be "
            f"established{detail}, so the supplied credentials were never exercised — scored the "
            "unauthenticated surface only."
        )
    if challenge is not None:
        hint = credential_hint(challenge)
        logger.info("Server requires a credential — running a partial audit of the observable surface.")
        logger.info(
            "(The server answered %s Pass it with %s.)", end_sentence(describe_gate(status, challenge, " with ")), hint
        )
        return f"Server requires a credential ({gate}); scored the unauthenticated surface only — pass it with {hint}."
    logger.info("Server requires authentication — running a partial audit of the observable surface.")
    logger.info("(Pass a token with --token or --header to audit behind the gate.)")
    return (
        f"Server requires authentication ({gate}); scored the unauthenticated surface "
        "only — pass a token to audit behind the gate."
    )


def end_sentence(text: str) -> str:
    """Append a full stop unless the text already ends with one, inside or outside a closing quote."""
    return text if text.rstrip('"').endswith((".", "!", "?")) else f"{text}."


def credential_challenge_seen(
    failure: ConnectionFailure | None, probes: dict[str, ProbeResult] | None, headers: dict[str, str]
) -> dict[str, Any] | None:
    """Return the credential refusal (code, quoted message, header) the session or the anonymous probe saw."""
    if failure is not None and failure.reason is ConnectionErrorReason.CREDENTIAL_REQUIRED:
        return failure.challenge
    unauthenticated = (probes or {}).get(PROBE_UNAUTHENTICATED)
    if unauthenticated is None:
        return None
    error = {"code": unauthenticated.details.get("error_code"), "message": unauthenticated.details.get("error_message")}
    return challenge_summary(error, headers) if credential_refused(unauthenticated.details) else None


def describe_gate(status: int | None, challenge: dict[str, Any] | None, joiner: str = ", ") -> str:
    """Describe the gate: 'HTTP 401', or 'HTTP 200<joiner>JSON-RPC error -32001: "…"' for a credential refusal."""
    if challenge is None:
        return f"HTTP {status}"
    error = f"JSON-RPC error {challenge['error_code']}: {challenge['message']}"
    return f"HTTP {status}{joiner}{error}" if status is not None else error


def credential_hint(challenge: dict[str, Any]) -> str:
    """Return how to pass the credential: the header the server named, else the generic flags."""
    header = challenge.get("header")
    if header is None or header.lower() == "authorization":
        return "--token or --header"
    return f'--header "{header}: <value>"'


async def _apply_oauth(args: argparse.Namespace, headers: dict[str, str], target: str | StdioCommand) -> None:
    """Run the --oauth browser flow and place the token into the header dict.

    Exits with code 1 on flag conflicts or a failed flow; a no-op when
    --oauth was not requested.
    """
    if (args.client_id is not None or args.callback_port is not None) and not args.oauth:
        logger.error("Usage error: --client-id / --callback-port only make sense together with --oauth")
        sys.exit(1)
    if not args.oauth:
        return
    if args.callback_port is not None and not 1 <= args.callback_port <= 65535:
        logger.error("Usage error: --callback-port must be between 1 and 65535")
        sys.exit(1)
    # Only an Authorization header conflicts: a gateway API key can travel with the OAuth token.
    if any(name.lower() == "authorization" and value.strip() for name, value in headers.items()):
        logger.error(
            "Usage error: --oauth conflicts with an existing Authorization credential "
            "(--token, an Authorization --header, or the MCPSCORE_TOKEN environment variable) — pick one"
        )
        sys.exit(1)
    if not isinstance(target, str) or not target.startswith(("http://", "https://")):
        logger.error("Usage error: --oauth requires an HTTP(S) server URL")
        sys.exit(1)
    from mcpscore.oauth import OAuthFlowError, obtain_token_interactively

    try:
        access_token = await obtain_token_interactively(
            target, client_id=args.client_id, callback_port=args.callback_port
        )
    except OAuthFlowError as e:
        logger.error("OAuth: %s", e)  # noqa: TRY400 — user-facing outcome, not a traceback
        sys.exit(1)
    # Replace any case-variant of the header (e.g. a blank 'authorization:')
    # so the wire never carries duplicate Authorization headers.
    for key in [name for name in headers if name.lower() == "authorization"]:
        del headers[key]
    headers["Authorization"] = f"Bearer {access_token}"
    logger.info("OAuth flow completed — token held in memory only for this audit.")


def _exit_if_redirected(failure: ConnectionFailure | None, target_display: str) -> None:
    """Exit 2 with the redirect target when the session's requests were redirected.

    Runs after the modern-only check: the legacy ``initialize`` may be the
    only request the server redirects, and the probes apply the same policy
    (mcp 2.2.0 follows a redirect only within the endpoint's origin, keeping
    the request), so a server answering ``server/discover`` at this URL is
    still audited. Once that has found nothing, a partial audit could say no
    more than the failure already does: the fix is the redirect target.
    """
    if failure is not None and failure.reason is ConnectionErrorReason.REDIRECTED:
        logger.error(failure.message)
        logger.error("Error connecting to the MCP server: %s", target_display)
        sys.exit(2)


async def cleanup_server(
    client: MCPClient, fixture: FilesystemFixture | None, network_fixture: NetworkFixture | None = None
) -> None:
    """Stop the server, then remove the filesystem fixture and stop the network listeners it was using."""
    try:
        await client.cleanup()
    finally:
        try:
            if fixture is not None:
                fixture.cleanup()
        finally:
            if network_fixture is not None:
                network_fixture.cleanup()


async def async_main() -> None:
    """Execute the main entry point for the mcpscore CLI application.

    Orchestrates the audit process by:
    1. Parsing command line arguments for the server path or URL
    2. Creating MCP client and auditor instances
    3. Auto-detecting transport and connecting to the MCP server
    4. Running the audit process and displaying results
    5. Optionally emitting a JSON report to stdout (--json) and SARIF (--sarif)
    6. Cleaning up resources

    Supports local servers (.py, .js) via STDIO and remote servers via
    Streamable HTTP or SSE (auto-detected). When the legacy connection fails
    against an HTTP(S) target, the server is checked for modern-only
    (2026-07-28 stateless lifecycle) support and audited via probes if so.

    Exits with code 1 on usage errors, code 2 if connection fails and the
    server shows no modern-lifecycle support either, code 3 when the audit
    completed but a --fail-under / --fail-under-readiness gate failed, or
    code 4 when the audit completed but a --smoke check failed.
    """
    # Parse before greeting: --version and --help exit during parsing, and
    # neither should be preceded by a banner.
    args = parse_cli_args()
    configure_logging(verbose=args.verbose)

    # Resolve the target before greeting: an invalid target/--stdio combination
    # is a usage error, and (like argparse's own) it should not be preceded by
    # a banner.
    try:
        target = resolve_target(args)
        validate_output_flags(args)
    except ValueError as e:
        logger.error("Usage error: %s", e)  # noqa: TRY400 — usage error, not an exception to trace
        sys.exit(1)

    logger.info("Welcome to mcpscore!")
    warn_misplaced_stdio_options(args.stdio)

    config = resolve_rule_config(args)

    # A package audit shares no machinery with a server audit past this point:
    # no headers, no OAuth, no client, no transport detection, no cleanup.
    if isinstance(target, PackageCoordinate):
        sys.exit(await run_package_audit(args, target, config))

    try:
        headers = collect_headers(args)
    except ValueError as e:
        logger.error("Usage error: %s", e)  # noqa: TRY400 — usage error, not an exception to trace
        sys.exit(1)

    # What the report and log lines call the target: the URL/path itself, or
    # the joined command line for a --stdio server.
    target_display = target if isinstance(target, str) else target.display

    await _apply_oauth(args, headers, target)

    if headers:
        logger.info("Using %d custom header(s).", len(headers))

    client: MCPClient = MCPClient(headers=headers or None)
    auditor: MCPAuditor = MCPAuditor(headers=headers or None, config=config)
    fixture: FilesystemFixture | None = None
    network_fixture: NetworkFixture | None = None
    allowed_origin_given = _uses_allowed_origin(target)

    # Set for this task's context, so every request of the audit, and the tasks it starts, shares one pacer.
    start_throttle_pacing(getattr(args, "throttle_wait", DEFAULT_MAX_WAIT_S))
    # Everything below runs inside one try/finally: failed detection attempts
    # can leave resources on the client's exit stack, so every path out —
    # early returns, sys.exit(2), audit errors — must reach cleanup().
    try:
        target, fixture = prepare_filesystem_fixture(target)
        network_configured = args.smoke and config is not None and config.smoke_network is not None
        target, network_fixture = prepare_network_fixture(target, configured=network_configured)
        success, transport = await client.detect_and_connect(target)

        if not success:
            http_url = target if isinstance(target, str) and target.startswith(("http://", "https://")) else None
            failure = client.last_connection_error
            # Only outcomes that could mean "modern-only server" are worth a retry.
            # A missing executable, a denied launch or a timed-out handshake is not,
            # and retrying those is misleading and possibly side-effectful.
            stdio_fallback_allowed = failure is None or failure.reason is ConnectionErrorReason.UNKNOWN
            modern_target = http_url
            if modern_target is None and stdio_fallback_allowed:
                modern_target = client.stdio_params
            if modern_target is not None:
                logger.info("Legacy connection failed — checking for a modern-only (stateless lifecycle) MCP server...")
                if await auditor.audit_modern_only(modern_target):
                    logger.info(
                        "Modern-only MCP server detected: audited via stateless probes (no legacy session available)."
                    )
                    smoke = (
                        SmokeReport.not_executed(
                            "smoke checks need an established session; the modern-only probe audit has none"
                        )
                        if args.smoke
                        else None
                    )
                    finish_server_audit(args, auditor, target_display, auditor.audit_data.transport_type, smoke=smoke)
                    return

            _exit_if_redirected(failure, target_display)
            if http_url is not None:
                session_gated = failure is not None and failure.reason in (
                    ConnectionErrorReason.UNAUTHORIZED,
                    ConnectionErrorReason.FORBIDDEN,
                    ConnectionErrorReason.CREDENTIAL_REQUIRED,
                )
                # A gated server does not always fail with 401: without a legacy endpoint the
                # handshake dies elsewhere (405 on the SSE fallback is common) and only the
                # probes see the challenge. Trust that observation too.
                probed_status = observed_auth_status(auditor.last_probes)
                if session_gated or probed_status is not None:
                    # Report the status of the *gate*, not of whatever ended the
                    # session: a server whose SSE fallback answers 405 is still
                    # gated at 401, and saying "requires authentication (HTTP
                    # 405)" would send the reader hunting the wrong problem.
                    partial_reason = gated_partial_reason(
                        failure,
                        auditor.last_probes,
                        headers,
                        session_gated=session_gated,
                        probed_status=probed_status,
                    )
                    await auditor.audit_partial(http_url, reason=partial_reason)
                    smoke = (
                        SmokeReport.not_executed(
                            "smoke checks need an authenticated session; the partial audit has none"
                        )
                        if args.smoke
                        else None
                    )
                    finish_server_audit(args, auditor, target_display, auditor.audit_data.transport_type, smoke=smoke)
                    return
            elif failure is not None and failure.detail is not None:
                # Generic handshake failures are held back while probing: a
                # modern-only server rejecting initialize is expected. Once
                # the fallback declines, restore the actionable root cause.
                logger.error("Stdio connection failure: %s", failure.message)
            logger.error("Error connecting to the MCP server: %s", target_display)
            sys.exit(2)

        logger.info("Connected to the MCP server: %s", target_display)
        logger.info("Transport: %s", transport)

        logger.info("Starting the audit...")
        await auditor.audit(client)
        smoke = (
            await run_smoke_phase(
                args, client, auditor, config, fixture, network_fixture, allowed_origin_given=allowed_origin_given
            )
            if args.smoke
            else None
        )
        # A gate failure exits inside the try and still reaches cleanup() via
        # finally; the happy path returns normally (no SystemExit(0)).
        finish_server_audit(args, auditor, target_display, transport, smoke=smoke)
    finally:
        await cleanup_server(client, fixture, network_fixture)


def log_throttled(throttled: dict) -> None:
    """Say what the server's throttling left unobserved."""
    unobserved = (
        [f"{throttled['probes']} probe{'s' if throttled['probes'] != 1 else ''}"] if throttled["probes"] else []
    )
    unobserved += [f"the {name} listing" for name in throttled["listings"]]
    if calls := throttled.get("calls", 0):
        unobserved.append(f"{calls} skills or MCP Apps call{'s' if calls != 1 else ''}")
    if interrupted := throttled.get("interrupted", 0):
        unobserved.append(f"{interrupted} request{'s' if interrupted != 1 else ''} cut off while retrying")
    statuses = ", ".join(f"HTTP {status}" for status in throttled["statuses"])
    logger.warning(
        "⚠️  Throttled audit: the server kept answering %s, so %s went unobserved and their checks were skipped. "
        "Audit again later or raise --throttle-wait.",
        statuses,
        " and ".join(unobserved),
    )


class _SSETracebackFilter(logging.Filter):
    """Reduce the SDK's traceback for a stream that is not valid SSE to one line with its cause."""

    def filter(self, record: logging.LogRecord) -> bool:
        error = record.exc_info[1] if record.exc_info else None
        if isinstance(error, SSEError):
            record.msg = f"{record.getMessage()}: {failure_cause(error)}"
            record.args = None
            record.exc_info = None
        return True


_SSE_TRACEBACK_FILTER = _SSETracebackFilter()


def configure_logging(*, verbose: bool = False) -> None:
    """Send logs to stderr, keeping per-request HTTP lines and debug detail for --verbose."""
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    logging.getLogger("mcpscore").setLevel(logging.DEBUG if verbose else logging.INFO)
    for name in ("httpx2", "httpcore2"):
        logging.getLogger(name).setLevel(logging.INFO if verbose else logging.WARNING)
    sse_logger = logging.getLogger("mcp.client.sse")
    if verbose:
        sse_logger.removeFilter(_SSE_TRACEBACK_FILTER)
    else:
        sse_logger.addFilter(_SSE_TRACEBACK_FILTER)


def main() -> None:
    """Entry point for the mcpscore CLI command.

    This function is called when running `mcpscore` from the command line.
    It sets up logging (to stderr, keeping stdout clean for --json output)
    and runs the async main function.
    """
    configure_logging()
    asyncio.run(async_main())


if __name__ == "__main__":
    main()
