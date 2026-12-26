import asyncio
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
import errno
import json
import logging
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import traceback
from typing import TYPE_CHECKING, Any, Self
from uuid import uuid4

import anyio
import httpx2
from mcp import (
    ClientSession,
    InitializeResult,
    ListPromptsResult,
    ListResourcesResult,
    ListToolsResult,
    StdioServerParameters,
)
from mcp.client.sse import sse_client
from mcp.client.stdio import get_default_environment, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import Implementation
from mcp_types import (
    INTERNAL_ERROR,
    ListResourceTemplatesResult,
    PaginatedRequestParams,
    Prompt,
    Request,
    Resource,
    ResourceTemplate,
    Tool,
)
from pydantic import BaseModel, ConfigDict, ValidationError

from .apps import UI_EXTENSION, UI_EXTENSION_SETTINGS
from .credential_challenge import challenge_summary, is_credential_challenge, redact_values
from .diagnostics import validation_diagnostics
from .enums import ConnectionErrorReason, MCPTransportType
from .pacing import PacedDeadline, is_retry, paced_deadline, paced_timeout, paced_wait_budget, paced_wait_for
from .probes import (
    AUTH_GATED_STATUSES,
    CLIENT_NAME,
    ERROR_INVALID_PARAMS,
    ERROR_METHOD_NOT_FOUND,
    INVALID_CURSOR_PREFIX,
    ProbeOutcome,
    ProbeResult,
    client_version,
    failure_cause,
    throttled_result,
)
from .redirects import REFUSED_DOWNGRADE, REFUSED_TOO_MANY, RefusedRedirect, send_within_origin, unfollowed_redirect
from .sdk_errors import is_sdk_timeout, refuses_credential
from .session_reads import SESSION_READ_LIMIT, cap_body
from .skills import SKILLS_EXTENSION, HTTPRefusedCallError, UnreadAnswerError
from .throttling import THROTTLED_STATUSES
from .tls import async_client

if TYPE_CHECKING:
    from contextlib import AbstractAsyncContextManager


logger = logging.getLogger(__name__)

ERROR_NO_ACTIVE_SESSION = "No active session, connect to the MCP server first!"


SERVER_STDERR_PREFIX = "server stderr: "
"""Marks each line a local server writes to stderr, so it is not mistaken for mcpscore output."""

SERVER_STDERR_LINE_LIMIT = 8192
"""Longest stderr line relayed in one piece; longer output is split so the relay stays bounded."""

SERVER_STDERR_HELD_LINES = 500
"""Most stderr lines held back during the handshake; older ones are dropped and counted."""

_MISSING_MODULE = re.compile(r"^ModuleNotFoundError: No module named '([^']+)'")

_SCRIPT_INTERPRETERS: Mapping[str, str] = {".py": "python", ".js": "node"}
"""Interpreter to suggest when a --stdio command names a script instead of an executable."""


_WINDOWS = os.name == "nt"
"""Platform switch for launch hints, held here so tests can flip it without touching ``os``."""


_CMD_METACHARACTERS = frozenset("&^()%!")
"""cmd.exe characters that are legal in a Windows path and need double quotes to paste literally."""


def _paste_quote_windows(part: str) -> str:
    """Quote one argument for pasting into cmd.exe or PowerShell.

    ``list2cmdline`` covers what ``CreateProcess`` needs (whitespace, quotes);
    cmd.exe additionally interprets its metacharacters unless the argument is
    double-quoted. The other shell characters cannot appear in a Windows path.
    """
    quoted = subprocess.list2cmdline([part])
    if quoted.startswith('"') or not (_CMD_METACHARACTERS & set(part)):
        return quoted
    return f'"{quoted}"'


def _paste_ready(parts: list[str]) -> str:
    """Render a command line the user can paste into their own shell.

    ``shlex.join`` quotes for POSIX shells; ``cmd.exe`` keeps single quotes
    literally, so Windows gets double-quoted arguments instead.
    """
    if _WINDOWS:
        return " ".join(_paste_quote_windows(part) for part in parts)
    return shlex.join(parts)


def is_exec_format_error(error: OSError) -> bool:
    """Whether the OS refused to execute the file's format (no shebang, wrong binary)."""
    return error.errno == errno.ENOEXEC or getattr(error, "winerror", None) == _WINDOWS_BAD_EXE_FORMAT


_WINDOWS_BAD_EXE_FORMAT = 193
"""ERROR_BAD_EXE_FORMAT: Windows' answer to running a file that is not an executable."""


def stdio_launch_hint(command: str, *, permission_denied: bool = False, exec_format: bool = False) -> str:
    """Explain why the OS could not launch a --stdio command, with the fix.

    A script name is the common mistake: the OS looks it up on PATH as an
    executable, so the message shows the interpreter form instead.
    """
    interpreter = _SCRIPT_INTERPRETERS.get(Path(command).suffix.lower())
    if interpreter is not None:
        run_it = _paste_ready(["--stdio", interpreter, command])
        if interpreter == "python":
            run_it += f" (inside a uv project: {_paste_ready(['--stdio', 'uv', 'run', command])})"
        if exec_format:
            return (
                f"'{command}' is executable but has no usable shebang, so the OS cannot run it directly. "
                f"Add one, or launch it with its interpreter: {run_it}"
            )
        names_a_path = os.sep in command or (os.altsep is not None and os.altsep in command)
        if not permission_denied and names_a_path and not _WINDOWS and os.access(command, os.X_OK):
            # exec of a +x script fails with ENOENT when its shebang interpreter is absent.
            # A bare name is looked up on PATH instead, so the file in the current
            # directory says nothing about why the launch failed.
            return (
                f"'{command}' is executable but could not be launched: its shebang interpreter is missing "
                f"or wrong. Fix the shebang, or launch it with its interpreter: {run_it}"
            )
        if permission_denied or Path(command).is_file():
            return f"'{command}' is a script, not an executable command. Launch it with its interpreter: {run_it}"
        return f"Server script not found: '{command}'. Check the path, then launch it with its interpreter: {run_it}"
    if exec_format:
        return (
            f"'{command}' is not an executable this system can run (exec format error). "
            "Build it for this platform, or launch it with its interpreter: --stdio <interpreter> <file>"
        )
    if permission_denied:
        return (
            f"Permission denied launching '{command}'. Make it executable (chmod +x) "
            "or launch it with its interpreter: --stdio <interpreter> <file>"
        )
    return f"Command not found: '{command}'. Please ensure it is installed and on PATH."


class ServerStderrRelay:
    """Forward a local server's stderr into the log, one prefixed line at a time.

    The SDK passes ``errlog`` to the subprocess, which needs a real file
    descriptor, so the relay owns a pipe: the server writes to it and a
    daemon thread reads it back into the logger. Leaving the context closes
    this side; the thread ends once the server's side closes.

    With ``hold=True`` lines are kept back until ``release`` or ``discard``,
    so a launch failure the caller can explain is not preceded by the
    server's raw traceback.
    """

    JOIN_TIMEOUT_S: float = 2.0
    """How long to wait for the pump to drain after the server's side of the pipe closes."""

    def __init__(self, *, hold: bool = False) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._holding = hold
        self._held: deque[str] = deque(maxlen=SERVER_STDERR_HELD_LINES)
        self._dropped = 0

    def start(self) -> Self:
        """Open the pipe and begin pumping; ``errlog`` is ready to hand to the server process."""
        read_fd, write_fd = os.pipe()
        self.errlog = os.fdopen(write_fd, "w", encoding="utf-8")
        self._reader = threading.Thread(target=self._pump, args=(read_fd,), name="mcpscore-server-stderr", daemon=True)
        self._reader.start()
        return self

    def close(self) -> None:
        """Close this side of the pipe and wait for the pump to drain (blocking)."""
        self.errlog.close()
        self._reader.join(timeout=self.JOIN_TIMEOUT_S)

    async def aclose(self) -> None:
        """Close like ``close`` but wait off the event loop, so a slow drain never stalls it."""
        self.errlog.close()
        await asyncio.to_thread(self._reader.join, self.JOIN_TIMEOUT_S)

    def release(self) -> None:
        """Log the held lines and relay every later line as it arrives."""
        self._flush(logging.INFO)

    def discard(self) -> None:
        """Keep the held lines for --verbose only, then relay later lines as usual."""
        self._flush(logging.DEBUG)

    def missing_module(self) -> str | None:
        """Name of the module a Python server's held stderr says it could not import."""
        with self._lock:
            for line in reversed(self._held):
                if match := _MISSING_MODULE.match(line):
                    return match.group(1)
        return None

    def _flush(self, level: int) -> None:
        with self._lock:
            if self._dropped:
                logger.log(level, "%s(%d earlier lines omitted)", SERVER_STDERR_PREFIX, self._dropped)
            for line in self._held:
                logger.log(level, "%s%s", SERVER_STDERR_PREFIX, line)
            self._held.clear()
            self._dropped = 0
            self._holding = False

    def _emit(self, line: str) -> None:
        with self._lock:
            if not self._holding:
                logger.info("%s%s", SERVER_STDERR_PREFIX, line)
                return
            if len(self._held) == self._held.maxlen:
                self._dropped += 1
            self._held.append(line)

    def __enter__(self) -> Self:
        return self.start()

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _pump(self, read_fd: int) -> None:
        # Bounded reads: a server that never writes a newline must not grow
        # this process; a long line is relayed in pieces instead.
        with os.fdopen(read_fd, "r", encoding="utf-8", errors="replace") as stream:
            while chunk := stream.readline(SERVER_STDERR_LINE_LIMIT):
                self._emit(chunk.rstrip("\r\n"))


_PROJECT_FILES = ("pyproject.toml", "requirements.txt")
"""Files that say how to build a Python server's environment, preferred in this order."""


def _nearest_project_file(script: str) -> Path | None:
    """Find the closest pyproject.toml or requirements.txt above the script, stopping at its repository root."""
    for folder in Path(script).resolve().parents:
        for name in _PROJECT_FILES:
            if (folder / name).is_file():
                return folder / name
        if (folder / ".git").exists():
            return None
    return None


def _relative_to_cwd(path: Path) -> str:
    """Show a path relative to the working directory when it lies inside it."""
    try:
        return str(path.relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _venv_python(folder: Path) -> Path | None:
    """Return the interpreter of a ``.venv`` in this folder, if there is one."""
    python = folder / ".venv" / ("Scripts/python.exe" if _WINDOWS else "bin/python")
    return python if python.is_file() else None


def _uv_installed() -> bool:
    """Report whether a ``uv`` executable is on PATH; ``pip install mcpscore`` does not bring one."""
    return shutil.which("uv") is not None


def _uv_launch(project_file: Path, script: str) -> list[str]:
    """Build the ``uv run`` command that starts the script with the project's dependencies."""
    if project_file.name != "pyproject.toml":
        return ["uv", "run", "--with-requirements", _relative_to_cwd(project_file), script]
    if project_file.parent == Path.cwd().resolve():
        return ["uv", "run", script]
    return ["uv", "run", "--project", _relative_to_cwd(project_file.parent), script]


def missing_dependency_hint(script: str, module: str) -> str:
    """Explain that a .py server cannot import its dependencies under mcpscore's Python, with the fix.

    The suggested command runs the server in its own project environment:
    ``uv run`` when uv is installed, else the project's ``.venv`` Python,
    else a placeholder for the interpreter that has the dependencies.
    """
    project_file = _nearest_project_file(script)
    folder = project_file.parent if project_file is not None else Path(script).resolve().parent
    venv_python = _venv_python(folder)
    if project_file is not None and _uv_installed():
        run_it = _paste_ready(["mcpscore", "--stdio", *_uv_launch(project_file, script)])
    elif venv_python is not None:
        run_it = _paste_ready(["mcpscore", "--stdio", _relative_to_cwd(venv_python), script])
    else:
        run_it = f"mcpscore --stdio <python-with-its-dependencies> {_paste_ready([script])}"
    return (
        f"{script} could not start: No module named '{module}'. mcpscore runs a .py file with its own Python, "
        f"which does not have the server's dependencies. Run it in its own environment instead: {run_it}"
    )


@asynccontextmanager
async def relayed_stdio_client(server_params: StdioServerParameters, relay: ServerStderrRelay | None = None):
    """Open the SDK stdio transport with the server's stderr relayed into the log."""
    relay = (relay or ServerStderrRelay()).start()
    try:
        async with stdio_client(server_params, errlog=relay.errlog) as streams:
            yield streams
    finally:
        await relay.aclose()


@dataclass(frozen=True)
class StdioCommand:
    """A local MCP server launched as an arbitrary stdio command.

    Generalizes the ``.py``/``.js`` file targets to any language: a compiled
    Go binary, ``java -jar server.jar``, ``dotnet run --project …``, and so
    on. The command is executed directly (no shell), so arguments need no
    quoting and behave identically across platforms.

    Attributes:
        command: The executable to launch (resolved on PATH or a file path).
        args: Arguments passed to the executable, in order.
        env: Extra environment variables for the server process, merged over
            the SDK's minimal default environment. None inherits the default.
            Excluded from the repr — env values are secrets by assumption and
            must never surface in logs or tracebacks.

    """

    command: str
    args: tuple[str, ...] = ()
    env: Mapping[str, str] | None = field(default=None, hash=False, repr=False)

    @property
    def display(self) -> str:
        """Return the human-readable command line (for logs and the report)."""
        return shlex.join([self.command, *self.args])


HANDSHAKE_TIMEOUT_S = 30
"""Default timeout for the MCP initialize handshake performed during connect."""

REQUEST_TIMEOUT_S = 60.0
"""Deadline for every in-session request (catalog listings and re-initialize).

Passed to ``ClientSession(read_timeout_seconds=...)``, whose SDK default is
``None`` — without it a server that accepts a connection and then never answers
``tools/list`` stalls an audit forever. ``MAX_LISTING_PAGES`` bounds how many
pages can succeed; it bounds no time at all, and stdio and SSE have no
transport-level read timeout to fall back on.

Sized to match the HTTP transport's 60s read timeout, so the session deadline
does not fire before the transport's own on HTTP servers."""

LISTING_TIMEOUT_S = 180.0
"""Total budget for one paginated listing, across all of its pages.

Per-request deadlines alone still permit ``MAX_LISTING_PAGES`` times the request
deadline — a server that answers every page one second before the timeout would
hold an audit for hours. A partial listing is already a first-class outcome
(``incomplete_listings``), so exhausting this budget degrades rather than
fails."""

MAX_LISTING_PAGES = 100
"""Safety bound for a single paginated MCP listing."""

INVALID_CURSOR_PROBE_TIMEOUT_S = 10.0
"""Deadline for one in-session invalid-cursor observation."""


_REASON_MESSAGES: dict[ConnectionErrorReason, str] = {
    ConnectionErrorReason.INVALID_URL: "Invalid server URL or path.",
    ConnectionErrorReason.UNREACHABLE: "Could not reach the server (connection refused, DNS failure, or host down).",
    ConnectionErrorReason.TIMEOUT: "The server did not respond in time.",
    # Auth-gated servers are auditable: no session opens, but the caller runs a
    # partial audit of the observable surface (auth posture, TLS, transport).
    # These messages state the observation only — the actionable hint belongs to
    # the caller, which knows whether it can carry credentials at all (the CLI
    # suggests --token; the web service cannot).
    ConnectionErrorReason.UNAUTHORIZED: "The MCP server requires authentication (HTTP 401).",
    ConnectionErrorReason.FORBIDDEN: "The MCP server refused access (HTTP 403).",
    ConnectionErrorReason.CREDENTIAL_REQUIRED: "The MCP server requires a credential.",
    ConnectionErrorReason.HTTP_ERROR: "The server returned an HTTP error during the MCP handshake.",
    ConnectionErrorReason.REDIRECTED: (
        "The server answered with a redirect mcpscore does not follow (like the MCP SDK, it follows a redirect "
        "only when it stays on the endpoint's origin and keeps the request as sent) — audit the redirect target "
        "instead if it is the intended server."
    ),
    ConnectionErrorReason.NOT_MCP: (
        "The endpoint was reachable but did not complete an MCP handshake — it may not be an MCP server."
    ),
    ConnectionErrorReason.UNKNOWN: "Could not connect to the MCP server.",
}

# Higher rank = more informative/actionable. When auto-detect tries multiple
# transports and all fail, the most informative failure is the one worth
# reporting (e.g. a streamable-HTTP 401 beats an SSE 405 from the same server).
_REASON_RANK: dict[ConnectionErrorReason, int] = {
    ConnectionErrorReason.UNKNOWN: 0,
    ConnectionErrorReason.NOT_MCP: 1,
    ConnectionErrorReason.HTTP_ERROR: 2,
    ConnectionErrorReason.INVALID_URL: 3,
    ConnectionErrorReason.UNREACHABLE: 4,
    ConnectionErrorReason.TIMEOUT: 4,
    # A refused redirect names the URL to audit instead: more actionable than
    # a transport failure, and either transport may be the one to observe it
    # (a timed-out POST, then a redirected SSE GET), so it must not tie with
    # them — ties keep the first transport's failure.
    ConnectionErrorReason.REDIRECTED: 5,
    ConnectionErrorReason.FORBIDDEN: 6,
    ConnectionErrorReason.UNAUTHORIZED: 6,
    ConnectionErrorReason.CREDENTIAL_REQUIRED: 6,
}


@dataclass(frozen=True)
class ConnectionFailure:
    """Why the most recent connection attempt failed, with an actionable message."""

    reason: ConnectionErrorReason
    status_code: int | None = None
    detail: str | None = None
    """Sanitized underlying exception text, when a generic failure supplied it."""
    location: str | None = None
    """Absolute target of the redirect the server answered with, for REDIRECTED."""
    redirect_reason: str | None = None
    """Why the redirect was refused ("another origin", ...), for REDIRECTED."""
    challenge: dict[str, Any] | None = None
    """The refusal's ``error_code``, quoted ``message`` and named ``header``, for CREDENTIAL_REQUIRED."""

    @property
    def message(self) -> str:
        base = _REASON_MESSAGES[self.reason]
        # For an unclassified HTTP error, surface the actual status code.
        if self.reason is ConnectionErrorReason.HTTP_ERROR and self.status_code is not None:
            return f"The server returned HTTP {self.status_code} during the MCP handshake."
        if self.reason is ConnectionErrorReason.REDIRECTED and self.location is not None:
            status = f" (HTTP {self.status_code})" if self.status_code is not None else ""
            why = f" ({self.redirect_reason})" if self.redirect_reason else ""
            if self.redirect_reason == REFUSED_TOO_MANY:
                # The target is the last hop of a loop or an over-long chain,
                # not a URL to audit: the endpoint never answers directly.
                return (
                    f"The server redirected{status} to {self.location}, which mcpscore stopped following{why} — "
                    "the endpoint redirects in a loop or a chain past the redirect budget; fix the server or "
                    "proxy so the endpoint answers directly."
                )
            if self.redirect_reason == REFUSED_DOWNGRADE:
                # Never recommend the plaintext target: a token or custom
                # header would travel in the clear. Suggest the https form
                # and the usual cause, as the SDK's own message does.
                https_form = httpx2.URL(self.location).copy_with(scheme="https")
                return (
                    f"The server redirected{status} to {self.location}, which mcpscore does not follow{why} — "
                    "the server is likely behind a TLS-terminating proxy whose forwarded headers it does not "
                    f"trust; try {https_form} instead, or fix the proxy settings."
                )
            return (
                f"The server redirected{status} to {self.location}, which mcpscore does not follow{why} — "
                "audit that URL instead if it is the intended server."
            )
        if self.reason is ConnectionErrorReason.CREDENTIAL_REQUIRED and self.challenge is not None:
            status = f"HTTP {self.status_code}, " if self.status_code is not None else ""
            return f"{base[:-1]} ({status}JSON-RPC error {self.challenge['error_code']}: {self.challenge['message']})."
        if self.detail is not None:
            return f"{base} Details: {self.detail}"
        return base


LISTING_METHODS = {
    "tools": "tools/list",
    "resources": "resources/list",
    "resource_templates": "resources/templates/list",
    "prompts": "prompts/list",
}
"""The JSON-RPC method behind each listing name."""


def _call_key(method: str, params: Any) -> tuple[str, str | None]:
    """Identify a call by its method and the ``uri`` or ``name`` it targets."""
    target = params.get("uri", params.get("name")) if isinstance(params, dict) else None
    return method, target if isinstance(target, str) else None


def reason_for_status(status_code: int) -> ConnectionErrorReason:
    """Map an HTTP status code seen during connect to a failure reason."""
    if status_code == 401:
        return ConnectionErrorReason.UNAUTHORIZED
    if status_code == 403:
        return ConnectionErrorReason.FORBIDDEN
    return ConnectionErrorReason.HTTP_ERROR


def find_http_status_error(exc: BaseException) -> httpx2.HTTPStatusError | None:
    """Find an ``HTTPStatusError`` anywhere in an exception tree.

    Transport teardown surfaces the real cause buffered inside an
    ``ExceptionGroup`` (and possibly chained via ``__cause__``/``__context__``);
    walk all of it to recover the response the server actually returned.
    """
    seen: set[int] = set()
    stack: list[BaseException | None] = [exc]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, httpx2.HTTPStatusError):
            return current
        if isinstance(current, BaseExceptionGroup):
            stack.extend(current.exceptions)
        stack.append(current.__cause__)
        stack.append(current.__context__)
    return None


def find_credential_challenge(exc: BaseException) -> MCPError | None:
    """Find a JSON-RPC error refusing a credential anywhere in an exception tree."""
    seen: set[int] = set()
    stack: list[BaseException | None] = [exc]
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, MCPError) and is_credential_challenge(current.error.model_dump()):
            return current
        if isinstance(current, BaseExceptionGroup):
            stack.extend(current.exceptions)
        stack.append(current.__cause__)
        stack.append(current.__context__)
    return None


_UNOBSERVED_STATUSES = THROTTLED_STATUSES | AUTH_GATED_STATUSES
"""HTTP statuses that settle a call on their own: throttled or gated, whether or not the body was read."""


def _refused_for_credential(exc: MCPError, status: int | None) -> bool:
    """Whether a failed call was stopped by a gate: HTTP 401/403, or a JSON-RPC error refusing a credential.

    A throttled answer is never a gate, whatever its body says.
    """
    if status in THROTTLED_STATUSES:
        return False
    return status in AUTH_GATED_STATUSES or refuses_credential(exc)


def _gated_cursor_result(probe_id: str, details: dict[str, Any]) -> ProbeResult:
    """Return the result of an invalid-cursor probe whose listing was refused for a credential."""
    reason = "listing was refused for a credential; cursor validation not observable"
    return ProbeResult(probe_id, ProbeOutcome.NOT_APPLICABLE, {**details, "credential_refusal": True, "reason": reason})


def extract_http_status(exc: BaseException) -> int | None:
    """Find an HTTP status code anywhere in an exception tree (see :func:`find_http_status_error`)."""
    error = find_http_status_error(exc)
    return error.response.status_code if error is not None else None


def _printable_detail(normalized: str) -> str:
    """Escape non-printable characters and cap the length of one-line failure text."""

    def printable(char: str) -> str:
        if char.isprintable():
            return char
        codepoint = ord(char)
        if codepoint <= 0xFF:
            return f"\\x{codepoint:02x}"
        if codepoint <= 0xFFFF:
            return f"\\u{codepoint:04x}"
        return f"\\U{codepoint:08x}"

    return "".join(printable(char) for char in normalized)[:500]


def _describe_failure(exc: BaseException) -> str:
    """Return the innermost cause as one printable line."""
    return _printable_detail(failure_cause(exc))


def _preferred_failure(
    first: ConnectionFailure | None,
    second: ConnectionFailure | None,
) -> ConnectionFailure | None:
    """Pick the more informative of two failures (see ``_REASON_RANK``)."""
    if first is None:
        return second
    if second is None:
        return first
    return second if _REASON_RANK[second.reason] > _REASON_RANK[first.reason] else first


def _log_refused_redirect(status: int | None, refused: RefusedRedirect, server_url: str) -> None:
    logger.info(
        "Server answered with a redirect mcpscore does not follow (HTTP %s to %s: %s): %s",
        status,
        refused.target,
        refused.why,
        server_url,
    )


class RawRequest(Request[dict[str, Any], str]):
    """A request whose params pass through as given; the generic model drops fields it does not declare."""


class RawResult(BaseModel):
    """A result object kept as sent: every field passes through as an extra."""

    model_config = ConfigDict(extra="allow")


class MCPClient:
    """Client for connecting to and communicating with MCP (Model Context Protocol) servers.

    This class provides a high-level interface for:
    - Establishing connections to MCP servers via various transport methods
    - Initializing server sessions
    - Listing available tools and resources
    - Managing connection lifecycle and cleanup

    Supports STDIO (local server processes), Streamable HTTP, and SSE
    transports, with automatic transport detection.
    """

    def __init__(self, timeout: int | None = None, headers: dict[str, str] | None = None) -> None:
        """Initialize a new MCP client instance.

        Args:
            timeout: Deadline in seconds for the MCP ``initialize`` handshake
                during connect (None uses ``HANDSHAKE_TIMEOUT_S``). It does not
                govern in-session requests, which are bounded by
                ``REQUEST_TIMEOUT_S`` and ``LISTING_TIMEOUT_S``.
            headers: Extra HTTP headers sent on every request to an HTTP(S)
                server, e.g. ``{"Authorization": "Bearer …"}`` to audit an
                auth-gated server. Ignored for stdio transports. Values are
                sensitive and are never logged or included in the report.

        Sets up the client with an empty session and async exit stack for resource management.

        """
        super().__init__()
        self.session: ClientSession | None = None
        self.exit_stack: AsyncExitStack = AsyncExitStack()
        self.timeout: int | None = timeout
        self.headers: dict[str, str] | None = headers or None
        self._init_result: InitializeResult | None = None
        self.incomplete_listings: set[str] = set()
        self.listing_errors: dict[str, dict[str, Any]] = {}

        # Transport metadata (populated after connection)
        self.transport_type: MCPTransportType | None = None
        self.url: str | None = None
        self.connection_time_ms: int | None = None

        # Fully-resolved launch parameters of a stdio server, kept so the
        # sessionless probes can start their own short-lived processes. The
        # audit's own process has already completed a legacy handshake, and a
        # probe must observe the server, not this connection's history.
        self.stdio_params: StdioServerParameters | None = None

        # Why the most recent failed connect attempt failed (None while
        # connected or before any attempt). Lets callers report an actionable
        # reason instead of a generic "could not connect".
        self.last_connection_error: ConnectionFailure | None = None
        # HTTP status recovered from a single attempt's buffered teardown error.
        self._pending_http_status: int | None = None
        self._pending_refused_redirect: RefusedRedirect | None = None
        # HTTP error statuses of session calls, keyed by _call_key, until the failed call claims its own. The key
        # assumes no two identical calls are in flight at once; the Apps and Skills collectors read each URI once.
        self._refused_calls: dict[tuple[str, str | None], int] = {}
        # Session calls whose answer body went past SESSION_READ_LIMIT and was not read, keyed like _refused_calls.
        self._unread_calls: set[tuple[str, str | None]] = set()
        # HTTP status of the answer to this attempt's initialize, the exchange a handshake refusal came in.
        self._initialize_status: int | None = None

    async def detect_and_connect(self, server_path_or_url: str | StdioCommand) -> tuple[bool, MCPTransportType | None]:
        """Automatically detect transport type and connect to MCP server.

        Attempts to connect using Streamable HTTP first, then falls back to SSE.
        For local files (.py, .js), uses stdio transport. A ``StdioCommand``
        launches an arbitrary local server command over stdio (any language).

        Args:
            server_path_or_url: Path to server script, URL, or a StdioCommand

        Returns:
            Tuple of (success: bool, transport: MCPTransportType | None)

        """
        if isinstance(server_path_or_url, StdioCommand):
            success = await self._connect_with_stdio_command(server_path_or_url)
            return (success, MCPTransportType.STDIO if success else None)

        # Check if it's a local file path
        if server_path_or_url.endswith((".py", ".js")):
            if not await anyio.Path(server_path_or_url).is_file():
                logger.error("Server script not found: %s", server_path_or_url)
                self._record_failure(ConnectionErrorReason.UNREACHABLE)
                return (False, None)
            success = await self.connect_to_server(MCPTransportType.STDIO, server_path_or_url)
            return (success, MCPTransportType.STDIO if success else None)

        # Check if it's a URL
        if server_path_or_url.startswith(("http://", "https://")):
            # Try Streamable HTTP first
            logger.info("Attempting Streamable HTTP connection...")
            if await self.connect_to_server(MCPTransportType.STREAMABLE_HTTP, server_path_or_url):
                return (True, MCPTransportType.STREAMABLE_HTTP)
            http_failure = self.last_connection_error

            # An auth challenge proves an HTTP server answers this endpoint —
            # the legacy SSE fallback would face the same gate (or a 405) and
            # only add misleading diagnostics. Skip it; the caller runs the
            # credential-free partial audit instead.
            if http_failure is not None and http_failure.reason in (
                ConnectionErrorReason.UNAUTHORIZED,
                ConnectionErrorReason.FORBIDDEN,
                ConnectionErrorReason.CREDENTIAL_REQUIRED,
            ):
                logger.info(
                    "Endpoint requires authentication (%s) — skipping the legacy SSE fallback",
                    "a JSON-RPC credential refusal"
                    if http_failure.reason is ConnectionErrorReason.CREDENTIAL_REQUIRED
                    else f"HTTP {http_failure.status_code or '401/403'}",
                )
                return (False, None)

            # A refused redirect on the POST does not skip the SSE fallback: redirect
            # behaviour can differ by method, so the GET is sent and classified on its own.
            # The ranking below keeps the redirect diagnosis if the GET is redirected too.

            # Fall back to SSE
            logger.info("Streamable HTTP failed, trying SSE...")
            if await self.connect_to_server(MCPTransportType.SSE, server_path_or_url):
                return (True, MCPTransportType.SSE)

            # Both transports failed: report whichever failure is most
            # informative (e.g. an auth 401 from the HTTP attempt outranks a
            # generic 405 from the SSE fallback).
            self.last_connection_error = _preferred_failure(http_failure, self.last_connection_error)
            return (False, None)

        logger.error("Invalid server path or URL: %s", server_path_or_url)
        self._record_failure(ConnectionErrorReason.INVALID_URL)
        return (False, None)

    async def connect_to_server(self, transport: MCPTransportType, server_path: str) -> bool:
        """Connect to an MCP server using the specified transport method.

        Args:
            transport: The transport method to use (STDIO, STREAMABLE_HTTP, SSE)
            server_path: Path to the server script file (.py or .js) for STDIO,
                        or URL for HTTP/SSE transports

        Returns:
            True if a connection was successful, False otherwise

        Raises:
            Logs errors for unsupported transport types or invalid server paths/URLs

        """
        result: bool = False

        match transport:
            case MCPTransportType.STDIO:
                result = await self._connect_with_stdio(server_path)
            case MCPTransportType.STREAMABLE_HTTP:
                result = await self._connect_with_streamable_http(server_path)
            case MCPTransportType.SSE:
                result = await self._connect_with_sse(server_path)
            case _:
                logger.error("This protocol is not supported: %s", transport)

        return result

    async def _establish_session(
        self,
        transport_cm: "AbstractAsyncContextManager",
        transport: MCPTransportType,
        url: str | None,
    ) -> None:
        """Enter the transport, open a session, and verify the MCP handshake.

        A connection only counts as established once the server completes the
        MCP `initialize` handshake — merely opening the transport stream
        succeeds against any reachable endpoint, MCP server or not.

        The attempt runs on its own exit stack: on any failure the transport
        is torn down immediately (so a failed attempt never leaks into this
        client's lifecycle), and the exception is re-raised for the caller to
        classify. On success the contexts are transferred to the client's
        exit stack and session metadata is populated.
        """
        stack = AsyncExitStack()
        # Reset per-attempt teardown state so a stale status from a prior
        # transport attempt can't leak into this one's classification.
        self._pending_http_status = None
        self._pending_refused_redirect = None
        self._initialize_status = None
        try:
            start_time = time.perf_counter()
            streams = await stack.enter_async_context(transport_cm)
            read_stream, write_stream = streams[0], streams[1]
            session: ClientSession = await stack.enter_async_context(
                # client_info: identify as mcpscore, not the SDK default
                # ("mcp/0.1.0") — operators segment traffic by clientInfo, and
                # audit traffic should be recognizable (and greppable) as ours.
                ClientSession(
                    read_stream,
                    write_stream,
                    # Our own pace-aware bounds hold each request to REQUEST_TIMEOUT_S of server time.
                    read_timeout_seconds=REQUEST_TIMEOUT_S + paced_wait_budget(),
                    client_info=Implementation(name=CLIENT_NAME, version=client_version()),
                    # Some servers expose skills or UI tools only to a client that declares the extension.
                    extensions={SKILLS_EXTENSION: {}, UI_EXTENSION: UI_EXTENSION_SETTINGS},
                )
            )
            async with paced_timeout(self.timeout or HANDSHAKE_TIMEOUT_S):
                init_result: InitializeResult = await session.initialize()
            connection_time_ms = int((time.perf_counter() - start_time) * 1000)
        except BaseException:
            # Includes CancelledError thrown by the transport's anyio task
            # group when its background task fails (e.g. non-MCP endpoint).
            await self._discard_attempt(stack)
            raise

        self.exit_stack.push_async_callback(stack.pop_all().aclose)
        self.session = session
        self._init_result = init_result
        self.transport_type = transport
        self.url = url
        self.connection_time_ms = connection_time_ms
        self.last_connection_error = None

    async def _discard_attempt(self, stack: AsyncExitStack) -> None:
        """Tear down a failed connection attempt without raising.

        Closing the transport's task group surfaces the underlying error
        (e.g. an HTTP 4xx/5xx buffered by a background task). Recover any HTTP
        status from it so the caller can classify the failure, and log the
        real reason instead of letting teardown mask the connect result.
        """
        try:
            await stack.aclose()
        except Exception as e:  # noqa: BLE001 — teardown must not mask the connect failure
            error = find_http_status_error(e)
            if error is not None:
                self._pending_http_status = error.response.status_code
                self._pending_refused_redirect = unfollowed_redirect(error.response)
            logger.info("Connection attempt failed: %s", self._describe(e))

    def _record_failure(
        self,
        reason: ConnectionErrorReason,
        status_code: int | None = None,
        detail: str | None = None,
        refused: RefusedRedirect | None = None,
        challenge: dict[str, Any] | None = None,
    ) -> None:
        """Record why the current connect attempt failed."""
        self.last_connection_error = ConnectionFailure(
            reason=reason,
            status_code=status_code,
            detail=detail,
            location=refused.target if refused is not None else None,
            redirect_reason=refused.why if refused is not None else None,
            challenge=challenge,
        )

    def _record_status_failure(self, status: int, refused: RefusedRedirect | None) -> None:
        """Record a connect attempt that ended on an HTTP status.

        ``refused`` is a redirect the same-origin policy left unfollowed (see
        :mod:`mcpscore.redirects`); when the server answered with one, that
        is the failure, whatever the status.
        """
        if refused is not None:
            self._record_failure(ConnectionErrorReason.REDIRECTED, status, refused=refused)
        else:
            self._record_failure(reason_for_status(status), status)

    def _record_http_status(
        self, status: int, refused: RefusedRedirect | None, server_url: str, error: BaseException
    ) -> None:
        """Log and record a connect attempt that ended on an HTTP status.

        An auth challenge and a refused redirect are expected observations,
        not errors — no traceback for either; the caller acts on the
        classification (the partial audit, or the redirect target).
        """
        if status in (401, 403):
            logger.info("Server requires authentication (HTTP %s): %s", status, server_url)
        elif refused is not None:
            _log_refused_redirect(status, refused, server_url)
        else:
            logger.error("HTTP error %s from server: %s", status, server_url)
            self._log_details("Error details", error)
        self._record_status_failure(status, refused)

    def _record_unclassified_failure(self, exc: BaseException) -> None:
        """Classify a catch-all failure, recovering an HTTP status if one is buried in it.

        A raw `ExceptionGroup` carrying an `HTTPStatusError` can reach the
        generic handler directly (not only via teardown), so look inside it
        before falling back to UNKNOWN.
        """
        status, refused = self._observed_status(exc)
        if status is not None:
            self._record_status_failure(status, refused)
        else:
            # Keep a compact, single-line explanation so a caller can defer
            # showing it until modern-only probing has ruled out an expected
            # rejection of the legacy handshake.
            self._record_failure(ConnectionErrorReason.UNKNOWN, detail=self._describe(exc))

    def _observed_status(
        self, exc: BaseException, *, teardown: bool = True
    ) -> tuple[int | None, RefusedRedirect | None]:
        """Return the HTTP status a failed attempt observed, with the redirect it refused, from one response.

        Teardown's observation wins when there is one; otherwise the first
        ``HTTPStatusError`` in ``exc``. Both values always come from the same
        response: a status from teardown must never be paired with a
        redirect found in a different exception, which would report a
        REDIRECTED failure whose status and target belong to two requests.
        With ``teardown=False`` only ``exc`` is read.
        """
        if teardown and self._pending_http_status is not None:
            return self._pending_http_status, self._pending_refused_redirect
        error = find_http_status_error(exc)
        if error is None:
            return None, None
        return error.response.status_code, unfollowed_redirect(error.response)

    def _record_handshake_failure(self, server_url: str) -> None:
        """Classify a handshake failure, using any HTTP status seen in teardown.

        A bare handshake failure means the transport opened but `initialize`
        never completed. If the server returned an HTTP status (e.g. 401), the
        endpoint is up but gated — far more useful than "not an MCP server".
        """
        logger.error("Not a valid MCP server (handshake failed): %s", server_url)
        if self._pending_http_status is not None:
            self._record_status_failure(self._pending_http_status, self._pending_refused_redirect)
        else:
            self._record_failure(ConnectionErrorReason.NOT_MCP)

    @staticmethod
    def _reraise_if_cancelled() -> None:
        """Re-raise only when this task itself is being cancelled.

        The transport's anyio cancel scope cancels the connecting task when
        its background task dies; that leaked cancellation is a failed
        connection, not a request to stop.
        """
        task = asyncio.current_task()
        if task is not None and task.cancelling():
            raise asyncio.CancelledError

    async def _connect_with_stdio(self, server_script_path: str) -> bool:
        """Establish a stdio connection to a local MCP server process.

        Args:
            server_script_path: Path to the server script (.py or .js file)

        Returns:
            True if a connection was successful, False otherwise

        Note:
            Automatically detects a script type and uses an appropriate launcher.
            For Python scripts, uses sys.executable to ensure compatibility.

        """
        is_python: bool = server_script_path.endswith(".py")
        is_js: bool = server_script_path.endswith(".js")
        if not (is_python or is_js):
            logger.error("Server script must be a .py or .js file")
            self._record_failure(ConnectionErrorReason.INVALID_URL)
            return False

        # Use sys.executable for Python to ensure we use the same interpreter
        command: str = sys.executable if is_python else "node"
        missing_hint = (
            "Python interpreter not found. Please ensure Python is installed and on PATH."
            if is_python
            else "Node.js not found. Please ensure Node.js is installed and on PATH."
        )
        server_params = StdioServerParameters(command=command, args=[server_script_path], env=None)
        return await self._launch_stdio(
            server_params, display=server_script_path, missing_hint=missing_hint, script=server_script_path
        )

    async def _connect_with_stdio_command(self, command: StdioCommand) -> bool:
        """Launch an arbitrary local server command and connect over stdio.

        Args:
            command: The executable, its arguments, and optional extra
                environment variables (merged over the SDK's default env).

        Returns:
            True if a connection was successful, False otherwise

        """
        env = {**get_default_environment(), **command.env} if command.env else None
        server_params = StdioServerParameters(command=command.command, args=list(command.args), env=env)
        return await self._launch_stdio(
            server_params,
            display=command.display,
            missing_hint=stdio_launch_hint(command.command),
            permission_hint=stdio_launch_hint(command.command, permission_denied=True),
        )

    async def _launch_stdio(
        self,
        server_params: StdioServerParameters,
        display: str,
        missing_hint: str,
        permission_hint: str | None = None,
        script: str | None = None,
    ) -> bool:
        """Start a stdio server process and perform the MCP handshake.

        Args:
            server_params: Fully-resolved command, arguments and environment.
            display: Human-readable target for log messages (script path or
                joined command line).
            missing_hint: Message logged when the launcher executable is not
                found on PATH.
            permission_hint: Message logged when the OS refuses to execute
                the command; defaults to naming the target.
            script: The .py/.js file when mcpscore picked the interpreter,
                so a missing Python dependency can be explained.

        Returns:
            True if a connection was successful, False otherwise

        """
        # Retain the resolved command before the legacy handshake. A
        # modern-only server rejects that handshake by design, and the CLI
        # needs these same parameters to retry with stateless probes.
        self.stdio_params = server_params
        # Hold stderr only where it can be diagnosed: a --stdio server may print a
        # prompt during startup that must reach the user while it waits.
        relay = ServerStderrRelay(hold=script is not None and script.endswith(".py"))
        try:
            await self._establish_session(relayed_stdio_client(server_params, relay), MCPTransportType.STDIO, url=None)
            relay.release()
            return True
        except FileNotFoundError as e:
            relay.release()
            # A launch that never happened is a usage problem, not a fault:
            # the hint is the whole diagnosis, the traceback would only bury it.
            logger.error(missing_hint)  # noqa: TRY400
            logger.debug("Error details: %s", e)
            self._record_failure(ConnectionErrorReason.UNREACHABLE)
            return False
        except PermissionError as e:
            relay.release()
            logger.error(permission_hint or f"Permission denied launching server: {display}")  # noqa: TRY400
            logger.debug("Error details: %s", e)
            self._record_failure(ConnectionErrorReason.UNREACHABLE)
            return False
        except TimeoutError:
            relay.release()
            logger.error("MCP initialize handshake timed out for server: %s", display)  # noqa: TRY400
            self._record_failure(ConnectionErrorReason.TIMEOUT)
            return False
        except asyncio.CancelledError:
            self._reraise_if_cancelled()
            if self._explained_by_stderr(relay, script):
                return False
            logger.error("MCP initialize handshake failed for server: %s", display)  # noqa: TRY400
            self._record_failure(ConnectionErrorReason.NOT_MCP)
            return False
        except OSError as e:
            if self._explained_by_stderr(relay, script):
                return False
            if not is_exec_format_error(e):
                self._legacy_handshake_failed(e, display)
                return False
            logger.error(stdio_launch_hint(server_params.command, exec_format=True))  # noqa: TRY400
            logger.debug("Error details: %s", e)
            self._record_failure(ConnectionErrorReason.UNREACHABLE)
            return False
        except Exception as e:  # noqa: BLE001 — classified later by the caller's stateless probes
            if not self._explained_by_stderr(relay, script):
                self._legacy_handshake_failed(e, display)
            return False

    def _explained_by_stderr(self, relay: ServerStderrRelay, script: str | None) -> bool:
        """Report a launch that died on a missing Python module as that, with the command that works.

        Otherwise the held stderr is relayed as usual and the caller carries on.
        """
        module = relay.missing_module() if script is not None and script.endswith(".py") else None
        if script is None or module is None:
            relay.release()
            return False
        relay.discard()
        logger.error(missing_dependency_hint(script, module))
        self._record_failure(ConnectionErrorReason.UNREACHABLE)
        return True

    def _legacy_handshake_failed(self, error: Exception, display: str) -> None:
        """Record a legacy handshake failure without deciding yet whether it is a fault.

        A modern-only server is expected to reject the legacy initialize
        request. Keep the exception at debug level until the caller has had a
        chance to distinguish that from a broken process with stateless probes.
        """
        logger.info("Legacy MCP initialize handshake failed for server: %s", display)
        self._log_details("Handshake error details", error)
        self._record_unclassified_failure(error)

    async def _connect_with_streamable_http(self, server_url: str) -> bool:
        """Establish HTTP connection to MCP server using streamable HTTP transport.

        Args:
            server_url: Full URL to MCP server endpoint (e.g., https://server.com/mcp)

        Returns:
            True if connection successful, False otherwise

        Note:
            - Requires HTTPS URL
            - Implements automatic reconnection with exponential backoff
            - Enforces connection timeout (15s) and total timeout (60s)
            - Handles common HTTP errors (404, 500, connection refused, timeout)

        """
        if not server_url.startswith(("http://", "https://")):
            logger.error("Invalid URL format. Must start with http:// or https://")
            self._record_failure(ConnectionErrorReason.INVALID_URL)
            return False

        self._unread_calls.clear()
        try:
            # Configure HTTP client with timeouts and retries
            client = async_client(
                timeout=httpx2.Timeout(
                    connect=15.0,  # Connection timeout: 15 seconds
                    read=60.0,  # Read timeout: 60 seconds
                    write=30.0,  # Write timeout: 30 seconds
                    pool=5.0,  # Pool timeout: 5 seconds
                ),
                # No follow_redirects: the SDK follows same-origin hops itself
                # and ignores this client's setting (mcp 2.2.0, #3397).
                headers=self.headers,
                limits=httpx2.Limits(max_connections=100, max_keepalive_connections=20),
                event_hooks={
                    "request": [self._forget_refused_call],
                    "response": [self._record_refused_call, self._cap_answer],
                },
            )

            # Establish connection and verify the MCP handshake
            await self._establish_session(
                streamable_http_client(server_url, http_client=client),
                MCPTransportType.STREAMABLE_HTTP,
                url=server_url,
            )

            logger.info("Successfully connected to MCP server via Streamable HTTP: %s", server_url)
            return True

        except httpx2.ConnectError as e:
            logger.error("Server unreachable: %s (%s)", server_url, self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            self._record_failure(ConnectionErrorReason.UNREACHABLE)
            return False
        except httpx2.TimeoutException as e:
            logger.error("Connection timeout for server: %s (%s)", server_url, self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            self._record_failure(ConnectionErrorReason.TIMEOUT)
            return False
        except httpx2.HTTPStatusError as e:
            self._record_http_status(e.response.status_code, unfollowed_redirect(e.response), server_url, e)
            return False
        except TimeoutError:
            logger.error("MCP initialize handshake timed out for server: %s", server_url)  # noqa: TRY400
            self._record_failure(ConnectionErrorReason.TIMEOUT)
            return False
        except asyncio.CancelledError:
            self._reraise_if_cancelled()
            self._record_handshake_failure(server_url)
            return False
        except Exception as e:  # noqa: BLE001 — every connect failure becomes classified evidence
            if self._record_unread_answer():
                return False
            await self._classify_connect_failure(e, server_url)
            return False

    def _log_details(self, label: str, exc: BaseException) -> None:
        """Log the full traceback at debug level, with every credential value this client sends redacted."""
        if logger.isEnabledFor(logging.DEBUG):
            text = "".join(traceback.format_exception(exc))
            logger.debug("%s:\n%s", label, redact_values(text, self.headers))

    def _describe(self, exc: BaseException) -> str:
        """Describe a failure in one line, with every credential value this client sends redacted.

        Redaction runs before the line is escaped and cut, so a key at the cut is never left in part.
        """
        return _printable_detail(redact_values(failure_cause(exc), self.headers))

    async def _classify_connect_failure(self, e: Exception, server_url: str) -> None:
        """Record why a Streamable HTTP connect attempt failed: a gate, a refused redirect, or unclassified."""
        # A JSON-RPC refusal is the original exchange's own answer; teardown and recovery requests must not
        # override it.
        challenge = find_credential_challenge(e)
        status, refused = self._observed_status(e, teardown=challenge is None)
        if status is None and challenge is None:
            # Some SDK failures (a bare MCPError for a 401, a refused redirect) carry no HTTP
            # status. Recover it with one extra request so the gate or redirect classifies
            # correctly. Only a recovered 401/403 or refused redirect is trusted, since the
            # recovery is a different request; it follows the same hops the SDK followed.
            recovered = await self._recover_http_response(server_url)
            if recovered is not None:
                if recovered.status_code in (401, 403):
                    status = recovered.status_code
                elif (recovered_redirect := unfollowed_redirect(recovered)) is not None:
                    status, refused = recovered.status_code, recovered_redirect
        if status in (401, 403):
            logger.info("Server requires authentication (HTTP %s): %s", status, server_url)
            self._record_failure(reason_for_status(status), status)
        elif refused is not None:
            _log_refused_redirect(status, refused, server_url)
            self._record_failure(ConnectionErrorReason.REDIRECTED, status, refused=refused)
        elif challenge is not None:
            logger.info("Server requires a credential (JSON-RPC error %s): %s", challenge.code, server_url)
            self._record_failure(
                ConnectionErrorReason.CREDENTIAL_REQUIRED,
                self._initialize_status,
                challenge=challenge_summary(challenge.error.model_dump(), self.headers),
            )
        else:
            logger.error("Streamable HTTP connection failed: %s", self._describe(e))
            self._log_details("Error details", e)
            self._record_unclassified_failure(e)

    def _record_unread_answer(self) -> bool:
        """Record a connect attempt whose answer was too large to read; return whether there was one.

        Not having read the answer says nothing about the server, so the
        attempt is unclassified rather than a protocol failure.
        """
        if not self._unread_calls:
            return False
        method = min(self._unread_calls)[0]
        self._unread_calls.clear()
        logger.error("The %s answer exceeded the %d-byte read limit and was not read", method, SESSION_READ_LIMIT)
        self._record_failure(
            ConnectionErrorReason.UNKNOWN,
            detail=f"the {method} answer exceeded the {SESSION_READ_LIMIT}-byte read limit and was not read",
        )
        return True

    async def _recover_http_response(self, server_url: str) -> httpx2.Response | None:
        """Recover the HTTP response of a failed connect attempt with one POST.

        Used only when a connect attempt failed without an HTTP status
        anywhere in its exception chain. It **mirrors the failed attempt's
        headers**, including any caller-supplied ``Authorization`` — this
        recovers the status *that attempt* would have reported, which is the
        only thing the caller may act on. Stripping the credential would
        answer a different question ("is this endpoint gated?") and make a
        401 from an anonymous request look like the user's own token being
        refused; that gated-endpoint question is already answered separately
        by the probe layer, whose unauthenticated probe runs anonymously by
        design (``observed_auth_status``).

        Invokes no tools and never raises — a network error simply returns
        None and classification falls back to UNKNOWN. Redirects are followed
        exactly as the SDK follows them (:func:`mcpscore.redirects.send_within_origin`),
        so for a chain ``/mcp`` → ``/mcp/`` → another origin the response is
        the off-origin redirect the SDK refused, not the first hop it took.
        """
        body = {
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": CLIENT_NAME, "version": "status-recovery"},
            },
        }
        try:
            async with async_client(timeout=10.0, headers=self.headers) as client:
                request = client.build_request(
                    "POST",
                    server_url,
                    json=body,
                    headers={"Accept": "application/json, text/event-stream"},
                )
                # Only the status and headers are used, so the body is never read.
                response = await send_within_origin(client, request, stream=True)
                await response.aclose()
                return response
        except Exception:  # noqa: BLE001 — recovery is best-effort
            return None

    async def _connect_with_sse(self, server_url: str) -> bool:
        """Establish SSE connection to MCP server.

        Args:
            server_url: Full URL to MCP server SSE endpoint (e.g., https://server.com/sse)

        Returns:
            True if connection successful, False otherwise

        Note:
            - Handles long-lived SSE connections
            - Implements automatic reconnection (max 3 retries)
            - Parses Server-Sent Events stream
            - Manages keepalive/heartbeat

        """
        if not server_url.startswith(("http://", "https://")):
            logger.error("Invalid URL format. Must start with http:// or https://")
            self._record_failure(ConnectionErrorReason.INVALID_URL)
            return False

        self._unread_calls.clear()
        try:
            # Configure HTTP client for SSE with appropriate timeouts
            client = async_client(
                timeout=httpx2.Timeout(
                    connect=15.0,  # Connection timeout: 15 seconds
                    read=None,  # No read timeout for streaming (handled by keepalive)
                    write=30.0,  # Write timeout: 30 seconds
                    pool=5.0,  # Pool timeout: 5 seconds
                ),
                # No follow_redirects: the SDK follows same-origin hops itself
                # and ignores this client's setting (mcp 2.2.0, #3397).
                headers=self.headers,
                limits=httpx2.Limits(max_connections=100, max_keepalive_connections=20),
                event_hooks={
                    "request": [self._forget_refused_call],
                    "response": [self._record_refused_call, self._cap_answer],
                },
            )

            # Establish connection using MCP SDK's sse_client
            # Create a factory that ignores extra parameters since we already have a client
            def client_factory(
                headers: dict[str, str] | None = None,
                timeout: httpx2.Timeout | None = None,
                auth: httpx2.Auth | None = None,
            ) -> httpx2.AsyncClient:
                return client

            await self._establish_session(
                sse_client(server_url, httpx_client_factory=client_factory),
                MCPTransportType.SSE,
                url=server_url,
            )

            logger.info("Successfully connected to MCP server via SSE: %s", server_url)
            return True

        except httpx2.ConnectError as e:
            logger.error("Server unreachable: %s (%s)", server_url, self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            self._record_failure(ConnectionErrorReason.UNREACHABLE)
            return False
        except httpx2.TimeoutException as e:
            logger.error("Connection timeout for server: %s (%s)", server_url, self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            self._record_failure(ConnectionErrorReason.TIMEOUT)
            return False
        except httpx2.HTTPStatusError as e:
            self._record_http_status(e.response.status_code, unfollowed_redirect(e.response), server_url, e)
            return False
        except TimeoutError:
            logger.error("MCP initialize handshake timed out for server: %s", server_url)  # noqa: TRY400
            self._record_failure(ConnectionErrorReason.TIMEOUT)
            return False
        except asyncio.CancelledError:
            self._reraise_if_cancelled()
            self._record_handshake_failure(server_url)
            return False
        except Exception as e:  # noqa: BLE001 — every connect failure becomes classified evidence
            if self._record_unread_answer():
                return False
            if (challenge := find_credential_challenge(e)) is not None:
                # The answer came over the event stream, so no HTTP status belongs to it.
                logger.info("Server requires a credential (JSON-RPC error %s): %s", challenge.code, server_url)
                self._record_failure(
                    ConnectionErrorReason.CREDENTIAL_REQUIRED,
                    challenge=challenge_summary(challenge.error.model_dump(), self.headers),
                )
                return False
            logger.error("SSE connection failed: %s", self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            self._record_unclassified_failure(e)
            return False

    async def initialize(self) -> InitializeResult | None:
        """Initialize the MCP server session.

        Performs the MCP handshake and retrieves server capabilities and information.

        Returns:
            InitializeResult containing server info, capabilities, and protocol version,
            or None if initialization failed

        Note:
            Must be called after successfully connecting to a server. The
            handshake already happens during connect; this returns the cached
            result rather than re-initializing the session.

        """
        if self._init_result is not None:
            return self._init_result

        if not self.session:
            logger.error(ERROR_NO_ACTIVE_SESSION)
            return None

        try:
            init_result: InitializeResult = await self.session.initialize()
            self._init_result = init_result
            return init_result
        except Exception as e:  # noqa: BLE001 — a failed initialize is logged and reported as None
            logger.error("Failed to initialize MCP server: %s", self._describe(e))  # noqa: TRY400
            self._log_details("Error details", e)
            return None

    async def list_tools(self) -> list[Tool] | None:
        """List and display all available tools from the MCP server.

        Retrieves the server's tools and logs detailed information about
        each available tool, including name, description, and input schema.

        Note:
            Must be called after successfully initializing the server session

        """
        if not self.session:
            logger.error(ERROR_NO_ACTIVE_SESSION)
            return None

        return await self._list_all_pages(self.session.list_tools, "tools", "tools")

    async def list_resources(self) -> list[Resource] | None:
        """List and display all available resources from the MCP server.

        Retrieves the server's resources

        Note:
            Must be called after successfully initializing the server session

        """
        if not self.session:
            logger.error(ERROR_NO_ACTIVE_SESSION)
            return None

        return await self._list_all_pages(self.session.list_resources, "resources", "resources")

    async def list_resource_templates(self) -> list[ResourceTemplate] | None:
        """List every available resource template from the MCP server."""
        if not self.session:
            logger.error(ERROR_NO_ACTIVE_SESSION)
            return None

        return await self._list_all_pages(
            self.session.list_resource_templates,
            "resource_templates",
            "resource_templates",
        )

    async def list_prompts(self) -> list[Prompt] | None:
        """List and display all available prompts from the MCP server.

        Retrieves the server's prompts

        Note:
            Must be called after successfully initializing the server session

        """
        if not self.session:
            logger.error(ERROR_NO_ACTIVE_SESSION)
            return None

        return await self._list_all_pages(self.session.list_prompts, "prompts", "prompts")

    async def probe_invalid_cursors(self, probe_ids: Mapping[str, str]) -> dict[str, ProbeResult]:
        """Observe invalid-cursor handling on the established session.

        ``probe_ids`` maps listing names to stable probe IDs. Only listings
        whose capabilities were declared are supplied by the auditor. Each
        request is read-only, bounded, and carries a cursor that this session
        could not have received from the server.
        """
        if not self.session:
            return {
                probe_id: ProbeResult(
                    probe_id,
                    ProbeOutcome.NOT_APPLICABLE,
                    {"reason": "no active session; cursor validation not observable"},
                )
                for probe_id in probe_ids.values()
            }

        fetch_pages: dict[str, Callable[..., Awaitable[Any]]] = {
            "tools": self.session.list_tools,
            "resources": self.session.list_resources,
            "resource_templates": self.session.list_resource_templates,
            "prompts": self.session.list_prompts,
        }

        async def observe(listing_name: str, probe_id: str) -> ProbeResult:
            cursor = f"{INVALID_CURSOR_PREFIX}{uuid4().hex}"
            try:
                async with paced_timeout(INVALID_CURSOR_PROBE_TIMEOUT_S):
                    await fetch_pages[listing_name](params=PaginatedRequestParams(cursor=cursor))
            except MCPError as raised:
                exc = self._with_http_status(raised, LISTING_METHODS[listing_name], None)
                if isinstance(exc, UnreadAnswerError):
                    return ProbeResult(probe_id, ProbeOutcome.ERROR, {"exception": "UnreadAnswer"})
                status = getattr(exc, "http_status", None)
                if isinstance(status, int) and status in THROTTLED_STATUSES:
                    return throttled_result(probe_id, status)
                if listing_name == "resource_templates" and exc.code == ERROR_METHOD_NOT_FOUND:
                    return ProbeResult(
                        probe_id,
                        ProbeOutcome.NOT_APPLICABLE,
                        {
                            "error_code": exc.code,
                            "reason": "optional resource-template listing is not implemented",
                        },
                    )
                if _refused_for_credential(exc, status):
                    with_status = {"http_status": status} if isinstance(status, int) else {}
                    return _gated_cursor_result(probe_id, {"error_code": exc.code, **with_status})
                outcome = ProbeOutcome.SUPPORTED if exc.code == ERROR_INVALID_PARAMS else ProbeOutcome.UNSUPPORTED
                return ProbeResult(probe_id, outcome, {"error_code": exc.code})
            except TimeoutError:
                if (status := self._refusal_before_timeout(LISTING_METHODS[listing_name])) is not None:
                    if status in AUTH_GATED_STATUSES:
                        return _gated_cursor_result(probe_id, {"http_status": status})
                    return throttled_result(probe_id, status)
                return ProbeResult(probe_id, ProbeOutcome.ERROR, {"exception": "TimeoutError"})
            except Exception as exc:  # noqa: BLE001 — probes never abort an audit
                return ProbeResult(probe_id, ProbeOutcome.ERROR, {"exception": type(exc).__name__})
            return ProbeResult(probe_id, ProbeOutcome.UNSUPPORTED, {"error_code": None, "response_kind": "page"})

        results = await asyncio.gather(*(observe(name, probe_id) for name, probe_id in probe_ids.items()))
        return {result.probe_id: result for result in results}

    async def request_raw(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send one JSON-RPC request the SDK has no typed method for and return its result object.

        Raises:
            RuntimeError: No session is open.
            MCPError: The server answered with an error.
            TimeoutError: No answer came within ``REQUEST_TIMEOUT_S``, rate-limit pauses not counted.

        """
        if not self.session:
            raise RuntimeError(ERROR_NO_ACTIVE_SESSION)
        try:
            # The session's own deadline is widened by the pacing budget, so each call keeps this unpaced bound.
            async with paced_timeout(REQUEST_TIMEOUT_S):
                result = await self.session.send_request(RawRequest(method=method, params=params), RawResult)
        except MCPError as exc:
            raise self._with_http_status(exc, method, params) from exc
        except TimeoutError:
            raise self._call_timeout(method, params) from None
        return dict(result.model_extra or {})

    @staticmethod
    async def _request_key(request: httpx2.Request) -> tuple[str, str | None] | None:
        """Return the call key of a JSON-RPC request posted to the server, or None for anything else.

        A followed redirect's request is stream-backed, so the body is read with ``aread()``, which caches it for
        the send. The hooks only observe: any failure here returns None rather than breaking the request.
        """
        if request.method != "POST":
            return None
        try:
            body = json.loads(await request.aread())
        except Exception:  # noqa: BLE001
            return None
        if isinstance(body, dict) and isinstance(body.get("method"), str) and "id" in body:
            return _call_key(body["method"], body.get("params"))
        return None

    async def _forget_refused_call(self, request: httpx2.Request) -> None:
        """Drop an earlier call's status when the same call is sent again; a retry keeps it until answered."""
        if not is_retry(request) and (key := await self._request_key(request)) is not None:
            self._refused_calls.pop(key, None)
            self._unread_calls.discard(key)

    async def _cap_answer(self, response: httpx2.Response) -> None:
        """Bound the answer body's read, and remember the call whose answer was cut off.

        A throttled or gated answer is not remembered: its status, not its body, is what the call reports.
        """
        key = await self._request_key(response.request)

        def record() -> None:
            if key is not None and response.status_code not in _UNOBSERVED_STATUSES:
                self._unread_calls.add(key)

        cap_body(response, record)

    async def _record_refused_call(self, response: httpx2.Response) -> None:
        """Keep the HTTP error status of a JSON-RPC request, so the failed call can report it.

        The status of any answer to ``initialize`` is kept too: a handshake refused with a JSON-RPC error reports it.
        """
        key = await self._request_key(response.request)
        if key is None:
            return
        if key[0] == "initialize":
            self._initialize_status = response.status_code
        if response.status_code >= 400:
            self._refused_calls[key] = response.status_code
        else:
            self._refused_calls.pop(key, None)

    def _refusal_before_timeout(self, method: str, params: Any = None) -> int | None:
        """Return the throttled or gated status a call got before its deadline fired, None if it got neither."""
        status = self._refused_calls.pop(_call_key(method, params), None)
        return status if status in _UNOBSERVED_STATUSES else None

    def _call_timeout(self, method: str, params: Any) -> Exception:
        """Return the error for a call whose deadline fired: its throttled or gated status, else a timeout."""
        if (status := self._refusal_before_timeout(method, params)) is None:
            return TimeoutError()
        return HTTPRefusedCallError(MCPError(INTERNAL_ERROR, "Server returned an error response"), status)

    def _with_http_status(self, exc: MCPError, method: str, params: Any) -> MCPError:
        """Attach the HTTP error status of the failed call, if it got one, to its error.

        A call whose answer was too large to read gets ``UnreadAnswerError`` instead: no answer was observed.
        """
        key = _call_key(method, params)
        if key in self._unread_calls:
            self._unread_calls.discard(key)
            self._refused_calls.pop(key, None)
            return UnreadAnswerError(exc)
        status = self._refused_calls.pop(key, None)
        return exc if status is None else HTTPRefusedCallError(exc, status)

    def tool_call_error(self, exc: MCPError, tool: str) -> MCPError:
        """Attach the HTTP error status a failed ``tools/call`` got, if any, to its error."""
        return self._with_http_status(exc, "tools/call", {"name": tool})

    async def read_resource_contents(self, uri: str) -> list[dict[str, Any]]:
        """Read one resource and return its contents as wire-shaped dicts (``text`` or base64 ``blob``).

        Bounded by ``REQUEST_TIMEOUT_S`` like ``request_raw``, rate-limit pauses not counted.
        """
        if not self.session:
            raise RuntimeError(ERROR_NO_ACTIVE_SESSION)
        try:
            async with paced_timeout(REQUEST_TIMEOUT_S):
                result = await self.session.read_resource(uri)
        except MCPError as exc:
            raise self._with_http_status(exc, "resources/read", {"uri": uri}) from exc
        except TimeoutError:
            raise self._call_timeout("resources/read", {"uri": uri}) from None
        return [item.model_dump(by_alias=True, mode="json", exclude_none=True) for item in result.contents]

    async def _list_all_pages(
        self,
        fetch_page: Callable[
            ...,
            Awaitable[ListToolsResult | ListResourcesResult | ListPromptsResult | ListResourceTemplatesResult],
        ],
        item_attribute: str,
        listing_name: str,
    ) -> list[Any] | None:
        """Collect a complete MCP listing while guarding against broken cursors."""
        with paced_deadline(LISTING_TIMEOUT_S) as deadline:
            return await self._list_pages(fetch_page, item_attribute, listing_name, deadline)

    async def _list_pages(
        self,
        fetch_page: Callable[
            ...,
            Awaitable[ListToolsResult | ListResourcesResult | ListPromptsResult | ListResourceTemplatesResult],
        ],
        item_attribute: str,
        listing_name: str,
        deadline: PacedDeadline,
    ) -> list[Any] | None:
        """Collect the pages of one listing within *deadline*, each page within ``REQUEST_TIMEOUT_S``."""
        items: list[Any] = []
        seen_cursors: set[str] = set()
        cursor: str | None = None
        self.incomplete_listings.discard(listing_name)
        self.listing_errors.pop(listing_name, None)

        for page_number in range(MAX_LISTING_PAGES):
            # Each page gets REQUEST_TIMEOUT_S, clamped to what is left of the listing budget.
            page_bound = min(deadline.remaining(), REQUEST_TIMEOUT_S)
            try:
                response = await paced_wait_for(
                    fetch_page() if page_number == 0 else fetch_page(params=PaginatedRequestParams(cursor=cursor)),
                    page_bound,
                )
            except Exception as exc:  # noqa: BLE001 — SDK failures become collection evidence
                # Preserve the original collection/verdict behavior while
                # reporting safe, distinct diagnostics. Raw exception messages
                # and tracebacks can repeat secrets from server responses.
                self.incomplete_listings.add(listing_name)
                error: dict[str, Any] = {"outcome": "collection_error", "page_index": page_number}
                self.listing_errors[listing_name] = error
                unread_key = (LISTING_METHODS[listing_name], None)
                if unread_key in self._unread_calls:
                    self._unread_calls.discard(unread_key)
                    error["outcome"] = "unread"
                    logger.warning(
                        "Stopped listing %s: a page exceeded the %d-byte read limit (%d page(s) collected)",
                        listing_name,
                        SESSION_READ_LIMIT,
                        page_number,
                    )
                    return None if page_number == 0 else items
                if isinstance(exc, MCPError):
                    # Before the timeout check: an answer that came with an HTTP status was never a timeout.
                    exc = self._with_http_status(exc, LISTING_METHODS[listing_name], None)
                refused_status = (
                    self._refusal_before_timeout(LISTING_METHODS[listing_name])
                    if isinstance(exc, TimeoutError)
                    else None
                )
                if isinstance(exc, ValidationError):
                    error.update(validation_diagnostics(exc))
                    logger.warning("Invalid %s catalog response; see collection diagnostics", listing_name)
                elif refused_status is not None:
                    # The deadline fired after the server's refusal arrived: report the refusal, not silence.
                    error.update(outcome="timeout", http_status=refused_status)
                    if refused_status in AUTH_GATED_STATUSES:
                        error["credential_refusal"] = True
                    logger.warning(
                        "Stopped listing %s: the server answered HTTP %d (%d page(s) collected)",
                        listing_name,
                        refused_status,
                        page_number,
                    )
                elif isinstance(exc, TimeoutError) and page_bound < REQUEST_TIMEOUT_S:
                    error["outcome"] = "timeout"
                    # Our clamp: the server kept answering, but the total budget
                    # for this listing ran out.
                    logger.warning(
                        "Stopped listing %s after %.0fs (%d page(s) collected) — listing budget exhausted",
                        listing_name,
                        LISTING_TIMEOUT_S,
                        page_number,
                    )
                elif is_sdk_timeout(exc) or isinstance(exc, TimeoutError):
                    error["outcome"] = "timeout"
                    # The session deadline: this server went silent on one request.
                    logger.warning(
                        "Stopped listing %s: server did not answer within %.0fs (%d page(s) collected)",
                        listing_name,
                        REQUEST_TIMEOUT_S,
                        page_number,
                    )
                else:
                    if isinstance(exc, MCPError):
                        error.update(outcome="rpc_error", error_code=exc.code)
                        status = getattr(exc, "http_status", None)
                        if isinstance(status, int):
                            error["http_status"] = status
                        if _refused_for_credential(exc, status):
                            error["credential_refusal"] = True
                    logger.warning("Could not collect %s catalog; see collection diagnostics", listing_name)
                # None means the listing yielded nothing at all; once any page
                # succeeded the collected items — even zero of them — are
                # partial evidence and must not degrade to "unavailable".
                return None if page_number == 0 else items

            items.extend(getattr(response, item_attribute))
            next_cursor = response.next_cursor
            if next_cursor is None:
                return items
            if next_cursor in seen_cursors:
                self.incomplete_listings.add(listing_name)
                logger.error("Stopped listing %s after the server repeated cursor %r", listing_name, next_cursor)
                return items
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        self.incomplete_listings.add(listing_name)
        logger.error("Stopped listing %s after %d pages", listing_name, MAX_LISTING_PAGES)
        return items

    async def cleanup(self) -> None:
        """Clean up client resources and close all connections.

        Properly closes the async exit stack, which will:
        - Close the stdio transport
        - Close the client session
        - Clean up any other managed resources

        Should be called when the client is no longer needed to prevent resource leaks.
        """
        await self.exit_stack.aclose()
