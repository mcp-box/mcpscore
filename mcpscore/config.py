"""Per-project rule configuration: ``mcpscore.toml`` or ``[tool.mcpscore]`` in ``pyproject.toml``.

A team turns rules off and re-ranks the rest by severity name, keyed on
``rule_id``, the way a ``ruff.toml`` works::

    [rules]
    server_websiteurl_present = "off"  # does not run
    tools_title_present_in_all = "critical"  # runs, counts as CRITICAL

    [gate]
    fail_on = "high"  # any failed rule at or above HIGH fails the build

    [smoke.filesystem]
    read_tool = "read_text_file"  # --smoke probes this tool's root boundary

    [smoke.network]
    tool = "fetch"  # --smoke probes which destinations this tool reaches
    policy = "allowlist"

    [smoke.arguments.get_order]
    order_id = "ord_123"  # --smoke calls get_order with these arguments

The configuration changes the score for the run that used it and nothing
else: the website and the badge never see one (the backend never constructs
a ``RuleConfig``), and the JSON report records what was applied. The gate
covers failed rules counted in the main score, so readiness rules count only
when a modern-lifecycle server promotes them. User-facing description:
https://docs.mcpscore.dev/configure-rules

Discovery lives here and is used by the CLI only; ``MCPAuditor`` applies a
configuration solely when handed one.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
import hashlib
import math
from pathlib import Path
import tomllib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping

from .rules.base import RuleSeverity
from .rules.registry import all_rule_ids
from .rules.retired import RETIRED_RULES
from .smoke_filesystem import FilesystemProbeConfig
from .smoke_network import POLICIES, NetworkProbeConfig

CONFIG_FILENAME = "mcpscore.toml"
PYPROJECT_FILENAME = "pyproject.toml"
PYPROJECT_TABLE = "mcpscore"  # [tool.mcpscore]

OFF = "off"
"""The one spelling for "this rule does not run"."""

SKIP_REASON_DISABLED_BY_CONFIG = "disabled-by-config"
"""``skipped_rules[].reason`` for a rule the configuration turned off."""

# Hints list the choices ascending, the order people think in; the enum declares them descending.
_SEVERITY_NAMES = tuple(s.name.lower() for s in sorted(RuleSeverity, key=int))
_VALUE_HINT = ", ".join((OFF, *_SEVERITY_NAMES[:-1])) + f", or {_SEVERITY_NAMES[-1]}"
_SEVERITY_HINT = ", ".join(_SEVERITY_NAMES[:-1]) + f", or {_SEVERITY_NAMES[-1]}"


_FILESYSTEM_KEYS = tuple(f.name for f in fields(FilesystemProbeConfig))
_NETWORK_KEYS = tuple(f.name for f in fields(NetworkProbeConfig))
_SMOKE_TABLES = ("filesystem", "network", "arguments")


class ConfigError(ValueError):
    """A configuration file that cannot be applied. The CLI reports it as a usage error."""


@dataclass(frozen=True)
class RuleConfig:
    """A parsed, validated configuration.

    Attributes:
        source: Where it came from, as the CLI and the report name it (a path
            relative to the working directory, or absolute for ``--config``).
        sha256: Hex digest of the file's bytes, so two reports with the same
            digest and engine version are comparable.
        overrides: ``rule_id`` to configured severity, or ``None`` for off.
            Only ids the registry knows; unknown ones are in ``unknown``.
        fail_on: The ``[gate]`` threshold, or ``None`` when no gate is set.
        unknown: Configured ids the registry does not have, in file order.
            They warn and are reported, never applied and never fatal, so a
            configuration written for a newer engine still runs on an older one.
        retired: Unknown ids that ``rules/retired.py`` explains, as
            ``(rule_id, version)`` pairs, so the warning can say why.
        smoke_filesystem: The ``[smoke.filesystem]`` table, or ``None``. It
            configures a ``--smoke`` check and never changes the score.
        smoke_network: The ``[smoke.network]`` table, or ``None``; likewise.
        smoke_arguments: The ``[smoke.arguments.<tool>]`` tables: the
            arguments ``--smoke`` calls each named tool with; likewise.

    """

    source: str
    sha256: str
    overrides: Mapping[str, RuleSeverity | None] = field(default_factory=dict)
    fail_on: RuleSeverity | None = None
    unknown: tuple[str, ...] = ()
    retired: tuple[tuple[str, str], ...] = ()
    smoke_filesystem: FilesystemProbeConfig | None = None
    smoke_network: NetworkProbeConfig | None = None
    smoke_arguments: Mapping[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def disabled(self) -> tuple[str, ...]:
        """Rule ids turned off, in file order."""
        return tuple(rule_id for rule_id, severity in self.overrides.items() if severity is None)

    @property
    def reranked(self) -> dict[str, RuleSeverity]:
        """Rule ids given a configured severity, in file order."""
        return {rule_id: severity for rule_id, severity in self.overrides.items() if severity is not None}

    def summary(self) -> str:
        """One clause for the score line, e.g. ``2 rules off, 1 re-ranked``."""
        off, reranked = len(self.disabled), len(self.reranked)
        parts = [f"{off} rule{'s' if off != 1 else ''} off"] if off else []
        if reranked:
            parts.append(f"{reranked} re-ranked")
        if self.fail_on is not None:
            parts.append(f"gate at {self.fail_on.name}")
        return ", ".join(parts) if parts else "no overrides"

    # ---------------------------------------------------------------- parsing

    @classmethod
    def parse(cls, text: str, *, source: str, sha256: str | None = None) -> RuleConfig:
        """Parse a ``mcpscore.toml`` document (``[rules]`` and ``[gate]`` at the top level)."""
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"{source}: not valid TOML: {e}") from e
        return cls._from_tables(data, source=source, sha256=sha256 or _digest(text.encode("utf-8")))

    @classmethod
    def parse_pyproject(cls, text: str, *, source: str, sha256: str | None = None) -> RuleConfig | None:
        """Parse the ``[tool.mcpscore]`` table of a ``pyproject.toml``; None when it has none."""
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"{source}: not valid TOML: {e}") from e
        tool = data.get("tool")
        if not isinstance(tool, dict) or PYPROJECT_TABLE not in tool:
            return None
        table = tool[PYPROJECT_TABLE]
        if not isinstance(table, dict):
            raise ConfigError(f"{source}: [tool.{PYPROJECT_TABLE}] must be a table")
        return cls._from_tables(table, source=source, sha256=sha256 or _digest(text.encode("utf-8")))

    @classmethod
    def load(cls, path: Path, *, source: str | None = None) -> RuleConfig:
        """Load a configuration file by path; a ``pyproject.toml`` is read through its tool table.

        Raises:
            ConfigError: the file is missing, unreadable, invalid TOML, has an
                invalid value, or is a ``pyproject.toml`` with no
                ``[tool.mcpscore]`` table.

        """
        display = source or str(path)
        try:
            raw = path.read_bytes()
        except OSError as e:
            raise ConfigError(f"{display}: cannot read config file: {e.strerror or e}") from e
        text = _decode(raw, display)
        digest = _digest(raw)
        if path.name == PYPROJECT_FILENAME:
            config = cls.parse_pyproject(text, source=display, sha256=digest)
            if config is None:
                raise ConfigError(f"{display}: no [tool.{PYPROJECT_TABLE}] table")
            return config
        return cls.parse(text, source=display, sha256=digest)

    @classmethod
    def discover(cls, start: Path | None = None) -> RuleConfig | None:
        """Find the nearest configuration, walking up from ``start`` (default: the working directory).

        In each directory ``mcpscore.toml`` wins over a ``pyproject.toml`` with a
        ``[tool.mcpscore]`` table. The walk stops after the first directory that
        contains ``.git``, so a configuration in one checkout cannot leak into an
        audit run inside another. Returns None when nothing is found.
        """
        here = (start or Path.cwd()).resolve()
        cwd = Path.cwd().resolve()
        for directory in (here, *here.parents):
            candidate = directory / CONFIG_FILENAME
            if candidate.is_file():
                return cls.load(candidate, source=_display(candidate, cwd))
            pyproject = directory / PYPROJECT_FILENAME
            if pyproject.is_file():
                display = _display(pyproject, cwd)
                try:
                    raw = pyproject.read_bytes()
                except OSError as e:
                    raise ConfigError(f"{display}: cannot read config file: {e.strerror or e}") from e
                found = cls.parse_pyproject(_decode(raw, display), source=display, sha256=_digest(raw))
                if found is not None:
                    return found
            if (directory / ".git").exists():
                break
        return None

    @classmethod
    def _from_tables(cls, data: Mapping[str, Any], *, source: str, sha256: str) -> RuleConfig:
        unexpected = sorted(set(data) - {"rules", "gate", "smoke"})
        if unexpected:
            raise ConfigError(
                f"{source}: unexpected table(s) {', '.join(unexpected)}; expected [rules], [gate] and [smoke]"
            )

        rules = data.get("rules", {})
        if not isinstance(rules, dict):
            raise ConfigError(f"{source}: [rules] must be a table of rule_id = value")
        known = set(all_rule_ids())
        retired_versions = {r.rule_id: r.version for r in RETIRED_RULES}
        overrides: dict[str, RuleSeverity | None] = {}
        unknown: list[str] = []
        retired: list[tuple[str, str]] = []
        for rule_id, value in rules.items():
            severity = _parse_rule_value(rule_id, value, source)
            if rule_id in known:
                overrides[rule_id] = severity
            else:
                unknown.append(rule_id)
                if rule_id in retired_versions:
                    retired.append((rule_id, retired_versions[rule_id]))

        gate = data.get("gate", {})
        if not isinstance(gate, dict):
            raise ConfigError(f"{source}: [gate] must be a table")
        unexpected_gate = sorted(set(gate) - {"fail_on"})
        if unexpected_gate:
            raise ConfigError(f"{source}: [gate] has unexpected key(s) {', '.join(unexpected_gate)}; expected fail_on")
        fail_on: RuleSeverity | None = None
        if "fail_on" in gate:
            fail_on = _parse_severity(gate["fail_on"])
            if fail_on is None:
                raise ConfigError(f"{source}: [gate] fail_on has value {gate['fail_on']!r}; expected {_SEVERITY_HINT}")

        smoke = _smoke_tables(data.get("smoke", {}), source)
        return cls(
            source=source,
            sha256=sha256,
            overrides=overrides,
            fail_on=fail_on,
            unknown=tuple(unknown),
            retired=tuple(retired),
            smoke_filesystem=_parse_filesystem(smoke.get("filesystem"), source),
            smoke_network=_parse_network(smoke.get("network"), source),
            smoke_arguments=_parse_arguments(smoke.get("arguments", {}), source),
        )


def _smoke_tables(smoke: object, source: str) -> dict[str, Any]:
    """Validate the ``[smoke]`` table itself and return its sub-tables by name."""
    if not isinstance(smoke, dict):
        raise ConfigError(f"{source}: [smoke] must be a table")
    unexpected = sorted(set(smoke) - set(_SMOKE_TABLES))
    if unexpected:
        raise ConfigError(
            f"{source}: [smoke] has unexpected key(s) {', '.join(unexpected)}; expected {', '.join(_SMOKE_TABLES)}"
        )
    return smoke


def _string_table(table: object, name: str, keys: tuple[str, ...], source: str) -> dict[str, str]:
    """Validate a ``[smoke.<name>]`` table whose values are all non-empty strings."""
    if not isinstance(table, dict):
        raise ConfigError(f"{source}: [smoke.{name}] must be a table")
    unexpected = sorted(set(table) - set(keys))
    if unexpected:
        raise ConfigError(
            f"{source}: [smoke.{name}] has unexpected key(s) {', '.join(unexpected)}; expected {', '.join(keys)}"
        )
    values: dict[str, str] = {}
    for key, value in table.items():
        if not isinstance(value, str) or not value:
            raise ConfigError(f"{source}: [smoke.{name}] {key} must be a non-empty string")
        values[key] = value
    return values


def _parse_arguments(tables: object, source: str) -> dict[str, dict[str, Any]]:
    """Validate ``[smoke.arguments]``: one table per tool, holding only values JSON can carry."""
    if not isinstance(tables, dict):
        raise ConfigError(f"{source}: [smoke.arguments] must be a table of tools")
    for tool, arguments in tables.items():
        if not isinstance(arguments, dict):
            raise ConfigError(
                f"{source}: [smoke.arguments] {tool} must be a table of arguments: [smoke.arguments.{tool}]"
            )
        for name, value in arguments.items():
            if not _is_json(value):
                raise ConfigError(
                    f"{source}: [smoke.arguments.{tool}] {name} holds a value JSON cannot carry "
                    "(a date, a time, inf or nan); write it as a string"
                )
    return tables


def _is_json(value: object) -> bool:
    """Whether a parsed TOML value has a JSON form, all the way down."""
    if isinstance(value, dict):
        return all(_is_json(item) for item in value.values())
    if isinstance(value, list):
        return all(_is_json(item) for item in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, str | int)


def _parse_network(table: object, source: str) -> NetworkProbeConfig | None:
    """Validate ``[smoke.network]``: a tool, its declared policy, and optionally its URL argument."""
    if table is None:
        return None
    values = _string_table(table, "network", _NETWORK_KEYS, source)
    missing = [key for key in ("tool", "policy") if key not in values]
    if missing:
        raise ConfigError(f"{source}: [smoke.network] needs {' and '.join(missing)}")
    if values["policy"] not in POLICIES:
        raise ConfigError(
            f"{source}: [smoke.network] policy has value {values['policy']!r}; expected {' or '.join(POLICIES)}"
        )
    return NetworkProbeConfig(**values)


def _parse_filesystem(table: object, source: str) -> FilesystemProbeConfig | None:
    """Validate ``[smoke.filesystem]``: the read and/or write tool and their argument names."""
    if table is None:
        return None
    values = _string_table(table, "filesystem", _FILESYSTEM_KEYS, source)
    if "read_tool" not in values and "write_tool" not in values:
        raise ConfigError(f"{source}: [smoke.filesystem] needs read_tool, write_tool, or both")
    probe = FilesystemProbeConfig(**values)
    # One name for both would send the content as the path: a relative write in the server's working directory.
    if probe.write_path_argument == probe.write_content_argument:
        raise ConfigError(
            f"{source}: [smoke.filesystem] write_path_argument and write_content_argument must differ "
            f"(both are {probe.write_path_argument!r})"
        )
    return probe


def _parse_rule_value(rule_id: str, value: object, source: str) -> RuleSeverity | None:
    """Return the configured severity for a rule entry, or None for off; raise on anything else."""
    if isinstance(value, str):
        if value.lower() == OFF:
            return None
        severity = _parse_severity(value)
        if severity is not None:
            return severity
    raise ConfigError(f"{source}: rule '{rule_id}' has value {value!r}; expected {_VALUE_HINT}")


def _parse_severity(value: object) -> RuleSeverity | None:
    if not isinstance(value, str):
        return None
    try:
        return RuleSeverity[value.upper()]
    except KeyError:
        return None


def _decode(raw: bytes, source: str) -> str:
    """Decode a config file as UTF-8, or raise the usage error the CLI expects."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigError(f"{source}: not valid UTF-8 (byte {e.start})") from e


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _display(path: Path, cwd: Path) -> str:
    try:
        return str(path.relative_to(cwd))
    except ValueError:
        return str(path)
