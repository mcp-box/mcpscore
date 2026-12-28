from collections.abc import Iterator
import dataclasses
from dataclasses import dataclass
import logging
from types import MappingProxyType
from typing import Any

import pytest

from mcpscore import pacing

from .hang_guard import pytest_exception_interact  # noqa: F401 - pytest finds the hook here


@dataclass
class FakeToolsCaps:
    list_changed: bool = False


@dataclass
class FakePromptsCaps:
    list_changed: bool = False


@dataclass
class FakeResourcesCaps:
    list_changed: bool = False
    subscribe: bool = False


@dataclass
class FakeLoggingCaps:
    enabled: bool = True


@dataclass
class FakeServerCapabilities:
    tools: FakeToolsCaps | None = None
    prompts: FakePromptsCaps | None = None
    resources: FakeResourcesCaps | None = None
    logging: FakeLoggingCaps | None = None
    tasks: Any | None = None


@dataclass
class FakeImplementation:
    name: str | None = None
    title: str | None = None
    version: str | None = None
    website_url: str | None = None
    icons: list[Any] | None = None


@pytest.fixture
def capabilities_full() -> FakeServerCapabilities:
    return FakeServerCapabilities(
        tools=FakeToolsCaps(list_changed=True),
        prompts=FakePromptsCaps(list_changed=True),
        resources=FakeResourcesCaps(list_changed=True, subscribe=True),
        logging=FakeLoggingCaps(enabled=True),
    )


@pytest.fixture
def capabilities_missing() -> FakeServerCapabilities:
    return FakeServerCapabilities()


@pytest.fixture
def implementation_full() -> FakeImplementation:
    return FakeImplementation(name="server", title="Server Title", version="1.0.0")


@pytest.fixture
def implementation_missing() -> FakeImplementation:
    return FakeImplementation()


def as_dict(obj: Any) -> dict[str, Any] | dict | MappingProxyType[str, Any] | dict[Any, Any]:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.asdict(obj)

    # If it's not a dataclass, assume it's already a dict-like object
    if isinstance(obj, dict):
        return obj

    # For other objects, try to convert their attributes to a dict
    if hasattr(obj, "__dict__"):
        return obj.__dict__

    # Fallback for edge cases
    return {}


@pytest.fixture
def restore_logging() -> Iterator[None]:
    """Undo what ``configure_logging`` changes, for tests that call it."""
    from mcpscore.cli import _SSE_TRACEBACK_FILTER

    levels = {name: logging.getLogger(name).level for name in ("mcpscore", "httpx2", "httpcore2")}
    yield
    for name, level in levels.items():
        logging.getLogger(name).setLevel(level)
    logging.getLogger("mcp.client.sse").removeFilter(_SSE_TRACEBACK_FILTER)


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit tests hermetic: resolve every host name to one public address instead of asking DNS."""
    from mcpscore import probes

    async def resolve_public(host: str) -> list[str] | None:
        return ["93.184.215.14"]

    monkeypatch.setattr(probes, "_resolve_host", resolve_public)


@pytest.fixture(autouse=True)
def _no_interface_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit tests hermetic: report no routable interface, so the bind probe never connects out."""
    from mcpscore import probes

    monkeypatch.setattr(probes, "_non_loopback_addresses", list)


@pytest.fixture(autouse=True)
def _no_network_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep unit tests hermetic: stub BOTH of the auditor's probe runners.

    audit() probes the target — over HTTP for URL targets, and by launching a
    sibling process for stdio targets; unit tests must do neither. Probe
    behavior itself is tested in test_probes.py with a MockTransport-backed
    client and in test_stdio_probes.py with a real fixture subprocess; tests
    that need a different auditor-level stub re-patch the runner themselves.

    Both runners are stubbed for the same reason: a mock client's auto-created
    ``stdio_params`` is truthy, so an unstubbed ``run_stdio_probes`` would be
    reached from any stdio-shaped unit test — and any future I/O phase added to
    ``_collect_probes`` belongs in this net too.
    """
    from mcpscore import mcp_auditor
    from mcpscore.probes import not_applicable_results

    async def stubbed_run_all_probes(url: str, client: Any = None, headers: Any = None) -> dict:
        return not_applicable_results(reason="stubbed in unit tests")

    async def stubbed_run_stdio_probes(params: Any, **kwargs: Any) -> dict:
        return not_applicable_results(reason="stubbed in unit tests")

    monkeypatch.setattr(mcp_auditor, "run_all_probes", stubbed_run_all_probes)
    monkeypatch.setattr(mcp_auditor, "run_stdio_probes", stubbed_run_stdio_probes)


@pytest.fixture
async def use_pacer():
    """Install throttle pacers for one async test, as the CLI does for an audit, and remove them afterwards."""
    token = pacing._current_pacer.set(None)

    def install(pacer: pacing.ThrottlePacer) -> pacing.ThrottlePacer:
        pacing._current_pacer.set(pacer)
        return pacer

    yield install
    pacing._current_pacer.reset(token)
