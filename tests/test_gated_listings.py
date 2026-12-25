"""A server that opens the session but refuses some listings for a credential is not failed for the refusal."""

from collections.abc import AsyncIterator, Callable
import contextlib
import json
import logging
from typing import Any
from unittest.mock import patch

import httpx2
import pytest

from mcpscore import mcp_auditor
from mcpscore.cli import incomplete_audit, log_audit_outcome, log_gated_listings
from mcpscore.mcp_auditor import MCPAuditor
from mcpscore.mcp_client import MCPClient
from mcpscore.probes import (
    PROBE_DISCOVER,
    PROBE_STATELESS_LIST,
    ProbeOutcome,
    ProbeResult,
    not_applicable_results,
    run_all_probes,
)
from mcpscore.tls import async_client

URL = "https://gated.example/mcp"
TOOL = {"name": "echo", "description": "Echo a message", "inputSchema": {"type": "object"}}
LISTINGS = {
    "resources/list": {"resources": []},
    "resources/templates/list": {"resourceTemplates": []},
    "prompts/list": {"prompts": []},
    "tools/list": {"tools": [TOOL]},
}
CAPABILITY_RULES = {
    "tools/list": "capability_tools_present",
    "resources/list": "capability_resources_present",
    "prompts/list": "capability_prompts_present",
}
CURSOR_RULES = {
    "tools/list": "pagination_tools_invalid_cursor",
    "resources/list": "pagination_resources_invalid_cursor",
    "resources/templates/list": "pagination_resource_templates_invalid_cursor",
    "prompts/list": "pagination_prompts_invalid_cursor",
}

Refusal = Callable[[dict[str, Any]], httpx2.Response]


def _oauth_refusal(status: int) -> Refusal:
    """Refuse at the HTTP layer with an OAuth error body, which is not a JSON-RPC message."""
    return lambda _body: httpx2.Response(status, json={"error": "invalid_token"})


def _rpc_refusal(body: dict[str, Any]) -> httpx2.Response:
    """Refuse with HTTP 200 and a JSON-RPC error naming the credential."""
    error = {"code": -32001, "message": "X-API-Key header is required."}
    return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "error": error})


def _server_error(status: int) -> Refusal:
    return lambda body: httpx2.Response(
        status, json={"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32603, "message": "Internal error"}}
    )


REFUSALS = [
    pytest.param(_oauth_refusal(401), id="http-401"),
    pytest.param(_oauth_refusal(403), id="http-403"),
    pytest.param(_rpc_refusal, id="json-rpc-200"),
]


@contextlib.asynccontextmanager
async def _session(
    refused: set[str], refuse: Refusal, headers: dict[str, str] | None = None
) -> AsyncIterator[MCPClient]:
    """Connect a client to a server that serves every listing except the *refused* methods."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method != "POST":
            return httpx2.Response(405)
        body = json.loads(request.content)
        method = body["method"]
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": body["params"]["protocolVersion"],
                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                "serverInfo": {"name": "partly-gated", "version": "1"},
            }
        elif "id" not in body:
            return httpx2.Response(202)
        elif method in refused:
            return refuse(body)
        elif "cursor" in (body.get("params") or {}):
            error = {"code": -32602, "message": "Invalid cursor"}
            return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "error": error})
        else:
            result = LISTINGS[method]
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    def mock_client(**kwargs: Any) -> httpx2.AsyncClient:
        return async_client(**{**kwargs, "transport": httpx2.MockTransport(handler)})

    client = MCPClient(headers=headers)
    with patch("mcpscore.mcp_client.async_client", side_effect=mock_client):
        assert await client._connect_with_streamable_http(URL)
        client.url = URL
        try:
            yield client
        finally:
            await client.cleanup()


@pytest.fixture(autouse=True)
def probes(monkeypatch: pytest.MonkeyPatch) -> dict[str, ProbeResult]:
    """Keep the audit off the network; a test may add what the stateless probes observed."""
    results = not_applicable_results(reason="unset")

    async def stub_probes(url: str, client: Any = None, headers: Any = None) -> dict[str, ProbeResult]:
        return results

    async def tls_version(url: str) -> str:
        return "TLSv1.3"

    monkeypatch.setattr(mcp_auditor, "run_all_probes", stub_probes)
    monkeypatch.setattr(MCPAuditor, "_probe_tls_version", staticmethod(tls_version))
    return results


async def _audit(refused: set[str], refuse: Refusal, headers: dict[str, str] | None = None) -> MCPAuditor:
    auditor = MCPAuditor(headers=headers)
    async with _session(refused, refuse, headers) as client:
        await auditor.audit(client)
    return auditor


def _verdicts(auditor: MCPAuditor) -> dict[str, bool]:
    return {result.rule_id: result.passed for result in auditor.results}


@pytest.mark.parametrize("refuse", REFUSALS)
async def test_gated_resources_and_prompts_are_skipped_and_the_audit_stays_full(
    refuse: Refusal, caplog: pytest.LogCaptureFixture
) -> None:
    refused = {"resources/list", "resources/templates/list", "prompts/list"}

    auditor = await _audit(refused, refuse)

    verdicts = _verdicts(auditor)
    skipped = {rule.rule_id for rule in auditor.skipped_rules}
    for method in refused:
        assert CURSOR_RULES[method] in skipped
    assert {CAPABILITY_RULES["resources/list"], CAPABILITY_RULES["prompts/list"]} <= skipped
    assert verdicts[CAPABILITY_RULES["tools/list"]] is True
    assert verdicts[CURSOR_RULES["tools/list"]] is True

    report = auditor.get_audit_report()
    assert report["partial"] is False
    assert set(report["listing_errors"]) == {"resources", "resource_templates", "prompts"}
    assert all(error["credential_refusal"] is True for error in report["listing_errors"].values())
    with caplog.at_level(logging.INFO, logger="mcpscore"):
        log_audit_outcome(auditor)
    assert "the server refused resources/list, resources/templates/list, prompts/list for a credential" in caplog.text
    assert "Final score" in caplog.text


@pytest.mark.parametrize("refuse", REFUSALS)
async def test_a_gated_tools_listing_makes_the_audit_partial(refuse: Refusal, caplog: pytest.LogCaptureFixture) -> None:
    auditor = await _audit({"tools/list"}, refuse)

    verdicts = _verdicts(auditor)
    skipped = {rule.rule_id for rule in auditor.skipped_rules}
    assert {CAPABILITY_RULES["tools/list"], CURSOR_RULES["tools/list"]} <= skipped
    # What the open session showed is still judged.
    assert verdicts["server_name_present"] is True
    assert verdicts["server_instructions_present"] is False
    assert verdicts[CAPABILITY_RULES["resources/list"]] is True
    assert "server_exposes_primitive" in skipped
    assert "catalog_no_embedded_secrets" not in skipped

    report = auditor.get_audit_report()
    assert incomplete_audit(report) == "partial"
    assert report["partial_reason"].startswith("Server requires a credential for tools/list (")
    with caplog.at_level(logging.INFO, logger="mcpscore"):
        log_audit_outcome(auditor)
    assert "PARTIAL score" in caplog.text
    assert "No tool was scored" in caplog.text
    assert "Only the auth, TLS, and transport surface" not in caplog.text


async def test_a_refused_credential_is_named_as_the_cause() -> None:
    auditor = await _audit({"tools/list"}, _oauth_refusal(403), headers={"Authorization": "Bearer expired"})

    reason = auditor.audit_data.partial_reason
    assert reason is not None
    assert reason.startswith("Server refused tools/list with the provided credentials (HTTP 403)")


async def test_a_gated_session_listing_served_statelessly_keeps_the_audit_full(
    probes: dict[str, ProbeResult], caplog: pytest.LogCaptureFixture
) -> None:
    probes[PROBE_DISCOVER] = ProbeResult(PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {}, payload={"capabilities": {}})
    probes[PROBE_STATELESS_LIST] = ProbeResult(
        PROBE_STATELESS_LIST,
        ProbeOutcome.SUPPORTED,
        {"result_type": "complete"},
        payload={"resultType": "complete", "tools": [TOOL]},
    )

    auditor = await _audit({"tools/list"}, _oauth_refusal(401))

    assert auditor.audit_data.partial is False
    assert [tool.name for tool in auditor.audit_data.tools or []] == ["echo"]
    with caplog.at_level(logging.INFO, logger="mcpscore"):
        log_audit_outcome(auditor)
    assert "the items judged come from the 2026-07-28 stateless listing" in caplog.text
    assert "so checks that need them were skipped" not in caplog.text
    assert CAPABILITY_RULES["tools/list"] in {rule.rule_id for rule in auditor.skipped_rules}


@pytest.mark.parametrize("status", [200, 400, 500])
async def test_a_listing_that_breaks_without_naming_a_credential_still_fails(status: int) -> None:
    auditor = await _audit({"tools/list", "resources/list", "prompts/list"}, _server_error(status))

    verdicts = _verdicts(auditor)
    assert auditor.audit_data.partial is False
    for method in ("tools/list", "resources/list", "prompts/list"):
        assert verdicts[CAPABILITY_RULES[method]] is False
        assert verdicts[CURSOR_RULES[method]] is False
    assert all("credential_refusal" not in error for error in auditor.audit_data.listing_errors.values())


async def test_an_unparsable_answer_quoting_a_credential_word_still_fails() -> None:
    def not_json_rpc(_body: dict[str, Any]) -> httpx2.Response:
        return httpx2.Response(200, json={"error": "Unauthorized"})

    auditor = await _audit({"tools/list"}, not_json_rpc)

    verdicts = _verdicts(auditor)
    assert auditor.audit_data.partial is False
    assert "credential_refusal" not in auditor.audit_data.listing_errors["tools"]
    assert verdicts[CAPABILITY_RULES["tools/list"]] is False
    assert verdicts[CURSOR_RULES["tools/list"]] is False


def test_a_throttled_listing_is_not_a_gate_even_when_it_names_a_credential() -> None:
    from mcp.shared.exceptions import MCPError

    from mcpscore.mcp_client import _refused_for_credential

    assert _refused_for_credential(MCPError(-32001, "API key is missing."), None) is True
    assert _refused_for_credential(MCPError(-32001, "API key is missing."), 429) is False


@pytest.mark.parametrize("refuse", REFUSALS)
async def test_a_primitive_seen_beside_gated_tools_is_scored(refuse: Refusal, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(LISTINGS, "prompts/list", {"prompts": [{"name": "summarize", "description": "Sum up"}]})

    auditor = await _audit({"tools/list"}, refuse)

    assert auditor.audit_data.partial is True
    assert _verdicts(auditor)["server_exposes_primitive"] is True


@pytest.mark.parametrize(
    ("payload", "outcome"),
    [
        ({"tools": [{"description": "no name"}]}, ProbeOutcome.SUPPORTED),
        ({"tools": {"echo": TOOL}}, ProbeOutcome.UNSUPPORTED),
        ({}, ProbeOutcome.UNSUPPORTED),
    ],
    ids=["invalid-item", "not-an-array", "missing"],
)
@pytest.mark.parametrize("modern", [True, False])
async def test_a_malformed_stateless_catalog_is_judged_behind_a_gated_session_listing(
    probes: dict[str, ProbeResult], payload: dict[str, Any], outcome: ProbeOutcome, modern: bool
) -> None:
    if modern:
        probes[PROBE_DISCOVER] = ProbeResult(PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {}, payload={"capabilities": {}})
    probes[PROBE_STATELESS_LIST] = ProbeResult(PROBE_STATELESS_LIST, outcome, {}, payload=payload)

    auditor = await _audit({"tools/list"}, _oauth_refusal(401))

    # A malformed result from a server that shows no modern support says nothing about its catalog.
    judged = modern or outcome is ProbeOutcome.SUPPORTED
    assert auditor.audit_data.partial is not judged
    assert (auditor.audit_data.listing_errors["tools"]["outcome"] == "invalid_response") is judged
    assert _verdicts(auditor).get(CAPABILITY_RULES["tools/list"]) is (False if judged else None)


@pytest.mark.parametrize("status", [401, 403])
async def test_a_stateless_refusal_is_a_gate_whatever_its_body(probes: dict[str, ProbeResult], status: int) -> None:
    probes[PROBE_DISCOVER] = ProbeResult(PROBE_DISCOVER, ProbeOutcome.SUPPORTED, {}, payload={"capabilities": {}})
    probes[PROBE_STATELESS_LIST] = ProbeResult(
        PROBE_STATELESS_LIST, ProbeOutcome.UNSUPPORTED, {"http_status": status}, payload={}
    )

    auditor = await _audit({"tools/list"}, _oauth_refusal(401))

    assert auditor.audit_data.partial is True
    assert auditor.audit_data.listing_errors["tools"]["credential_refusal"] is True
    assert CAPABILITY_RULES["tools/list"] not in _verdicts(auditor)


@pytest.mark.parametrize("status", [401, 403])
async def test_a_refused_probe_never_yields_a_result_or_a_primitive(
    probes: dict[str, ProbeResult], status: int
) -> None:
    def refusing(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content or b"{}") if request.method == "POST" else {}
        result = {"supportedVersions": ["2026-07-28"], "resultType": "complete", "tools": [TOOL]}
        return httpx2.Response(status, json={"jsonrpc": "2.0", "id": body.get("id"), "result": result})

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(refusing)) as client:
        probes.update(await run_all_probes(URL, client=client, fresh_client=client))

    for probe_id in (PROBE_DISCOVER, PROBE_STATELESS_LIST):
        assert probes[probe_id].outcome is ProbeOutcome.UNSUPPORTED
        assert probes[probe_id].payload is None
    auditor = await _audit({"tools/list"}, _oauth_refusal(status))
    assert auditor.audit_data.partial is True
    assert "server_exposes_primitive" not in _verdicts(auditor)


async def test_a_sent_credential_equal_to_a_listing_name_does_not_break_the_outcome(
    caplog: pytest.LogCaptureFixture,
) -> None:
    auditor = await _audit({"resources/list"}, _oauth_refusal(401), headers={"X-API-Key": "resources"})

    with caplog.at_level(logging.INFO, logger="mcpscore"):
        log_audit_outcome(auditor)

    assert "the server refused [redacted] for a credential" in caplog.text


def test_a_later_page_refusal_is_not_reported_as_a_skipped_listing(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="mcpscore"):
        log_gated_listings({"tools": {"outcome": "rpc_error", "page_index": 1, "credential_refusal": True}}, {})

    assert "refused a later page of tools/list for a credential; only the items listed before it" in caplog.text
    assert "skipped" not in caplog.text
