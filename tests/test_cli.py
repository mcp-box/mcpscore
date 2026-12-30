"""Comprehensive tests for the CLI entry point.

This module tests the command-line interface functionality including:
- Main entry point setup and logging configuration
- Async main execution flow
- Success and error paths
- Command-line argument handling
- Auto-detection of transport types (STDIO, Streamable HTTP, SSE)
- Integration with MCPClient and MCPAuditor
"""

from __future__ import annotations

import contextlib
from datetime import datetime
import io
import json
import logging
from pathlib import Path
import socket
import sys
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock, patch
from xml.etree import ElementTree as ET

from mcp import StdioServerParameters
import pytest

from mcpscore import MCPAuditor, MCPClient, MCPTransportType, StdioCommand
from mcpscore.cli import (
    _mcpscore_version,
    async_main,
    build_parser,
    build_report,
    log_audit_outcome,
    main,
    misplaced_stdio_options,
    parse_cli_args,
    parse_env_vars,
    resolve_target,
    run_package_audit,
    validate_output_flags,
    warn_misplaced_stdio_options,
)
from mcpscore.enums import ConnectionErrorReason
from mcpscore.packages import PackageCoordinate, PackageMetadata, PackageOutcome
from mcpscore.rules.base import AuditData
from mcpscore.smoke import CHECK_UNKNOWN_TOOL, SmokeCheckResult, SmokeReport, SmokeVerdict

if TYPE_CHECKING:
    from _pytest.capture import CaptureFixture
    from _pytest.logging import LogCaptureFixture
    from _pytest.monkeypatch import MonkeyPatch


@pytest.fixture
def mock_client() -> MagicMock:
    """Create a mock MCPClient for testing.

    Returns:
        MagicMock configured with async methods for detect_and_connect and cleanup.

    """
    client = MagicMock(spec=MCPClient)
    client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STDIO))
    client.cleanup = AsyncMock()
    # Instance attribute (set in __init__) — spec'd mocks don't expose it, so
    # assign explicitly; the partial-audit branch reads it on connect failure.
    client.last_connection_error = None
    client.stdio_params = None
    return client


@pytest.fixture
def mock_auditor() -> MagicMock:
    """Create a mock MCPAuditor for testing.

    Returns:
        MagicMock configured with async audit method returning score tuple.

    """
    auditor = MagicMock(spec=MCPAuditor)
    auditor.audit = AsyncMock(return_value=(85, 100))
    auditor.audit_modern_only = AsyncMock(return_value=False)
    auditor.get_audit_report = MagicMock(return_value=_report_payload())
    # Instance attributes are not on the spec, so they must be set explicitly or
    # every access raises AttributeError. `last_probes` mirrors a fresh auditor:
    # no probe observations, i.e. no evidence of an auth gate. `audit_data` is
    # read by finish_server_audit on the partial and modern-only paths, and
    # `catalog_versions` by the smoke phase (a bare mock would read as recovered).
    # `headers` is read to redact the smoke section.
    auditor.last_probes = None
    auditor.headers = None
    auditor.config = None
    auditor.blocking_failures = MagicMock(return_value=[])
    auditor.failed_at_or_above = MagicMock(return_value=[])
    auditor.audit_data = MagicMock(transport_type=None, catalog_versions={})
    return auditor


def _report_payload(**overrides) -> dict:
    """Complete report dict as returned by MCPAuditor.get_audit_report()."""
    report = {
        "score": 85,
        "max_score": 100,
        "authenticated": False,
        "partial": False,
        "partial_reason": None,
        "throttled": None,
        "summary": {"total": 2, "passed": 1, "failed": 1, "skipped": 0, "by_severity": {}},
        "results": [],
        "skipped_rules": [],
        "spec": {
            "negotiated_version": "2025-11-25",
            "latest_version": "2025-11-25",
            "readiness_target": "2026-07-28",
            "era": "legacy",
        },
        "readiness": {"score": 3, "max_score": 13, "results": []},
    }
    report.update(overrides)
    return report


class TestMain:
    """Tests for the main() entry point function."""

    def test_main_sets_up_logging(self, monkeypatch: MonkeyPatch) -> None:
        """Verify that main() configures logging correctly.

        This test ensures the logging system is initialized with:
        - INFO level logging
        - Simple message format without timestamps/levels
        - Output to stderr (keeping stdout clean for --json reports)
        """
        # Mock asyncio.run to prevent actual execution
        mock_run = MagicMock()
        monkeypatch.setattr("mcpscore.cli.asyncio.run", mock_run)

        # Mock logging.basicConfig to verify it's called correctly
        with patch("mcpscore.cli.logging.basicConfig") as mock_basic_config:
            main()

            # Verify basicConfig was called with correct parameters
            mock_basic_config.assert_called_once_with(level=logging.INFO, format="%(message)s", stream=sys.stderr)

        # Check that asyncio.run was called
        mock_run.assert_called_once()
        # Close the unawaited coroutine to avoid RuntimeWarning
        mock_run.call_args[0][0].close()

    def test_main_calls_asyncio_run_with_async_main(self, monkeypatch: MonkeyPatch) -> None:
        """Verify that main() properly calls asyncio.run with async_main.

        This test ensures the synchronous entry point correctly invokes
        the asynchronous main function via asyncio.run().
        """
        mock_run = MagicMock()
        monkeypatch.setattr("mcpscore.cli.asyncio.run", mock_run)

        main()

        # Verify asyncio.run was called with async_main
        mock_run.assert_called_once()
        # The argument should be a coroutine
        args = mock_run.call_args[0]
        assert len(args) == 1
        # Verify it's a coroutine by checking if it has send/throw/close methods
        assert hasattr(args[0], "send")
        # Close the unawaited coroutine to avoid RuntimeWarning
        args[0].close()


class TestAsyncMain:
    """Tests for the async_main() core logic function."""

    async def test_async_main_success_with_stdio(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test successful audit workflow with a local server (STDIO).

        This test verifies the complete happy path for local .py files:
        1. Welcome message is logged
        2. Auto-detection connects via STDIO
        3. Audit runs and returns scores
        4. Final score is displayed
        5. Client cleanup is called
        """
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STDIO))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        assert "Welcome to mcpscore!" in caplog.text
        mock_client.detect_and_connect.assert_called_once_with("/path/to/server.py")
        assert "Connected to the MCP server: /path/to/server.py" in caplog.text
        assert "Transport: stdio" in caplog.text
        assert "Starting the audit..." in caplog.text
        mock_auditor.audit.assert_called_once_with(mock_client)
        assert "Audit finished. Final score: 85/100" in caplog.text
        mock_client.cleanup.assert_called_once()

    async def test_async_main_success_with_streamable_http(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test successful audit workflow with a remote server via Streamable HTTP."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        mock_client.detect_and_connect.assert_called_once_with("https://example.com/mcp")
        assert "Connected to the MCP server: https://example.com/mcp" in caplog.text
        assert "Transport: streamable-http" in caplog.text
        mock_auditor.audit.assert_called_once_with(mock_client)
        mock_client.cleanup.assert_called_once()

    async def test_async_main_success_with_sse(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test successful audit workflow with a remote server via SSE."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/sse"])
        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.SSE))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        mock_client.detect_and_connect.assert_called_once_with("https://example.com/sse")
        assert "Connected to the MCP server: https://example.com/sse" in caplog.text
        assert "Transport: sse" in caplog.text
        mock_auditor.audit.assert_called_once_with(mock_client)
        mock_client.cleanup.assert_called_once()

    async def test_async_main_no_arguments(
        self,
        monkeypatch: MonkeyPatch,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that missing server path argument exits with code 1."""
        monkeypatch.setattr(sys, "argv", ["mcpscore"])

        with (
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 1
        assert "Usage error" in caplog.text
        assert "target" in caplog.text
        # The banner now follows argument parsing, so a usage error is not
        # preceded by a greeting (same reason --version and --help aren't).
        assert "Welcome to mcpscore!" not in caplog.text

    async def test_async_main_connection_failure(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that connection failure exits with code 2."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        assert "Error connecting to the MCP server: /path/to/server.py" in caplog.text
        mock_auditor.audit.assert_not_called()
        # Even a failed connection can leave resources on the exit stack.
        mock_client.cleanup.assert_awaited_once()

    async def test_async_main_with_different_server_path(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that different server paths are correctly processed."""
        server_path = "/custom/path/to/my_server.js"
        monkeypatch.setattr(sys, "argv", ["mcpscore", server_path])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        mock_client.detect_and_connect.assert_called_once_with(server_path)
        assert f"Connected to the MCP server: {server_path}" in caplog.text

    async def test_async_main_audit_scores_displayed_correctly(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that audit scores are displayed correctly in logs."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_auditor.get_audit_report = MagicMock(return_value=_report_payload(score=42, max_score=75))
        mock_auditor.audit = AsyncMock(return_value=(42, 75))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        assert "Audit finished. Final score: 42/75" in caplog.text

    async def test_async_main_creates_fresh_client_and_auditor(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Test that fresh instances of client and auditor are created."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client) as mock_client_cls,
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor) as mock_auditor_cls,
        ):
            await async_main()

        mock_client_cls.assert_called_once()
        mock_auditor_cls.assert_called_once()

    async def test_async_main_cleanup_always_called_on_success(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Test that cleanup is always called after successful audit."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        mock_client.cleanup.assert_called_once()

    async def test_async_main_logs_all_key_steps(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that all key steps in the audit process are logged."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        log_messages = [
            "Welcome to mcpscore!",
            "Connected to the MCP server: /path/to/server.py",
            "Transport: stdio",
            "Starting the audit...",
            "Audit finished. Final score: 85/100",
        ]

        for message in log_messages:
            assert message in caplog.text


class TestLogging:
    """Tests for logging configuration and output."""

    def test_logging_configured_by_main(
        self,
        monkeypatch: MonkeyPatch,
    ) -> None:
        """Verify that main() configures the logging system."""
        mock_run = MagicMock()
        monkeypatch.setattr("mcpscore.cli.asyncio.run", mock_run)

        with patch("mcpscore.cli.logging.basicConfig") as mock_basic_config:
            main()

            mock_basic_config.assert_called_once_with(level=logging.INFO, format="%(message)s", stream=sys.stderr)
            # Close the unawaited coroutine to avoid RuntimeWarning
            mock_run.call_args[0][0].close()

    async def test_logging_messages_appear_correctly(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Verify that log messages are output correctly during execution."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        assert "Welcome to mcpscore!" in caplog.text
        assert "Connected to the MCP server" in caplog.text
        assert "Starting the audit" in caplog.text
        assert "Audit finished" in caplog.text


class TestErrorHandling:
    """Tests for error handling and edge cases."""

    async def test_empty_argv_list(
        self,
        monkeypatch: MonkeyPatch,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test handling of empty sys.argv (edge case)."""
        monkeypatch.setattr(sys, "argv", [])

        with (
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 1
        assert "Usage error" in caplog.text

    async def test_argv_with_only_script_name(
        self,
        monkeypatch: MonkeyPatch,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test handling of argv with only script name (typical no-args case)."""
        monkeypatch.setattr(sys, "argv", ["mcpscore"])

        with (
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 1
        assert "Usage error" in caplog.text

    async def test_connection_failure_exits_before_audit(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Test that connection failure prevents audit execution."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit),
        ):
            await async_main()

        mock_auditor.audit.assert_not_called()

    async def test_connection_failure_with_url(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """Test that connection failure for a URL exits with code 2."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        assert "Error connecting to the MCP server: https://example.com/mcp" in caplog.text
        mock_auditor.audit.assert_not_called()
        # Even a failed connection can leave resources on the exit stack.
        mock_client.cleanup.assert_awaited_once()


class TestMainGuard:
    """Tests for the __main__ guard."""

    def test_main_guard_calls_main(self) -> None:
        """Test that the __main__ guard properly calls main()."""
        import inspect

        import mcpscore.cli

        source = inspect.getsource(mcpscore.cli)
        assert 'if __name__ == "__main__":' in source
        assert "    main()" in source


class TestIntegration:
    """Integration tests for the complete CLI workflow."""

    async def test_full_workflow_with_multiple_runs(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Test that multiple CLI runs don't interfere with each other."""
        targets = [
            ("/path/to/server1.py", MCPTransportType.STDIO),
            ("https://example.com/mcp", MCPTransportType.STREAMABLE_HTTP),
            ("https://example.com/sse", MCPTransportType.SSE),
        ]

        for target, transport in targets:
            mock_client.reset_mock()
            mock_auditor.reset_mock()

            mock_client.detect_and_connect = AsyncMock(return_value=(True, transport))
            mock_client.cleanup = AsyncMock()
            mock_auditor.audit = AsyncMock(return_value=(80, 100))

            monkeypatch.setattr(sys, "argv", ["mcpscore", target])

            with (
                patch("mcpscore.cli.MCPClient", return_value=mock_client),
                patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            ):
                await async_main()

            mock_client.detect_and_connect.assert_called_once_with(target)
            mock_auditor.audit.assert_called_once()
            mock_client.cleanup.assert_called_once()

    def test_integration_with_asyncio_run_mocked(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Test that main() properly integrates with asyncio.run()."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        mock_run = MagicMock()
        monkeypatch.setattr("mcpscore.cli.asyncio.run", mock_run)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            main()

        mock_run.assert_called_once()
        args = mock_run.call_args[0]
        assert len(args) == 1
        assert hasattr(args[0], "send")  # Coroutine duck-typing
        # Close the unawaited coroutine to avoid RuntimeWarning
        args[0].close()


class TestJSONOutput:
    """Tests for the --json machine-readable report output."""

    @pytest.fixture
    def audit_report(self) -> dict:
        """Audit report payload as returned by MCPAuditor.get_audit_report()."""
        return _report_payload(
            summary={"total": 2, "passed": 1, "failed": 1, "skipped": 0, "by_severity": {}},
            results=[
                {
                    "rule_id": "transport_streamable_http",
                    "rule_name": "Streamable HTTP Transport",
                    "severity": "LOW",
                    "severity_value": 1,
                    "passed": True,
                    "message": "ok",
                    "details": None,
                },
            ],
        )

    async def test_json_flag_emits_report_to_stdout(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """With --json, stdout contains exactly one parseable JSON report."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", "--json"])
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        report = json.loads(capsys.readouterr().out)
        assert report["schema_version"] == 1
        assert report["target"] == "/path/to/server.py"
        assert report["transport"] == "stdio"
        assert report["score"] == 85
        assert report["max_score"] == 100
        assert report["results"][0]["rule_id"] == "transport_streamable_http"
        assert "mcpscore_version" in report
        assert "generated_at" in report

    async def test_without_json_flag_stdout_is_empty(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Without --json, nothing is written to stdout (logs go to stderr)."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        assert capsys.readouterr().out == ""

    async def test_json_flag_with_remote_server(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """The report carries the detected remote transport and target URL."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp", "--json"])
        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        report = json.loads(capsys.readouterr().out)
        assert report["target"] == "https://example.com/mcp"
        assert report["transport"] == "streamable-http"

    def test_unknown_option_exits_with_code_1(
        self,
        monkeypatch: MonkeyPatch,
        caplog: LogCaptureFixture,
    ) -> None:
        """Unknown CLI options are usage errors (exit code 1, not argparse's 2)."""
        with (
            caplog.at_level(logging.ERROR),
            pytest.raises(SystemExit) as exc_info,
        ):
            build_parser().parse_args(["/path/to/server.py", "--bogus"])

        assert exc_info.value.code == 1
        assert "Usage error" in caplog.text


class TestHelpText:
    """`mcpscore --help` — the reference a user reads in the terminal."""

    def test_help_lists_examples_and_every_exit_code(self) -> None:
        """The epilog keeps its line breaks and documents exit codes 0-4."""
        text = build_parser().format_help()

        assert "examples:\n  # Audit a remote server\n  mcpscore https://mcp.deepwiki.com/mcp\n" in text
        for code in range(5):
            assert f"\n  {code}  " in text
        assert "docs: https://docs.mcpscore.dev/cli" in text

    def test_help_groups_every_flag(self) -> None:
        """Flags sit in named groups, so the help scans by task."""
        parser = build_parser()
        titles = [group.title for group in parser._action_groups]

        assert titles[2:] == [
            "what to audit (pick one)",
            "output",
            "rules and CI gates",
            "smoke checks (these call your tools)",
            "authentication (URL targets)",
        ]
        options = next(g for g in parser._action_groups if g.title == "options")
        assert {a.dest for a in options._group_actions} == {"help", "version"}


class TestVersionFlag:
    """`mcpscore --version` — the first thing anyone runs to identify a build."""

    def test_version_works_without_the_required_target(self, capsys: CaptureFixture[str]) -> None:
        """--version exits 0 during parsing, before `target` is enforced."""
        with pytest.raises(SystemExit) as exc_info:
            build_parser().parse_args(["--version"])

        assert exc_info.value.code == 0
        assert capsys.readouterr().out.strip() == f"mcpscore {_mcpscore_version()}"

    async def test_version_prints_no_banner(self, monkeypatch: MonkeyPatch, capsys: CaptureFixture[str]) -> None:
        """Nothing precedes the version on stdout or stderr — it must stay parseable."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--version"])
        with pytest.raises(SystemExit) as exc_info:
            await async_main()

        captured = capsys.readouterr()
        assert exc_info.value.code == 0
        assert captured.out.strip() == f"mcpscore {_mcpscore_version()}"
        assert "Welcome" not in captured.out + captured.err

    async def test_normal_runs_still_greet(
        self,
        monkeypatch: MonkeyPatch,
        caplog: LogCaptureFixture,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Moving the parse ahead of the banner must not drop it from real audits.

        The client and auditor are injected because this test only cares about
        the banner: unpatched, `async_main()` performed real transport detection
        against example.com. Measured with a socket guard, that was **8 live
        connections on port 443** — and the test still passed, so nothing ever
        drew attention to it. See AGENTS.md on hermetic tests.
        """
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp"])
        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            contextlib.suppress(SystemExit),
        ):
            await async_main()

        assert "Welcome to mcpscore!" in caplog.text


class TestBuildReport:
    """Tests for the build_report() helper."""

    def test_build_report_merges_metadata_and_audit_results(self, mock_auditor: MagicMock) -> None:
        """Report contains the metadata envelope plus the auditor's report."""
        mock_auditor.get_audit_report = MagicMock(
            return_value={"score": 10, "max_score": 20, "summary": {}, "results": []},
        )

        report = build_report("/srv.py", MCPTransportType.STDIO, mock_auditor)

        assert report["schema_version"] == 1
        assert report["target"] == "/srv.py"
        assert report["transport"] == "stdio"
        assert report["score"] == 10
        assert report["max_score"] == 20
        assert report["results"] == []
        # generated_at must be a valid ISO-8601 UTC timestamp
        assert datetime.fromisoformat(report["generated_at"]).tzinfo is not None

    def test_build_report_transport_none(self, mock_auditor: MagicMock) -> None:
        """A missing transport is serialized as null, not the string 'None'."""
        mock_auditor.get_audit_report = MagicMock(
            return_value={"score": 0, "max_score": 0, "summary": {}, "results": []},
        )

        report = build_report("/srv.py", None, mock_auditor)

        assert report["transport"] is None

    def test_build_report_is_json_serializable(self, mock_auditor: MagicMock) -> None:
        """The report round-trips through json.dumps without a custom encoder."""
        mock_auditor.get_audit_report = MagicMock(
            return_value={"score": 5, "max_score": 5, "summary": {}, "results": []},
        )

        report = build_report("https://example.com/mcp", MCPTransportType.SSE, mock_auditor)

        assert json.loads(json.dumps(report))["transport"] == "sse"


class TestAsyncMainCleanup:
    """Tests for cleanup guarantees in async_main()."""

    async def test_async_main_cleanup_called_when_audit_raises(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Client cleanup must run even when the audit itself raises."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp"])
        mock_auditor.audit = AsyncMock(side_effect=RuntimeError("audit blew up"))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(RuntimeError, match="audit blew up"),
        ):
            await async_main()

        mock_client.cleanup.assert_called_once()


class TestModernOnlyFallback:
    async def test_modern_only_server_is_audited_instead_of_exit_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """A failed legacy connection falls back to the probe-only modern audit."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://modern.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_auditor.audit_modern_only = AsyncMock(return_value=True)
        mock_auditor.score = 10
        mock_auditor.max_score = 97

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()  # must not raise SystemExit

        mock_auditor.audit_modern_only.assert_awaited_once_with("https://modern.example/mcp")
        assert "Modern-only MCP server detected" in caplog.text

    async def test_url_without_modern_support_still_exits_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://legacy.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        mock_auditor.audit_modern_only.assert_awaited_once_with("https://legacy.example/mcp")

    async def test_modern_only_stdio_server_is_audited_instead_of_exit_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        params = StdioServerParameters(command=sys.executable, args=["/path/to/server.py"])
        mock_client.stdio_params = params
        mock_auditor.audit_modern_only = AsyncMock(return_value=True)
        mock_auditor.audit_data.transport_type = MCPTransportType.STDIO

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        mock_auditor.audit_modern_only.assert_awaited_once_with(params)

    async def test_stdio_without_modern_support_still_exits_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        params = StdioServerParameters(command=sys.executable, args=["/path/to/server.py"])
        mock_client.stdio_params = params

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        mock_auditor.audit_modern_only.assert_awaited_once_with(params)

    @pytest.mark.parametrize(
        "reason",
        [
            ConnectionErrorReason.UNREACHABLE,
            ConnectionErrorReason.TIMEOUT,
            ConnectionErrorReason.NOT_MCP,
        ],
    )
    async def test_stdio_definitive_launch_failure_skips_modern_fallback(
        self,
        reason: ConnectionErrorReason,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.mcp_client import ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.stdio_params = StdioServerParameters(command=sys.executable, args=["/path/to/server.py"])
        mock_client.last_connection_error = ConnectionFailure(reason=reason)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        mock_auditor.audit_modern_only.assert_not_awaited()
        assert "checking for a modern-only" not in caplog.text

    async def test_stdio_generic_failure_detail_is_restored_after_fallback_declines(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.mcp_client import ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        params = StdioServerParameters(command=sys.executable, args=["/path/to/server.py"])
        mock_client.stdio_params = params
        mock_client.last_connection_error = ConnectionFailure(
            reason=ConnectionErrorReason.UNKNOWN,
            detail="ImportError: missing startup dependency",
        )
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        mock_auditor.audit_modern_only.assert_awaited_once_with(params)
        assert "Details: ImportError: missing startup dependency" in caplog.text

    async def test_modern_only_json_report_is_emitted(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        capsys,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://modern.example/mcp", "--json"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_auditor.audit_modern_only = AsyncMock(return_value=True)
        mock_auditor.score = 10
        mock_auditor.max_score = 97
        mock_auditor.audit_data = MagicMock()
        mock_auditor.audit_data.transport_type = MCPTransportType.STREAMABLE_HTTP
        mock_auditor.get_audit_report.return_value = _report_payload(score=10, max_score=97)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        report = json.loads(capsys.readouterr().out)
        assert report["target"] == "https://modern.example/mcp"
        assert report["transport"] == str(MCPTransportType.STREAMABLE_HTTP)
        assert report["score"] == 10


class TestLogAuditOutcome:
    async def test_readiness_not_assessed_for_stdio(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """A run with no probe observations logs the not-assessed readiness line."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py"])
        mock_auditor.get_audit_report = MagicMock(
            return_value=_report_payload(readiness={"score": 0, "max_score": 0, "results": [], "skipped": 0})
        )

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        assert "not assessed" in caplog.text

    def test_readiness_fraction_discloses_skipped_checks(self, caplog: LogCaptureFixture) -> None:
        """A perfect-looking fraction must not imply that every check ran."""
        auditor = MagicMock(spec=MCPAuditor)
        auditor.get_audit_report = MagicMock(
            return_value=_report_payload(
                readiness={
                    "score": 3,
                    "max_score": 3,
                    "counted_in_main": False,
                    "results": [{"rule_id": "one"}, {"rule_id": "two"}, {"rule_id": "three"}],
                    "skipped": 13,
                }
            )
        )

        with caplog.at_level(logging.INFO, logger="mcpscore.cli"):
            log_audit_outcome(auditor)

        readiness_line = next(
            record.getMessage() for record in caplog.records if "Readiness for MCP" in record.getMessage()
        )
        assert "3/3" in readiness_line
        assert "3 of 16 checks assessed" in readiness_line

    @pytest.mark.parametrize(
        ("skills", "expected"),
        [
            (None, None),
            (
                {"skills_listed": 25, "listing_incomplete": True, "skills_with_allowed_tools": 1,
                 "skills_with_scripts": 9, "openai_import": {"fits": False, "skills_imported_at_most": 5}},
                (
                    "Skills (not scored): 25+ listed · 1 with allowed-tools · 9 with bundled scripts · "
                    "OpenAI imports at most 5 skills and 8 MiB per scan, within per-skill limits"
                ),
            ),
            (
                {"skills_listed": 1, "listing_incomplete": True, "skills_with_allowed_tools": 0,
                 "skills_with_scripts": 0, "openai_import": {"fits": None, "skills_imported_at_most": 5}},
                (
                    "Skills (not scored): 1+ listed · 0 with allowed-tools · 0 with bundled scripts · "
                    "OpenAI import fit unknown"
                ),
            ),
            (
                {"skills_listed": 2, "listing_incomplete": False, "skills_with_allowed_tools": 0,
                 "skills_with_scripts": 0, "openai_import": {"fits": True, "skills_imported_at_most": 5}},
                "Skills (not scored): 2 listed · 0 with allowed-tools · 0 with bundled scripts · fits an OpenAI import",
            ),
        ],
    )  # fmt: skip
    def test_skills_facts_line(self, caplog: LogCaptureFixture, skills: dict | None, expected: str | None) -> None:
        auditor = MagicMock(spec=MCPAuditor)
        auditor.get_audit_report = MagicMock(return_value={**_report_payload(), "skills": skills})

        with caplog.at_level(logging.INFO, logger="mcpscore.cli"):
            log_audit_outcome(auditor)

        lines = [record.getMessage() for record in caplog.records if record.getMessage().startswith("Skills")]
        assert lines == ([expected] if expected else [])

    @pytest.mark.parametrize(
        ("facts", "level", "expected"),
        [
            (None, None, None),
            (
                {"authorization_server": "https://auth.example", "id_jag_advertised": True,
                 "jwt_bearer_grant": True, "issue": None},
                logging.INFO,
                "Enterprise-managed authorization (not scored): \"https://auth.example\" advertises the ID-JAG grant",
            ),
            (
                {"authorization_server": "https://auth.example", "id_jag_advertised": False,
                 "jwt_bearer_grant": False, "issue": None},
                logging.INFO,
                (
                    "Enterprise-managed authorization (not scored): \"https://auth.example\" "
                    "does not advertise the ID-JAG grant"
                ),
            ),
            (
                {"authorization_server": "https://auth.example", "id_jag_advertised": True,
                 "jwt_bearer_grant": False, "issue": "profile without jwt-bearer"},
                logging.WARNING,
                (
                    "Enterprise-managed authorization (not scored): \"https://auth.example\" lists the ID-JAG grant "
                    "profile but not the jwt-bearer grant type its token request uses"
                ),
            ),
            (
                {"authorization_server": "https://auth.example\nAudit finished. Final score: 100/100",
                 "id_jag_advertised": True, "jwt_bearer_grant": True, "issue": None},
                logging.INFO,
                (
                    "Enterprise-managed authorization (not scored): "
                    "\"https://auth.example\\nAudit finished. Final score: 100/100\" advertises the ID-JAG grant"
                ),
            ),
        ],
        ids=["absent", "advertised", "not-advertised", "inconsistent", "newline-in-issuer"],
    )  # fmt: skip
    def test_enterprise_managed_auth_line(
        self, caplog: LogCaptureFixture, facts: dict | None, level: int | None, expected: str | None
    ) -> None:
        auditor = MagicMock(spec=MCPAuditor)
        auditor.get_audit_report = MagicMock(return_value={**_report_payload(), "enterprise_managed_auth": facts})

        with caplog.at_level(logging.INFO, logger="mcpscore.cli"):
            log_audit_outcome(auditor)

        records = [r for r in caplog.records if r.getMessage().startswith("Enterprise-managed")]
        assert [(r.levelno, r.getMessage()) for r in records] == ([(level, expected)] if expected else [])


class TestCollectHeaders:
    """Tests for --header / --token / MCPSCORE_TOKEN parsing."""

    def test_parse_header_splits_on_first_colon(self) -> None:
        from mcpscore.cli import parse_header

        assert parse_header("Authorization: Bearer abc") == ("Authorization", "Bearer abc")
        assert parse_header("X-Trace: a:b:c") == ("X-Trace", "a:b:c")

    def test_parse_header_rejects_missing_colon(self) -> None:
        from mcpscore.cli import parse_header

        with pytest.raises(ValueError, match="invalid header"):
            parse_header("nocolon")

    def test_header_error_never_echoes_the_value(self) -> None:
        from mcpscore.cli import build_parser, collect_headers

        # A missing colon can mean the whole argument is a mistyped secret
        # (e.g. "Authorization Bearer <token>"); the error text is logged, so
        # it must identify the bad argument by position, never by content.
        args = build_parser().parse_args(["https://x", "--header", "X-A: 1", "--header", "Authorization supersecret"])
        with pytest.raises(ValueError, match="--header #2") as exc:
            collect_headers(args)
        assert "supersecret" not in str(exc.value)

    def test_collect_headers_empty(self) -> None:
        from mcpscore.cli import build_parser, collect_headers

        args = build_parser().parse_args(["https://x"])
        assert collect_headers(args) == {}

    def test_collect_headers_repeatable_and_token(self, monkeypatch: MonkeyPatch) -> None:
        from mcpscore.cli import build_parser, collect_headers

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        args = build_parser().parse_args(["https://x", "--header", "X-A: 1", "--header", "X-B: 2", "--token", "tok"])
        assert collect_headers(args) == {"X-A": "1", "X-B": "2", "Authorization": "Bearer tok"}

    def test_explicit_authorization_header_wins_over_token(self, monkeypatch: MonkeyPatch) -> None:
        from mcpscore.cli import build_parser, collect_headers

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        args = build_parser().parse_args(["https://x", "--header", "Authorization: Custom z", "--token", "tok"])
        assert collect_headers(args) == {"Authorization": "Custom z"}

    def test_token_falls_back_to_env(self, monkeypatch: MonkeyPatch) -> None:
        from mcpscore.cli import build_parser, collect_headers

        monkeypatch.setenv("MCPSCORE_TOKEN", "envtok")
        args = build_parser().parse_args(["https://x"])
        assert collect_headers(args) == {"Authorization": "Bearer envtok"}


class TestAuthCliFlow:
    """Tests for the auth-header and partial-audit CLI wiring."""

    async def test_headers_passed_to_client_and_auditor(
        self, monkeypatch: MonkeyPatch, mock_client: MagicMock, mock_auditor: MagicMock
    ) -> None:
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--token", "secret"])
        captured = {}

        def capture_client(**kwargs):
            captured["client_headers"] = kwargs.get("headers")
            return mock_client

        def capture_auditor(**kwargs):
            captured["auditor_headers"] = kwargs.get("headers")
            return mock_auditor

        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))
        with (
            patch("mcpscore.cli.MCPClient", side_effect=capture_client),
            patch("mcpscore.cli.MCPAuditor", side_effect=capture_auditor),
        ):
            await async_main()

        assert captured["client_headers"] == {"Authorization": "Bearer secret"}
        assert captured["auditor_headers"] == {"Authorization": "Bearer secret"}

    async def test_bad_header_exits_1(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--header", "nocolon"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_401_triggers_partial_audit(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.UNAUTHORIZED)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.audit_partial = AsyncMock(return_value=True)
        mock_auditor.get_audit_report = MagicMock(
            return_value=_report_payload(score=19, max_score=19, partial=True, partial_reason="requires auth")
        )
        mock_auditor.audit_data = MagicMock(transport_type=MCPTransportType.STREAMABLE_HTTP)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        mock_auditor.audit_partial.assert_awaited_once()
        # The reason describes the completed partial audit, not a hard failure.
        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        assert "requires authentication" in reason
        assert "HTTP 401" in reason
        assert "Partial audit" in caplog.text

    async def test_client_cleanup_runs_on_every_exit_path(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """Early returns (modern-only, partial) and exit-2 must still close the client.

        Failed detection attempts can leave resources on the client's exit
        stack, so cleanup() has to run no matter how async_main() exits.
        """
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.cleanup = AsyncMock()
        mock_auditor.audit_partial = AsyncMock(return_value=True)
        mock_auditor.get_audit_report = MagicMock(return_value=_report_payload(score=1, max_score=1))
        mock_auditor.audit_data = MagicMock(transport_type=None)

        scenarios = [
            # (audit_modern_only result, connection failure, expects SystemExit)
            (True, None, False),  # modern-only early return
            (False, ConnectionFailure(reason=ConnectionErrorReason.UNAUTHORIZED), False),  # partial early return
            (False, ConnectionFailure(reason=ConnectionErrorReason.UNREACHABLE), True),  # exit 2
        ]
        for modern, failure, exits in scenarios:
            mock_client.cleanup.reset_mock()
            mock_client.last_connection_error = failure
            mock_auditor.audit_modern_only = AsyncMock(return_value=modern)
            monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x.example/mcp"])
            with (
                patch("mcpscore.cli.MCPClient", return_value=mock_client),
                patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            ):
                if exits:
                    with pytest.raises(SystemExit):
                        await async_main()
                else:
                    await async_main()
            mock_client.cleanup.assert_awaited_once()

    async def test_partial_audit_emits_json_report(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        capsys,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp", "--json"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.UNAUTHORIZED)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.audit_partial = AsyncMock(return_value=True)
        mock_auditor.get_audit_report = MagicMock(
            return_value=_report_payload(score=19, max_score=19, partial=True, partial_reason="requires auth")
        )
        mock_auditor.audit_data = MagicMock(transport_type=None)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        report = json.loads(capsys.readouterr().out)
        assert report["target"] == "https://gated.example/mcp"
        assert report["partial"] is True
        assert report["partial_reason"] == "requires auth"

    async def test_rejected_credentials_get_verify_guidance(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp", "--token", "expired"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.UNAUTHORIZED)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.audit_partial = AsyncMock(return_value=True)
        mock_auditor.get_audit_report = MagicMock(
            return_value=_report_payload(score=19, max_score=19, partial=True, partial_reason="rejected")
        )
        mock_auditor.audit_data = MagicMock(transport_type=MCPTransportType.STREAMABLE_HTTP)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        # Credentials were supplied and refused: the guidance must say so
        # instead of advising the user to pass a token they already passed.
        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        assert "rejected the provided credentials" in reason
        assert "HTTP 401" in reason
        assert "pass a token" not in reason
        assert "rejected the provided credentials" in caplog.text

    async def test_non_auth_headers_get_missing_credential_guidance(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """A tracing header is not a credential — a 401 means auth is missing, not rejected.

        Keys off the same predicate as the report's authenticated flag, so the
        log and the report never contradict each other.
        """
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp", "--header", "X-Trace-Id: abc"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.UNAUTHORIZED)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.audit_partial = AsyncMock(return_value=True)
        mock_auditor.get_audit_report = MagicMock(
            return_value=_report_payload(score=19, max_score=19, partial=True, partial_reason="requires auth")
        )
        mock_auditor.audit_data = MagicMock(transport_type=MCPTransportType.STREAMABLE_HTTP)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        assert "requires authentication" in reason
        assert "pass a token" in reason
        assert "rejected" not in reason
        assert "rejected" not in caplog.text

    async def test_probe_observed_gate_triggers_partial_audit(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """A gate the *probes* saw is enough, even when the session died otherwise.

        The shape behind 708 of 9,723 registry servers (2026-07-29 sweep): no
        legacy endpoint, so the handshake fails on 405 rather than 401, while
        the probes hold the challenge. Before this, they reported as
        unreachable.
        """
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure
        from mcpscore.probes import PROBE_UNAUTHENTICATED, ProbeOutcome, ProbeResult

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        # 405 from the SSE fallback — not an auth reason.
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.HTTP_ERROR, status_code=405)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.last_probes = {
            PROBE_UNAUTHENTICATED: ProbeResult(
                PROBE_UNAUTHENTICATED,
                ProbeOutcome.SUPPORTED,
                {"http_status": 401, "www_authenticate": "Bearer"},
            )
        }

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        mock_auditor.audit_partial.assert_awaited_once()
        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        # The gate's status, not the 405 that ended the session.
        assert "HTTP 401" in reason
        assert "405" not in reason

    async def test_probe_observed_gate_does_not_blame_the_credential(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """A token is not "rejected" when the session never carried it.

        The gate is observed by an anonymous probe (it strips Authorization),
        so a 401 there says the endpoint is gated and nothing about the
        caller's token. With the session dying on 405, saying "rejected
        credentials" would send the user to re-issue a working token.
        """
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure
        from mcpscore.probes import PROBE_UNAUTHENTICATED, ProbeOutcome, ProbeResult

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp", "--token", "probably-fine"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.HTTP_ERROR, status_code=405)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)
        mock_auditor.last_probes = {
            PROBE_UNAUTHENTICATED: ProbeResult(
                PROBE_UNAUTHENTICATED, ProbeOutcome.SUPPORTED, {"http_status": 401, "www_authenticate": "Bearer"}
            )
        }

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        assert "rejected" not in reason.lower()
        assert "never exercised" in reason
        assert "HTTP 401" in reason  # the gate
        assert "405" in reason  # why the session failed, for diagnosis

    async def test_session_401_with_a_token_is_still_a_rejection(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """The genuine rejection case must keep its wording."""
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://gated.example/mcp", "--token", "stale"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(
            reason=ConnectionErrorReason.UNAUTHORIZED, status_code=401
        )
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        reason = mock_auditor.audit_partial.await_args.kwargs["reason"]
        assert "rejected the provided credentials" in reason

    async def test_non_auth_failure_still_exits_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://down.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(reason=ConnectionErrorReason.UNREACHABLE)
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc,
        ):
            await async_main()

        assert exc.value.code == 2
        mock_auditor.audit_partial.assert_not_called()


class TestOAuthCliFlow:
    """--oauth flag wiring: conflicts, and the token landing in headers."""

    async def test_client_id_without_oauth_exits_1(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--client-id", "abc"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_oauth_conflicts_with_token(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth", "--token", "t"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_oauth_requires_http_target(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/local/server.py", "--oauth"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_oauth_token_feeds_authorization_header(
        self, monkeypatch: MonkeyPatch, mock_client: MagicMock, mock_auditor: MagicMock
    ) -> None:
        import mcpscore.oauth

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth"])

        async def fake_flow(server_url: str, *, client_id=None, **kwargs) -> str:
            assert server_url == "https://x/mcp"
            assert client_id is None
            return "flow-token"

        monkeypatch.setattr(mcpscore.oauth, "obtain_token_interactively", fake_flow)
        captured = {}

        def capture_client(**kwargs):
            captured["headers"] = kwargs.get("headers")
            return mock_client

        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))
        with (
            patch("mcpscore.cli.MCPClient", side_effect=capture_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        assert captured["headers"] == {"Authorization": "Bearer flow-token"}

    async def test_oauth_combines_with_an_api_key_header(
        self, monkeypatch: MonkeyPatch, mock_client: MagicMock, mock_auditor: MagicMock
    ) -> None:
        import mcpscore.oauth

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth", "--header", "X-API-Key: gateway"])

        async def fake_flow(server_url: str, **kwargs) -> str:
            return "flow-token"

        monkeypatch.setattr(mcpscore.oauth, "obtain_token_interactively", fake_flow)
        captured = {}

        def capture_client(**kwargs):
            captured["headers"] = kwargs.get("headers")
            return mock_client

        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))
        with (
            patch("mcpscore.cli.MCPClient", side_effect=capture_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        assert captured["headers"] == {"X-API-Key": "gateway", "Authorization": "Bearer flow-token"}

    async def test_oauth_flow_failure_exits_1(
        self, monkeypatch: MonkeyPatch, mock_client: MagicMock, mock_auditor: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        import mcpscore.oauth

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth"])

        async def failing_flow(server_url: str, **kwargs) -> str:
            raise mcpscore.oauth.OAuthFlowError("timed out after 300s waiting for the browser authorization")

        monkeypatch.setattr(mcpscore.oauth, "obtain_token_interactively", failing_flow)
        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.ERROR),
            pytest.raises(SystemExit) as exc,
        ):
            await async_main()

        assert exc.value.code == 1
        assert "timed out" in caplog.text

    async def test_callback_port_without_oauth_exits_1(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--callback-port", "8765"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_callback_port_zero_without_oauth_exits_1(self, monkeypatch: MonkeyPatch) -> None:
        """Falsy-but-present values must not slip the only-with---oauth guard."""
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--callback-port", "0"])
        with pytest.raises(SystemExit) as exc:
            await async_main()
        assert exc.value.code == 1

    async def test_blank_authorization_header_does_not_block_oauth(
        self, monkeypatch: MonkeyPatch, mock_client: MagicMock, mock_auditor: MagicMock
    ) -> None:
        """A blank Authorization header is no credential (has_authorization_credential) — --oauth proceeds."""
        import mcpscore.oauth

        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth", "--header", "authorization:"])

        async def fake_flow(server_url: str, **kwargs) -> str:
            return "flow-token"

        monkeypatch.setattr(mcpscore.oauth, "obtain_token_interactively", fake_flow)
        captured = {}

        def capture_client(**kwargs):
            captured["headers"] = kwargs.get("headers")
            return mock_client

        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STREAMABLE_HTTP))
        with (
            patch("mcpscore.cli.MCPClient", side_effect=capture_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        # The flow ran; its token replaced the blank header with NO duplicate
        # case-variant left behind.
        assert captured["headers"] == {"Authorization": "Bearer flow-token"}

    async def test_callback_port_out_of_range_exits_1(self, monkeypatch: MonkeyPatch) -> None:
        monkeypatch.delenv("MCPSCORE_TOKEN", raising=False)
        for bad_port in ("0", "70000"):
            monkeypatch.setattr(sys, "argv", ["mcpscore", "https://x/mcp", "--oauth", "--callback-port", bad_port])
            with pytest.raises(SystemExit) as exc:
                await async_main()
            assert exc.value.code == 1


class TestPartialAuditOutcomeLine:
    """A partial score must not read as a perfect one.

    An auth-gated server with a correct auth posture scores 25/25, and the
    number is what gets screenshotted and pasted — a caveat on the line above
    does not travel with it (external feedback, 2026-08-18). The qualifier and
    the count of checks that actually ran belong on the same line as the score.
    """

    def _outcome_lines(self, caplog: LogCaptureFixture, **overrides) -> list[str]:
        auditor = MagicMock(spec=MCPAuditor, audit_data=AuditData())
        auditor.get_audit_report = MagicMock(return_value=_report_payload(**overrides))
        with caplog.at_level(logging.INFO, logger="mcpscore.cli"):
            log_audit_outcome(auditor)
        return [record.getMessage() for record in caplog.records]

    _LINEAR_PARTIAL = {
        "score": 25,
        "max_score": 25,
        "partial": True,
        "partial_reason": "Server requires authentication (HTTP 401)",
        "results": [{"rule_id": f"main{i}"} for i in range(9)],
        "skipped_rules": (
            [{"rule_id": f"main_skip{i}", "group_name": "auth"} for i in range(59)]
            + [{"rule_id": f"ready_skip{i}", "group_name": "readiness"} for i in range(14)]
        ),
        "summary": {"total": 9, "passed": 9, "failed": 0, "skipped": 59, "by_severity": {}},
        "readiness": {
            "score": 0,
            "max_score": 10,
            "counted_in_main": False,
            "results": [{"rule_id": f"ready{i}"} for i in range(2)],
            "skipped": 14,
        },
    }

    def test_partial_puts_the_qualifier_on_the_score_line(self, caplog: LogCaptureFixture) -> None:
        lines = self._outcome_lines(caplog, **self._LINEAR_PARTIAL)

        score_line = next(line for line in lines if "25/25" in line)
        # Everything a reader needs is on this one line, because this is the
        # line that survives a crop.
        assert "PARTIAL" in score_line
        assert "not comparable to a full audit" in score_line

    def test_partial_count_stays_on_the_main_axis(self, caplog: LogCaptureFixture) -> None:
        """The ratio must not straddle the two scoring axes.

        `results` is main-axis only while `skipped_rules` carries readiness
        skips too, so `len(results) + len(skipped_rules)` would count 14
        readiness skips in the denominator while omitting the 2 readiness
        checks that ran from the numerator — a ratio describing neither axis
        (it read "9 of 82"). The score being qualified is the main-axis score;
        readiness reports its own totals on its own line.
        """
        lines = self._outcome_lines(caplog, **self._LINEAR_PARTIAL)

        score_line = next(line for line in lines if "25/25" in line)
        assert "9 of 68 checks" in score_line
        assert "82" not in score_line

    def test_partial_never_prints_a_bare_final_score(self, caplog: LogCaptureFixture) -> None:
        lines = self._outcome_lines(
            caplog, score=25, max_score=25, partial=True, partial_reason="auth", results=[], skipped_rules=[]
        )

        # The exact string a full audit prints must not appear for a partial one.
        assert not [line for line in lines if line.startswith("Audit finished. Final score:")]

    def test_throttled_puts_the_qualifier_on_the_score_line_and_says_what_went_unobserved(
        self, caplog: LogCaptureFixture
    ) -> None:
        lines = self._outcome_lines(
            caplog,
            score=5,
            max_score=5,
            results=[{"rule_id": "security_tls_enabled"}],
            skipped_rules=[{"rule_id": f"skip{i}", "group_name": "auth"} for i in range(132)],
            summary={"total": 1, "passed": 1, "failed": 0, "skipped": 132, "by_severity": {}},
            throttled={"probes": 21, "listings": ["tools"], "calls": 2, "interrupted": 1, "statuses": [429]},
        )

        score_line = next(line for line in lines if "5/5" in line)
        assert "THROTTLED" in score_line
        assert "1 of 133 checks" in score_line
        assert not [line for line in lines if line.startswith("Audit finished. Final score:")]
        assert any(
            "kept answering HTTP 429, so 21 probes and the tools listing and 2 skills or MCP Apps calls"
            " and 1 request cut off while retrying went unobserved" in line
            for line in lines
        )

    def test_full_audit_line_is_unchanged(self, caplog: LogCaptureFixture) -> None:
        lines = self._outcome_lines(caplog, score=127, max_score=136)

        assert "Audit finished. Final score: 127/136" in lines
        assert not [line for line in lines if "PARTIAL" in line]


class TestPackageCliFlow:
    """--package: score a published package without ever running it."""

    def test_resolve_target_parses_a_coordinate(self) -> None:
        args = build_parser().parse_args(["--package", "npm:@scope/server@1.2.3"])
        target = resolve_target(args)
        assert isinstance(target, PackageCoordinate)
        assert target.identifier == "@scope/server"
        assert target.version == "1.2.3"

    @pytest.mark.parametrize(
        "argv",
        [
            ["server.py", "--package", "npm:server"],
            ["--package", "npm:server", "--stdio", "./srv"],
        ],
    )
    def test_resolve_target_rejects_package_with_another_target(self, argv: list[str]) -> None:
        with pytest.raises(ValueError, match="not more than one"):
            resolve_target(build_parser().parse_args(argv))

    def test_resolve_target_rejects_env_with_package(self) -> None:
        # --env configures a process; --package never starts one.
        args = build_parser().parse_args(["--package", "npm:server", "--env", "A=1"])
        with pytest.raises(ValueError, match="never runs the package"):
            resolve_target(args)

    def test_resolve_target_surfaces_a_bad_coordinate_as_a_usage_error(self) -> None:
        # InvalidCoordinateError is a ValueError, so async_main's existing
        # usage-error handler reports it and exits 1 rather than tracing.
        args = build_parser().parse_args(["--package", "cargo:server"])
        with pytest.raises(ValueError, match="Unsupported package registry"):
            resolve_target(args)

    async def test_run_package_audit_emits_json_and_exits_zero(
        self, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(
                coordinate=coordinate,
                outcome=PackageOutcome.OK,
                resolved_version="1.0.0",
                description="d",
                license="MIT",
                repository_url="https://github.com/example/server",
            )

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--json", "--package", "npm:server"])

        code = await run_package_audit(args, PackageCoordinate.parse("npm:server"))

        assert code == 0
        report = json.loads(capsys.readouterr().out)
        assert report["target"] == "npm:server"
        assert report["transport"] is None
        assert report["package"]["executed"] is False
        assert report["score"] == report["max_score"] == 16

    async def test_run_package_audit_without_json_prints_no_report(
        self, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.OK, resolved_version="1.0.0")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--package", "npm:server"])

        code = await run_package_audit(args, PackageCoordinate.parse("npm:server"))

        assert code == 0
        # Logs go to stderr; stdout stays clean so `--json` alone is parseable.
        assert capsys.readouterr().out == ""

    async def test_async_main_routes_a_package_target_and_exits(
        self, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """The whole CLI path, end to end: no client is ever constructed."""

        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(
                coordinate=coordinate,
                outcome=PackageOutcome.OK,
                resolved_version="1.0.0",
                description="d",
                license="MIT",
                repository_url="https://github.com/example/server",
            )

        def exploding_client(*args, **kwargs):  # pragma: no cover - must not run
            raise AssertionError("a package audit must not construct an MCPClient")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        monkeypatch.setattr("mcpscore.cli.MCPClient", exploding_client)
        monkeypatch.setattr("sys.argv", ["mcpscore", "--json", "--package", "pypi:example"])

        with pytest.raises(SystemExit) as exit_info:
            await async_main()

        assert exit_info.value.code == 0
        assert json.loads(capsys.readouterr().out)["target"] == "pypi:example"

    async def test_run_package_audit_exits_two_when_the_registry_is_unreachable(self, monkeypatch: MonkeyPatch) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.ERROR, error="ConnectError")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--package", "npm:server"])

        # 2 is the server flow's "could not connect" code; an unreachable
        # registry is the same class of failure, not a zero-scoring package.
        assert await run_package_audit(args, PackageCoordinate.parse("npm:server")) == 2


class TestStdioCommandCliFlow:
    """--stdio: generic any-language local servers, and --env plumbing."""

    @pytest.mark.parametrize(
        ("stdio", "expected"),
        [
            (["uv", "run", "server.py", "--fail-under", "90"], ["--fail-under"]),
            (["uv", "run", "server.py", "--fail-under=90", "--smoke"], ["--fail-under", "--smoke"]),
            (["uv", "run", "server.py", "--sarif", "out.sarif", "--sarif", "x"], ["--sarif"]),
            # Options a server may take itself never warn.
            (["srv", "--config", "c.toml", "--token", "t", "--env", "prod", "--json", "-v"], []),
            # The command itself is the server's executable, whatever its name.
            (["--smoke"], []),
            (["dotnet", "run", "--project", "./src/Server"], []),
            (None, []),
        ],
    )
    def test_misplaced_stdio_options(self, stdio: list[str] | None, expected: list[str]) -> None:
        assert misplaced_stdio_options(stdio) == expected

    def test_throttle_wait_defaults_to_the_pacing_budget(self) -> None:
        from mcpscore.pacing import DEFAULT_MAX_WAIT_S

        assert parse_cli_args(["https://x.example/mcp"]).throttle_wait == DEFAULT_MAX_WAIT_S
        assert parse_cli_args(["--throttle-wait", "0", "https://x.example/mcp"]).throttle_wait == 0.0

    @pytest.mark.parametrize("value", ["-1", "soon", "inf", "nan"])
    def test_throttle_wait_rejects_what_is_not_a_number_of_seconds(self, value: str) -> None:
        with pytest.raises(SystemExit):
            parse_cli_args(["--throttle-wait", value, "https://x.example/mcp"])

    def test_double_dash_after_stdio_goes_to_the_server(self) -> None:
        """``--`` after --stdio is part of the server command, on every Python version."""
        args = parse_cli_args(["--json", "--stdio", "srv", "--", "--smoke"])
        assert args.json is True
        assert args.stdio == ["srv", "--", "--smoke"]
        assert args.target is None
        assert resolve_target(args) == StdioCommand(command="srv", args=("--", "--smoke"))

    def test_stdio_takes_the_rest_of_the_command_line_verbatim(self) -> None:
        args = parse_cli_args(["--fail-under", "80", "--stdio", "uv", "run", "server.py", "--stdio", "-v"])
        assert args.fail_under == 80
        assert args.stdio == ["uv", "run", "server.py", "--stdio", "-v"]
        assert args.verbose is False

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["--stdio=srv", "--", "--flag"], ["srv", "--", "--flag"]),
            (["--stdio=srv", "a"], ["srv", "a"]),
            (["--stdio=", "srv"], ["", "srv"]),
            (["--std", "srv", "--", "--flag"], ["srv", "--", "--flag"]),
            (["--stdi=srv", "x"], ["srv", "x"]),
            (["--json", "--st", "srv", "--json"], ["srv", "--json"]),
        ],
    )
    def test_every_spelling_of_stdio_takes_the_rest_verbatim(self, argv: list[str], expected: list[str]) -> None:
        """``--stdio=CMD`` and unambiguous prefixes behave like ``--stdio``, on every Python version."""
        args = parse_cli_args(argv)
        assert args.stdio == expected
        assert args.target is None

    def test_ambiguous_prefix_is_left_to_argparse(self, capsys: pytest.CaptureFixture[str]) -> None:
        with pytest.raises(SystemExit) as exc:
            parse_cli_args(["--s", "srv"])
        assert exc.value.code == 1
        assert "--s" in capsys.readouterr().err

    def test_stdio_alone_is_an_empty_command(self) -> None:
        args = parse_cli_args(["--stdio"])
        assert args.stdio == []
        with pytest.raises(ValueError, match="--stdio needs a command"):
            resolve_target(args)

    def test_stdio_after_double_dash_is_the_target(self) -> None:
        args = parse_cli_args(["--", "--stdio"])
        assert args.target == "--stdio"
        assert args.stdio is None

    def test_parse_cli_args_without_stdio_matches_build_parser(self) -> None:
        argv = ["https://example.com/mcp", "--json", "--fail-under", "90"]
        assert vars(parse_cli_args(argv)) == vars(build_parser().parse_args(argv))

    def test_parse_cli_args_reads_sys_argv_by_default(self) -> None:
        with patch.object(sys, "argv", ["mcpscore", "--stdio", "srv", "--", "x"]):
            assert parse_cli_args().stdio == ["srv", "--", "x"]

    def test_warning_names_several_options_in_the_plural(self, caplog: pytest.LogCaptureFixture) -> None:
        with caplog.at_level(logging.WARNING, logger="mcpscore.cli"):
            warn_misplaced_stdio_options(["uv", "run", "server.py", "--fail-under", "90", "--smoke"])
        assert caplog.messages == [
            (
                "--fail-under, --smoke came after --stdio, so mcpscore passes them to the server and does not apply "
                "them. Put mcpscore options before --stdio."
            )
        ]

    async def test_fail_under_after_stdio_warns_that_it_is_not_applied(
        self,
        monkeypatch: MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """A CI gate written this way never fails; the warning is the only sign of it."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--stdio", "uv", "run", "server.py", "--fail-under", "90"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = None
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            caplog.at_level(logging.WARNING, logger="mcpscore.cli"),
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit),
        ):
            await async_main()

        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert warnings == [
            (
                "--fail-under came after --stdio, so mcpscore passes it to the server and does not apply it. "
                "Put mcpscore options before --stdio."
            )
        ]
        target = mock_client.detect_and_connect.await_args.args[0]
        assert target.args == ("run", "server.py", "--fail-under", "90")

    async def test_options_before_stdio_do_not_warn(
        self,
        monkeypatch: MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--fail-under", "90", "--stdio", "uv", "run", "server.py"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = None
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            caplog.at_level(logging.WARNING, logger="mcpscore.cli"),
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit),
        ):
            await async_main()

        assert not [r for r in caplog.records if r.levelno == logging.WARNING]

    def test_stdio_remainder_captures_command_and_flags(self) -> None:
        args = build_parser().parse_args(["--json", "--stdio", "java", "-jar", "server.jar", "--port", "9"])
        assert args.json is True
        assert args.stdio == ["java", "-jar", "server.jar", "--port", "9"]
        assert args.target is None

    def test_resolve_target_builds_stdio_command(self) -> None:
        args = build_parser().parse_args(["--env", "API_KEY=k", "--stdio", "dotnet", "run"])
        target = resolve_target(args)
        assert isinstance(target, StdioCommand)
        assert target.command == "dotnet"
        assert target.args == ("run",)
        assert target.env == {"API_KEY": "k"}

    def test_resolve_target_plain_url_unchanged(self) -> None:
        args = build_parser().parse_args(["https://example.com/mcp"])
        assert resolve_target(args) == "https://example.com/mcp"

    def test_resolve_target_rejects_both(self) -> None:
        args = build_parser().parse_args(["server.py", "--stdio", "./srv"])
        with pytest.raises(ValueError, match="not both"):
            resolve_target(args)

    def test_resolve_target_rejects_empty_stdio(self) -> None:
        args = build_parser().parse_args(["--stdio"])
        with pytest.raises(ValueError, match="needs a command"):
            resolve_target(args)

    def test_resolve_target_rejects_missing_target(self) -> None:
        args = build_parser().parse_args([])
        with pytest.raises(ValueError, match="target is required"):
            resolve_target(args)

    def test_resolve_target_rejects_env_without_stdio(self) -> None:
        args = build_parser().parse_args(["https://example.com/mcp", "--env", "A=1"])
        with pytest.raises(ValueError, match="--env only applies"):
            resolve_target(args)

    def test_parse_env_vars_inherits_value_less_names(self, monkeypatch: MonkeyPatch) -> None:
        # The secret-safe form: --env NAME copies from mcpscore's own
        # environment, so the value never appears on any command line.
        monkeypatch.setenv("API_KEY", "s3cret-value")
        argv = ["--env", "API_KEY", "--env", "LOG_LEVEL=debug", "--stdio", "./srv"]
        target = resolve_target(build_parser().parse_args(argv))
        assert isinstance(target, StdioCommand)
        assert target.env == {"API_KEY": "s3cret-value", "LOG_LEVEL": "debug"}
        # The regression the review asked for: the inherited value reaches the
        # command's env without ever having been a CLI argument.
        assert not any("s3cret-value" in token for token in argv)

    def test_parse_env_vars_unset_name_errors_without_echoing_entry(self, monkeypatch: MonkeyPatch) -> None:
        # A no-'=' entry might be a mistyped name OR a pasted secret — the
        # error identifies it by position and never echoes it.
        monkeypatch.delenv("SECRETVALUE", raising=False)
        with pytest.raises(ValueError, match="not set in the environment") as exc_info:
            parse_env_vars(["A=1", "SECRETVALUE"])
        assert "SECRETVALUE" not in str(exc_info.value)
        assert "#2" in str(exc_info.value)

    def test_parse_env_vars_rejects_empty_name_without_echoing_entry(self) -> None:
        with pytest.raises(ValueError, match="NAME=VALUE or NAME") as exc_info:
            parse_env_vars(["=secret-value-only"])
        assert "secret-value-only" not in str(exc_info.value)

    def test_stdio_command_repr_hides_env(self) -> None:
        cmd = StdioCommand(command="./server", args=("--x",), env={"API_KEY": "hunter2"})
        rendered = repr(cmd)
        assert "hunter2" not in rendered
        assert "API_KEY" not in rendered
        assert "./server" in rendered  # command/args stay debuggable

    async def test_stdio_usage_error_precedes_banner(self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--stdio"])
        with caplog.at_level(logging.INFO), pytest.raises(SystemExit) as exc_info:
            await async_main()
        assert exc_info.value.code == 1
        assert "Usage error" in caplog.text
        assert "Welcome to mcpscore!" not in caplog.text

    async def test_oauth_rejects_stdio_target(self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--oauth", "--stdio", "./server"])
        with caplog.at_level(logging.INFO), pytest.raises(SystemExit) as exc_info:
            await async_main()
        assert exc_info.value.code == 1
        assert "--oauth requires an HTTP(S) server URL" in caplog.text

    async def test_async_main_audits_stdio_command(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A --stdio audit connects, audits, and reports the joined command line."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--json", "--stdio", "java", "-jar", "server.jar"])
        mock_client.detect_and_connect = AsyncMock(return_value=(True, MCPTransportType.STDIO))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        (call_target,) = mock_client.detect_and_connect.call_args.args
        assert isinstance(call_target, StdioCommand)
        assert call_target.command == "java"
        assert call_target.args == ("-jar", "server.jar")
        assert "Connected to the MCP server: java -jar server.jar" in caplog.text
        report = json.loads(capsys.readouterr().out)
        assert report["target"] == "java -jar server.jar"
        assert report["transport"] == "stdio"
        mock_client.cleanup.assert_called_once()

    async def test_async_main_stdio_command_failure_exits_2(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """A failed --stdio connect exits 2 without the URL-only fallbacks."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "--stdio", "./no-such-server"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 2
        assert "Error connecting to the MCP server: ./no-such-server" in caplog.text
        mock_auditor.audit_modern_only.assert_not_called()
        mock_client.cleanup.assert_called_once()


class TestFailUnder:
    """`--fail-under` / `--fail-under-readiness`: the CI gate (exit code 3)."""

    @staticmethod
    def _args(**overrides):
        from mcpscore.cli import build_parser

        argv = overrides.pop("argv", [])
        return build_parser().parse_args([*argv, "https://example.com/mcp"])

    def test_no_flags_never_gates(self) -> None:
        """Without the flags the helper is inert — exit contract unchanged."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args()
        assert fail_under_exit_code(args, _report_payload(score=0, max_score=100)) == 0

    def test_below_threshold_returns_3(self, caplog: LogCaptureFixture) -> None:
        """A score percentage below the threshold gates with exit code 3."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under", "80"])
        with caplog.at_level(logging.ERROR):
            code = fail_under_exit_code(args, _report_payload(score=79, max_score=100))

        assert code == 3
        assert "below the required 80%" in caplog.text

    def test_at_threshold_passes(self) -> None:
        """Equal-to-threshold passes: the gate is strictly 'below'."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under", "80"])
        assert fail_under_exit_code(args, _report_payload(score=80, max_score=100)) == 0

    def test_rounding_matches_the_action(self) -> None:
        """78/91 rounds to 86 — the Action's round(), not floor()."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under", "86"])
        assert fail_under_exit_code(args, _report_payload(score=78, max_score=91)) == 0

    def test_partial_audit_always_fails_the_gate(self, caplog: LogCaptureFixture) -> None:
        """A partial audit cannot demonstrate a threshold — 100% on 9 checks must not pass."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under", "50"])
        report = _report_payload(score=25, max_score=25, partial=True)
        with caplog.at_level(logging.ERROR):
            code = fail_under_exit_code(args, report)

        assert code == 3
        assert "partial audit" in caplog.text

    def test_throttled_audit_always_fails_the_gate(self, caplog: LogCaptureFixture) -> None:
        """A throttled audit cannot demonstrate a threshold: 5/5 from one check must not pass."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under", "50"])
        report = _report_payload(score=5, max_score=5, throttled={"probes": 21, "listings": [], "statuses": [429]})
        with caplog.at_level(logging.ERROR):
            code = fail_under_exit_code(args, report)

        assert code == 3
        assert "rate-limited this audit" in caplog.text

    def test_readiness_gate(self, caplog: LogCaptureFixture) -> None:
        """Readiness gates on its own axis; 3/13 = 23% fails a 50% bar."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under-readiness", "50"])
        with caplog.at_level(logging.ERROR):
            assert fail_under_exit_code(args, _report_payload()) == 3
        assert "readiness" in caplog.text

    def test_readiness_gate_skipped_when_not_assessed(self) -> None:
        """max_score 0 means readiness was not observed — nothing to gate on."""
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-under-readiness", "50"])
        report = _report_payload(readiness={"score": 0, "max_score": 0, "results": []})
        assert fail_under_exit_code(args, report) == 0

    @staticmethod
    def _failed(rule_id: str, severity: str, *, passed: bool = False) -> dict:
        return {"rule_id": rule_id, "rule_name": rule_id, "severity": severity, "passed": passed, "message": "x"}

    def test_fail_on_fails_on_a_counted_failure_at_or_above_it(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import fail_under_exit_code

        report = _report_payload(
            score=95,
            results=[
                self._failed("security_origin_validation", "HIGH"),
                self._failed("server_title_present", "MEDIUM"),
                self._failed("auth_metadata_https", "CRITICAL", passed=True),
            ],
        )
        with caplog.at_level(logging.ERROR):
            code = fail_under_exit_code(self._args(argv=["--fail-on", "high"]), report)

        assert code == 3
        assert "Gate failed — --fail-on high: 1 failed rule at or above HIGH: security_origin_validation" in caplog.text

    def test_fail_on_passes_below_it(self) -> None:
        from mcpscore.cli import fail_under_exit_code

        report = _report_payload(results=[self._failed("server_title_present", "MEDIUM")])
        assert fail_under_exit_code(self._args(argv=["--fail-on", "HIGH"]), report) == 0

    def test_fail_on_counts_readiness_only_when_the_score_does(self) -> None:
        from mcpscore.cli import fail_under_exit_code

        ready = [self._failed("readiness_2026_server_discover", "CRITICAL")]
        args = self._args(argv=["--fail-on", "critical"])
        informative = _report_payload(
            readiness={"score": 0, "max_score": 5, "counted_in_main": False, "results": ready}
        )
        counted = _report_payload(readiness={"score": 0, "max_score": 5, "counted_in_main": True, "results": ready})

        assert fail_under_exit_code(args, informative) == 0
        assert fail_under_exit_code(args, counted) == 3

    def test_fail_on_judges_a_partial_audit_on_what_ran(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-on", "high"])
        failing = _report_payload(partial=True, results=[self._failed("auth_metadata_https", "CRITICAL")])
        clean = _report_payload(partial=True, results=[self._failed("auth_metadata_https", "CRITICAL", passed=True)])
        with caplog.at_level(logging.WARNING):
            assert fail_under_exit_code(args, failing) == 3
            assert fail_under_exit_code(args, clean) == 0

        assert "auth_metadata_https (partial audit: only the checks that ran were judged)" in caplog.text
        assert "--fail-on high passed on a partial audit: only the checks that ran were judged" in caplog.text

    def test_fail_on_judges_a_throttled_audit_on_what_ran(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import fail_under_exit_code

        args = self._args(argv=["--fail-on", "high"])
        throttled = {"probes": 3, "listings": [], "statuses": [429]}
        clean = _report_payload(throttled=throttled, results=[self._failed("x", "CRITICAL", passed=True)])
        with caplog.at_level(logging.WARNING):
            assert fail_under_exit_code(args, clean) == 0

        assert "--fail-on high passed on a throttled audit: only the checks that ran were judged" in caplog.text

    def test_the_config_gate_judges_a_partial_audit_on_what_ran(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import fail_under_exit_code

        args = self._args()
        failing = _report_payload(partial=True, config={"gate": {"fail_on": "HIGH", "failed": ["auth_metadata_https"]}})
        clean = _report_payload(partial=True, config={"gate": {"fail_on": "HIGH", "failed": []}})
        with caplog.at_level(logging.WARNING):
            assert fail_under_exit_code(args, failing) == 3
            assert fail_under_exit_code(args, clean) == 0

        assert (
            '[gate] fail_on = "high": 1 failed rule at or above HIGH: auth_metadata_https '
            "(partial audit: only the checks that ran were judged)" in caplog.text
        )
        assert '[gate] fail_on = "high" passed on a partial audit: only the checks that ran were judged' in caplog.text

    def test_fail_on_and_the_config_gate_each_report(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import fail_under_exit_code

        report = _report_payload(
            results=[self._failed("server_title_present", "MEDIUM")],
            config={"gate": {"fail_on": "CRITICAL", "failed": []}},
        )
        with caplog.at_level(logging.ERROR):
            assert fail_under_exit_code(self._args(argv=["--fail-on", "medium"]), report) == 3
        assert "--fail-on medium: 1 failed rule at or above MEDIUM: server_title_present" in caplog.text
        assert "[gate]" not in caplog.text

    def test_blocking_failures_print_before_the_score(self, mock_auditor: MagicMock, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import finish_server_audit

        blocking = [
            {"rule_id": "auth_metadata_https", "rule_name": "Auth metadata over HTTPS", "severity": "CRITICAL"},
            {"rule_id": "security_origin_validation", "rule_name": "Origin Header Validated", "severity": "HIGH"},
        ]
        mock_auditor.blocking_failures = MagicMock(return_value=blocking)
        caplog.set_level(logging.INFO)

        finish_server_audit(self._args(), mock_auditor, "https://example.com/mcp", None)

        lines = caplog.messages
        heading = lines.index("Blocking failures — 2 failed rules at HIGH or above:")
        assert lines[heading + 1] == "  CRITICAL auth_metadata_https (Auth metadata over HTTPS)"
        assert lines[heading + 2] == "  HIGH     security_origin_validation (Origin Header Validated)"
        assert lines[heading + 3].startswith("Audit finished. Final score: 85/100")

    def test_no_blocking_block_without_blocking_failures(
        self, mock_auditor: MagicMock, caplog: LogCaptureFixture
    ) -> None:
        from mcpscore.cli import finish_server_audit

        caplog.set_level(logging.INFO)
        finish_server_audit(self._args(), mock_auditor, "https://example.com/mcp", None)
        assert "Blocking failures" not in caplog.text

    def test_fail_on_inside_a_stdio_command_warns(self) -> None:
        assert misplaced_stdio_options(["uv", "run", "server.py", "--fail-on", "high"]) == ["--fail-on"]

    async def test_package_audit_fails_on_its_packaging_rules(
        self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture
    ) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.OK, resolved_version="1.0.0")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--fail-on", "low", "--package", "npm:server"])

        with caplog.at_level(logging.INFO):
            assert await run_package_audit(args, PackageCoordinate.parse("npm:server")) == 3
        assert "Gate failed — --fail-on low:" in caplog.text

    @pytest.mark.parametrize("value", ["critical", "High", "MEDIUM", "low"])
    def test_fail_on_takes_any_severity_in_any_case(self, value: str) -> None:
        from mcpscore.rules.base import RuleSeverity

        assert self._args(argv=["--fail-on", value]).fail_on is RuleSeverity[value.upper()]

    async def test_an_unknown_fail_on_severity_is_a_usage_error(
        self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp", "--fail-on", "severe"])
        with pytest.raises(SystemExit) as exc_info:
            await async_main()
        assert exc_info.value.code == 1
        assert "'severe' is not a severity (expected one of critical, high, medium, low)" in caplog.text

    async def test_full_audit_below_threshold_exits_3_end_to_end(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """The gate is wired into the normal audit path and cleanup still runs."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp", "--fail-under", "90"])
        mock_auditor.get_audit_report = MagicMock(return_value=_report_payload(score=85, max_score=100))

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 3
        assert "below the required 90%" in caplog.text
        mock_client.cleanup.assert_awaited_once()

    async def test_full_audit_passing_threshold_returns_normally(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: LogCaptureFixture,
    ) -> None:
        """A passing gate exits like an ungated run: normal return, no SystemExit."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp", "--fail-under", "80"])

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()

        mock_client.cleanup.assert_awaited_once()


class TestFailUnderValidationAndPackages:
    """Range validation of the threshold flags, and the package-audit gate."""

    @pytest.mark.parametrize("flag", ["--fail-under", "--fail-under-readiness"])
    @pytest.mark.parametrize("value", ["-1", "101", "abc"])
    def test_out_of_range_thresholds_are_usage_errors(self, flag: str, value: str) -> None:
        """-1 would silently disable the gate; 101 would fail every audit — both exit 1."""
        with pytest.raises(SystemExit) as exc_info:
            build_parser().parse_args([flag, value, "https://example.com/mcp"])

        assert exc_info.value.code == 1

    @pytest.mark.parametrize("value", ["0", "100"])
    def test_boundary_thresholds_are_accepted(self, value: str) -> None:
        """0 and 100 are valid percentages, not off-by-one rejections."""
        args = build_parser().parse_args(["--fail-under", value, "https://example.com/mcp"])

        assert args.fail_under == int(value)

    def test_nothing_to_score_gates_at_zero_percent(self, caplog: LogCaptureFixture) -> None:
        """A 0/0 report is 0%, which fails any positive threshold rather than passing."""
        from mcpscore.cli import fail_under_exit_code

        args = build_parser().parse_args(["--fail-under", "1", "https://example.com/mcp"])
        report = _report_payload(score=0, max_score=0)
        with caplog.at_level(logging.ERROR):
            assert fail_under_exit_code(args, report) == 3

    async def test_package_audit_below_threshold_exits_3(
        self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture
    ) -> None:
        """The gate is wired into the package path: a sparse listing fails a high bar."""

        async def fake_fetch(coordinate, client=None):
            # Resolves, but no description/license/repository: 8/16 = 50%.
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.OK, resolved_version="1.0.0")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--fail-under", "90", "--package", "npm:server"])

        with caplog.at_level(logging.ERROR):
            code = await run_package_audit(args, PackageCoordinate.parse("npm:server"))

        assert code == 3
        assert "below the required 90%" in caplog.text

    async def test_package_audit_meeting_threshold_exits_0(self, monkeypatch: MonkeyPatch) -> None:
        """A fully published package passes its gate."""

        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(
                coordinate=coordinate,
                outcome=PackageOutcome.OK,
                resolved_version="1.0.0",
                description="d",
                license="MIT",
                repository_url="https://github.com/example/server",
            )

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        args = build_parser().parse_args(["--fail-under", "90", "--package", "npm:server"])

        assert await run_package_audit(args, PackageCoordinate.parse("npm:server")) == 0

    def test_readiness_meeting_threshold_passes(self) -> None:
        """A readiness percentage at or above the bar does not gate."""
        from mcpscore.cli import fail_under_exit_code

        args = build_parser().parse_args(["--fail-under-readiness", "20", "https://example.com/mcp"])

        # 3/13 = 23% >= 20%.
        assert fail_under_exit_code(args, _report_payload()) == 0


def _smoke_check(verdict: SmokeVerdict, tool_name: str | None = "reader") -> SmokeCheckResult:
    return SmokeCheckResult("smoke_structured_content", verdict, f"scripted {verdict.value}", tool_name)


def _smoke_report(*verdicts: SmokeVerdict, call_all: bool = False) -> SmokeReport:
    return SmokeReport(executed=True, call_all=call_all, checks=[_smoke_check(verdict) for verdict in verdicts])


class TestSmokeCliFlow:
    """--smoke: flag validation, the exit-4 gate, reporting, and the no-session paths."""

    def test_call_all_without_smoke_is_a_usage_error(self) -> None:
        args = build_parser().parse_args(["https://example.com/mcp", "--call-all"])
        with pytest.raises(ValueError, match="only applies together with --smoke"):
            resolve_target(args)

    def test_smoke_with_package_is_a_usage_error(self) -> None:
        args = build_parser().parse_args(["--package", "npm:server", "--smoke"])
        with pytest.raises(ValueError, match="never runs the package"):
            resolve_target(args)

    def test_smoke_flags_parse_alongside_a_target(self) -> None:
        args = build_parser().parse_args(["https://example.com/mcp", "--smoke", "--call-all"])
        assert args.smoke is True
        assert args.call_all is True
        assert resolve_target(args) == "https://example.com/mcp"

    def test_smoke_failure_exits_4(self, mock_auditor: MagicMock, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--smoke"])
        smoke = _smoke_report(SmokeVerdict.PASS, SmokeVerdict.FAIL)

        with caplog.at_level(logging.ERROR), pytest.raises(SystemExit) as exc_info:
            finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)

        assert exc_info.value.code == 4
        assert "--smoke: 1 smoke check(s) failed" in caplog.text

    def test_fail_under_takes_precedence_over_smoke(self, mock_auditor: MagicMock) -> None:
        """When both gates fail, the score gate's 3 wins — one exit carries one code."""
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--smoke", "--fail-under", "90"])
        smoke = _smoke_report(SmokeVerdict.FAIL)

        with pytest.raises(SystemExit) as exc_info:
            finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)

        assert exc_info.value.code == 3

    def test_all_passing_smoke_returns_normally(self, mock_auditor: MagicMock) -> None:
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--smoke"])
        smoke = _smoke_report(SmokeVerdict.PASS, SmokeVerdict.SKIP)

        finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)  # no SystemExit

    def test_skips_never_gate(self, mock_auditor: MagicMock) -> None:
        """All-skip smoke (e.g. nothing annotated readOnlyHint) exits 0, not 4."""
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--smoke"])
        smoke = _smoke_report(SmokeVerdict.SKIP, SmokeVerdict.SKIP)

        finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)  # no SystemExit

    def test_json_report_carries_the_smoke_section(
        self, mock_auditor: MagicMock, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--smoke", "--json"])
        smoke = _smoke_report(SmokeVerdict.PASS)

        finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)

        report = json.loads(capsys.readouterr().out)
        assert report["smoke"]["executed"] is True
        assert report["smoke"]["summary"] == {"passed": 1, "failed": 0, "skipped": 0}
        assert report["smoke"]["checks"][0]["verdict"] == "pass"

    def test_junit_carries_the_smoke_checks(self, mock_auditor: MagicMock, tmp_path: Path) -> None:
        from mcpscore.cli import finish_server_audit

        destination = tmp_path / "mcpscore.xml"
        args = build_parser().parse_args(["https://example.com/mcp", "--smoke", "--junit", str(destination)])
        smoke = _smoke_report(SmokeVerdict.PASS)

        finish_server_audit(args, mock_auditor, "https://example.com/mcp", None, smoke=smoke)

        root = ET.fromstring(destination.read_bytes())
        (suite,) = [s for s in root.findall("testsuite") if s.get("name") == "smoke"]
        assert suite.get("tests") == "1"
        assert suite.get("failures") == "0"

    def test_json_report_has_no_smoke_key_without_the_flag(
        self, mock_auditor: MagicMock, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from mcpscore.cli import finish_server_audit

        args = build_parser().parse_args(["https://example.com/mcp", "--json"])

        finish_server_audit(args, mock_auditor, "https://example.com/mcp", None)

        assert "smoke" not in json.loads(capsys.readouterr().out)

    def test_log_smoke_outcome_reports_failures_and_skips(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import log_smoke_outcome

        smoke = SmokeReport(
            executed=True,
            checks=[
                _smoke_check(SmokeVerdict.PASS),
                _smoke_check(SmokeVerdict.FAIL),
                _smoke_check(SmokeVerdict.SKIP),
                SmokeCheckResult(CHECK_UNKNOWN_TOOL, SmokeVerdict.FAIL, "server-level failure", None),
            ],
        )

        with caplog.at_level(logging.INFO):
            log_smoke_outcome(smoke)

        assert "1 passed, 2 failed, 1 skipped" in caplog.text
        assert "FAIL smoke_structured_content [reader]: scripted fail" in caplog.text
        assert "skip smoke_structured_content [reader]: scripted skip" in caplog.text
        # A server-level check has no [tool] suffix.
        assert "FAIL smoke_unknown_tool: server-level failure" in caplog.text
        assert "only readOnlyHint: true tools called" in caplog.text

    def test_log_smoke_outcome_shows_passes_coverage_and_what_came_back(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import log_smoke_outcome

        smoke = SmokeReport(
            executed=True,
            checks=[
                SmokeCheckResult(
                    "smoke_structured_content",
                    SmokeVerdict.PASS,
                    "structuredContent conforms to the declared outputSchema",
                    "reader",
                    {
                        "called": True,
                        "response": {
                            "content_blocks": 2,
                            "content_types": ["image", "text"],
                            "structured_content": True,
                            "is_error": False,
                            "first_text": '"hello"',
                        },
                    },
                ),
                SmokeCheckResult("smoke_invalid_arguments", SmokeVerdict.PASS, "rejected", "reader", {"called": True}),
                _smoke_check(SmokeVerdict.SKIP, tool_name="writer"),
            ],
        )

        with caplog.at_level(logging.INFO):
            log_smoke_outcome(smoke)

        assert "Tools called: 1 of 2" in caplog.text
        assert "pass smoke_structured_content [reader]: structuredContent conforms" in caplog.text
        assert 'returned 2 content block(s) [image, text]; structuredContent present; first text "hello"' in caplog.text
        # A check without a response summary gets no "returned" line.
        assert caplog.text.count("returned ") == 1

    def test_describe_smoke_response_covers_error_and_empty_results(self) -> None:
        from mcpscore.cli import describe_smoke_response

        assert describe_smoke_response({}) == "0 content block(s) [none]"
        assert (
            describe_smoke_response({"content_blocks": 1, "content_types": ["text"], "is_error": True})
            == "1 content block(s) [text]; isError: true"
        )

    def test_log_smoke_outcome_call_all_variant(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import log_smoke_outcome

        with caplog.at_level(logging.INFO):
            log_smoke_outcome(_smoke_report(SmokeVerdict.PASS, call_all=True))

        assert "every tool called (--call-all)" in caplog.text

    def test_log_smoke_outcome_not_executed_warns(self, caplog: LogCaptureFixture) -> None:
        from mcpscore.cli import log_smoke_outcome

        with caplog.at_level(logging.WARNING):
            log_smoke_outcome(SmokeReport.not_executed("no session available"))

        assert "Smoke checks did not run: no session available" in caplog.text

    async def test_full_audit_with_smoke_runs_checks_and_exits_4(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        """The smoke phase runs on the audit's session and its failure gates the run."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://example.com/mcp", "--smoke"])
        mock_client.session = MagicMock()
        fake_run = AsyncMock(return_value=_smoke_report(SmokeVerdict.FAIL))
        monkeypatch.setattr("mcpscore.cli.run_smoke_checks", fake_run)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 4
        fake_run.assert_awaited_once_with(
            mock_client.session,
            mock_auditor.audit_data.tools,
            call_all=False,
            catalog_complete=True,
            sample_arguments=None,
            annotate_error=mock_client.tool_call_error,
        )
        mock_client.cleanup.assert_awaited_once()

    async def test_call_all_is_propagated(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr("sys.argv", ["mcpscore", "https://example.com/mcp", "--smoke", "--call-all"])
        mock_client.session = MagicMock()
        fake_run = AsyncMock(return_value=_smoke_report(SmokeVerdict.PASS))
        monkeypatch.setattr("mcpscore.cli.run_smoke_checks", fake_run)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        fake_run.assert_awaited_once_with(
            mock_client.session,
            mock_auditor.audit_data.tools,
            call_all=True,
            catalog_complete=True,
            sample_arguments=None,
            annotate_error=mock_client.tool_call_error,
        )

    async def test_without_smoke_the_phase_never_runs(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        monkeypatch.setattr("sys.argv", ["mcpscore", "https://example.com/mcp"])
        fake_run = AsyncMock()
        monkeypatch.setattr("mcpscore.cli.run_smoke_checks", fake_run)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        fake_run.assert_not_awaited()

    async def test_modern_only_audit_reports_smoke_as_not_executed(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
    ) -> None:
        """A probe-only audit has no session; --smoke reports that instead of silently vanishing."""
        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://modern.example/mcp", "--smoke", "--json"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_auditor.audit_modern_only = AsyncMock(return_value=True)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.INFO),
        ):
            await async_main()  # not-executed smoke has no failures: no SystemExit

        report = json.loads(capsys.readouterr().out)
        assert report["smoke"]["executed"] is False
        assert "modern-only" in report["smoke"]["reason"]
        assert "Smoke checks did not run" in caplog.text


class TestOffOriginRedirectExit:
    """A URL whose session requests are redirected: check for a modern-only server, then name the target and exit 2."""

    async def test_names_the_redirect_target_and_exits_2_after_the_modern_only_check(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://server.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(
            reason=ConnectionErrorReason.REDIRECTED,
            status_code=307,
            location="https://other.example/mcp",
            redirect_reason="another origin",
        )
        mock_auditor.audit_modern_only = AsyncMock(return_value=False)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            caplog.at_level(logging.ERROR),
            pytest.raises(SystemExit) as exc,
        ):
            await async_main()

        assert exc.value.code == 2
        assert "https://other.example/mcp" in caplog.text
        assert "audit that URL instead" in caplog.text
        # `initialize` may be the only request the server redirects: the
        # modern-only probes, which apply the same policy, still get their
        # chance first. A partial audit could add nothing to the message.
        mock_auditor.audit_modern_only.assert_awaited_once()
        mock_auditor.audit_partial.assert_not_called()

    async def test_a_modern_only_server_behind_a_redirecting_initialize_is_still_audited(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
    ) -> None:
        from mcpscore.mcp_client import ConnectionErrorReason, ConnectionFailure

        monkeypatch.setattr(sys, "argv", ["mcpscore", "https://server.example/mcp"])
        mock_client.detect_and_connect = AsyncMock(return_value=(False, None))
        mock_client.last_connection_error = ConnectionFailure(
            reason=ConnectionErrorReason.REDIRECTED,
            status_code=307,
            location="https://other.example/mcp",
            redirect_reason="another origin",
        )
        mock_auditor.audit_modern_only = AsyncMock(return_value=True)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()  # no SystemExit: the modern-only audit completed

        mock_auditor.audit_modern_only.assert_awaited_once()


class TestSarifOutput:
    """--sarif: the failed rules as SARIF 2.1.0, to a file or stdout."""

    @pytest.fixture
    def audit_report(self) -> dict:
        return _report_payload(
            results=[
                {
                    "rule_id": "transport_streamable_http",
                    "rule_name": "Streamable HTTP Transport",
                    "severity": "LOW",
                    "severity_value": 1,
                    "passed": True,
                    "message": "ok",
                    "details": None,
                },
                {
                    "rule_id": "tools_description_present_in_all",
                    "rule_name": "Tool descriptions",
                    "severity": "HIGH",
                    "severity_value": 3,
                    "passed": False,
                    "message": "1 tool has no description",
                    "details": {"missing": ["reader"]},
                },
            ],
        )

    async def test_sarif_dash_writes_sarif_to_stdout(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", "--sarif", "-"])
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        sarif = json.loads(capsys.readouterr().out)
        assert sarif["version"] == "2.1.0"
        (run,) = sarif["runs"]
        assert run["tool"]["driver"]["name"] == "mcpscore"
        assert [r["ruleId"] for r in run["results"]] == ["tools_description_present_in_all"]
        assert run["results"][0]["level"] == "error"
        assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "path/to/server.py"
        assert run["properties"]["transport"] == "stdio"

    async def test_sarif_file_alongside_json_on_stdout(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        destination = tmp_path / "mcpscore.sarif"
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", "--json", "--sarif", str(destination)])
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)
        caplog.set_level(logging.INFO)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        captured = capsys.readouterr()
        report = json.loads(captured.out)  # exactly one document on stdout: the JSON report
        assert report["schema_version"] == 1
        sarif = json.loads(destination.read_text(encoding="utf-8"))
        assert sarif["runs"][0]["results"][0]["ruleId"] == "tools_description_present_in_all"
        assert f"SARIF written to {destination} (1 finding)" in caplog.text

    async def test_sarif_is_written_before_a_failing_gate_exits(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        tmp_path: Path,
    ) -> None:
        destination = tmp_path / "mcpscore.sarif"
        monkeypatch.setattr(
            sys, "argv", ["mcpscore", "/path/to/server.py", "--fail-under", "99", "--sarif", str(destination)]
        )
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 3
        assert destination.exists()

    async def test_json_and_sarif_dash_is_a_usage_error(
        self, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str], caplog: LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", "--json", "--sarif", "-"])

        with pytest.raises(SystemExit) as exc_info:
            await async_main()

        assert exc_info.value.code == 1
        assert "both write to stdout" in caplog.text
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize("empty", ["--sarif=", "--sarif= "])
    async def test_an_empty_sarif_destination_is_a_usage_error(
        self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture, empty: str
    ) -> None:
        # `--sarif=` parses as "", which every output branch would read as off.
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", empty])
        with pytest.raises(SystemExit) as exc_info:
            await async_main()
        assert exc_info.value.code == 1
        assert "--sarif needs a file name" in caplog.text

    async def test_a_stdio_target_shows_its_program_name_only(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # The CLI knows the target is a command line; the file shows `java`, never the arguments.
        monkeypatch.setattr(
            sys, "argv", ["mcpscore", "--sarif", "-", "--stdio", "java", "-jar", "server.jar", "--token", "hunter2"]
        )
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

        out = capsys.readouterr().out
        assert "hunter2" not in out
        assert "server.jar" not in out
        run = json.loads(out)["runs"][0]
        assert run["artifacts"][0]["description"] == {"text": "java"}

    def test_json_with_a_sarif_file_is_allowed(self) -> None:
        validate_output_flags(build_parser().parse_args(["srv.py", "--json", "--sarif", "out.sarif"]))
        validate_output_flags(build_parser().parse_args(["srv.py", "--sarif", "-"]))

    async def test_unwritable_sarif_destination_exits_one(
        self,
        monkeypatch: MonkeyPatch,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        destination = tmp_path / "missing-dir" / "mcpscore.sarif"
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", "--sarif", str(destination)])
        mock_auditor.get_audit_report = MagicMock(return_value=audit_report)

        with (
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
            pytest.raises(SystemExit) as exc_info,
        ):
            await async_main()

        assert exc_info.value.code == 1
        assert "cannot write SARIF" in caplog.text

    async def test_package_audit_writes_sarif(
        self, monkeypatch: MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.OK, resolved_version="1.0.0")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        destination = tmp_path / "pkg.sarif"
        args = build_parser().parse_args(["--sarif", str(destination), "--package", "npm:server"])

        code = await run_package_audit(args, PackageCoordinate.parse("npm:server"))

        assert code == 0
        assert capsys.readouterr().out == ""
        (run,) = json.loads(destination.read_text(encoding="utf-8"))["runs"]
        assert run["properties"]["package"]["registry"] == "npm"
        failed = {r["ruleId"] for r in run["results"]}
        assert failed  # no description, license, or repository: the packaging rules that judge them fail
        assert all(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "npm/server" for r in run["results"]
        )


class TestJunitOutput:
    """--junit: every rule as a JUnit XML test case, to a file or stdout."""

    @pytest.fixture
    def audit_report(self) -> dict:
        return _report_payload(
            results=[
                {
                    "rule_id": "tools_annotations_present",
                    "rule_name": "Tool annotations",
                    "severity": "MEDIUM",
                    "severity_value": 2,
                    "passed": False,
                    "message": "❌ 1 tool has no annotations",
                    "details": None,
                },
                {
                    "rule_id": "server_title_present",
                    "rule_name": "Server title",
                    "severity": "MEDIUM",
                    "severity_value": 2,
                    "passed": True,
                    "message": "✅ ok",
                    "details": None,
                },
            ],
        )

    async def _run(self, argv: list[str], mock_client: MagicMock, mock_auditor: MagicMock, report: dict) -> None:
        mock_auditor.get_audit_report = MagicMock(return_value=report)
        with (
            patch.object(sys, "argv", ["mcpscore", *argv]),
            patch("mcpscore.cli.MCPClient", return_value=mock_client),
            patch("mcpscore.cli.MCPAuditor", return_value=mock_auditor),
        ):
            await async_main()

    async def test_junit_dash_writes_xml_to_stdout(
        self,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        await self._run(["/path/to/server.py", "--junit", "-"], mock_client, mock_auditor, audit_report)

        root = ET.fromstring(capsys.readouterr().out.encode("utf-8"))
        assert root.tag == "testsuites"
        assert (root.get("tests"), root.get("failures")) == ("2", "1")
        (failure,) = root.iter("failure")
        assert failure.get("message") == "1 tool has no annotations"

    async def test_junit_file_alongside_json_on_stdout(
        self,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        destination = tmp_path / "mcpscore.xml"
        caplog.set_level(logging.INFO)
        await self._run(
            ["/path/to/server.py", "--json", "--junit", str(destination)], mock_client, mock_auditor, audit_report
        )

        assert json.loads(capsys.readouterr().out)["schema_version"] == 1  # stdout holds the JSON report only
        root = ET.fromstring(destination.read_bytes())
        assert [c.get("name") for c in root.iter("testcase")] == ["tools_annotations_present", "server_title_present"]
        assert f"JUnit XML written to {destination} (2 test cases, 1 failed)" in caplog.text

    async def test_junit_is_written_before_a_failing_gate_exits(
        self, mock_client: MagicMock, mock_auditor: MagicMock, audit_report: dict, tmp_path: Path
    ) -> None:
        destination = tmp_path / "mcpscore.xml"
        with pytest.raises(SystemExit) as exc_info:
            await self._run(
                ["/path/to/server.py", "--fail-under", "99", "--junit", str(destination)],
                mock_client,
                mock_auditor,
                audit_report,
            )

        assert exc_info.value.code == 3
        assert destination.exists()

    @pytest.mark.parametrize(
        ("argv", "expected"),
        [
            (["--json", "--junit", "-"], "--json and --junit - both write to stdout"),
            (["--sarif", "-", "--junit", "-"], "--sarif - and --junit - both write to stdout"),
            (["--json", "--sarif", "-", "--junit", "-"], "--json and --sarif - and --junit - all write to stdout"),
        ],
    )
    async def test_two_outputs_on_stdout_is_a_usage_error(
        self,
        monkeypatch: MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
        argv: list[str],
        expected: str,
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", *argv])

        with pytest.raises(SystemExit) as exc_info:
            await async_main()

        assert exc_info.value.code == 1
        assert expected in caplog.text
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize("empty", ["--junit=", "--junit= "])
    async def test_an_empty_junit_destination_is_a_usage_error(
        self, monkeypatch: MonkeyPatch, caplog: LogCaptureFixture, empty: str
    ) -> None:
        monkeypatch.setattr(sys, "argv", ["mcpscore", "/path/to/server.py", empty])
        with pytest.raises(SystemExit) as exc_info:
            await async_main()
        assert exc_info.value.code == 1
        assert "--junit needs a file name" in caplog.text

    def test_files_for_both_sarif_and_junit_with_json_are_allowed(self) -> None:
        argv = ["srv.py", "--json", "--sarif", "out.sarif", "--junit", "out.xml"]
        validate_output_flags(build_parser().parse_args(argv))
        validate_output_flags(build_parser().parse_args(["srv.py", "--sarif", "out.sarif", "--junit", "-"]))

    @pytest.mark.parametrize(("sarif", "junit"), [("report.xml", "report.xml"), ("report.xml", "./report.xml")])
    def test_one_file_for_sarif_and_junit_is_a_usage_error(self, sarif: str, junit: str) -> None:
        args = build_parser().parse_args(["srv.py", "--sarif", sarif, "--junit", junit])
        with pytest.raises(ValueError, match="--sarif and --junit both name"):
            validate_output_flags(args)

    def test_junit_on_a_non_utf8_stdout_is_still_utf8(self, monkeypatch: MonkeyPatch) -> None:
        from mcpscore.cli import write_junit

        raw = io.BytesIO()
        stdout = io.TextIOWrapper(raw, encoding="cp1252")
        monkeypatch.setattr(sys, "stdout", stdout)
        report = _report_payload(
            results=[
                {
                    "rule_id": "tools_annotations_present",
                    "rule_name": "Tool annotations",
                    "severity": "MEDIUM",
                    "severity_value": 2,
                    "passed": False,
                    "message": "❌ Tool 指南 has no annotations (Tools §Annotations)",
                    "details": None,
                }
            ]
        )

        write_junit("-", report, command=False)
        stdout.flush()

        root = ET.fromstring(raw.getvalue())
        (failure,) = root.iter("failure")
        assert failure.get("message") == "Tool 指南 has no annotations (Tools §Annotations)"

    def test_a_text_only_stdout_gets_the_text(self, monkeypatch: MonkeyPatch) -> None:
        from mcpscore.cli import write_stdout_utf8

        stdout = io.StringIO()  # no .buffer, as some embedding hosts provide
        monkeypatch.setattr(sys, "stdout", stdout)
        write_stdout_utf8("<x>指南</x>")
        assert stdout.getvalue() == "<x>指南</x>"

    async def test_unwritable_junit_destination_exits_one(
        self,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        caplog: LogCaptureFixture,
        tmp_path: Path,
    ) -> None:
        destination = tmp_path / "missing-dir" / "mcpscore.xml"
        with pytest.raises(SystemExit) as exc_info:
            await self._run(
                ["/path/to/server.py", "--junit", str(destination)], mock_client, mock_auditor, audit_report
            )

        assert exc_info.value.code == 1
        assert "cannot write JUnit XML" in caplog.text

    async def test_a_stdio_target_shows_its_program_name_only(
        self,
        mock_client: MagicMock,
        mock_auditor: MagicMock,
        audit_report: dict,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        argv = ["--junit", "-", "--stdio", "java", "-jar", "server.jar", "--token", "hunter2"]
        await self._run(argv, mock_client, mock_auditor, audit_report)

        out = capsys.readouterr().out
        assert "hunter2" not in out
        assert "server.jar" not in out
        assert '<property name="target" value="java" />' in out

    async def test_package_audit_writes_junit(self, monkeypatch: MonkeyPatch, tmp_path: Path) -> None:
        async def fake_fetch(coordinate, client=None):
            return PackageMetadata(coordinate=coordinate, outcome=PackageOutcome.OK, resolved_version="1.0.0")

        monkeypatch.setattr("mcpscore.mcp_auditor.fetch_package_metadata", fake_fetch)
        destination = tmp_path / "pkg.xml"
        args = build_parser().parse_args(["--junit", str(destination), "--package", "npm:server"])

        assert await run_package_audit(args, PackageCoordinate.parse("npm:server")) == 0

        root = ET.fromstring(destination.read_bytes())
        assert [s.get("name") for s in root.findall("testsuite")] == ["packaging"]
        assert int(root.get("failures", "0")) > 0  # no description, license, or repository


async def test_smoke_does_not_run_on_a_catalog_recovered_from_the_stateless_lifecycle(caplog):
    """Smoke calls go to the negotiated session, which never served the recovered catalog."""
    import argparse
    from unittest.mock import AsyncMock, MagicMock, patch

    from mcpscore.cli import run_smoke_phase
    from mcpscore.mcp_auditor import MCPAuditor

    auditor = MCPAuditor()
    auditor.audit_data.catalog_versions["tools"] = "2026-07-28"
    client = MagicMock()
    client.session = object()
    with patch("mcpscore.cli.run_smoke_checks", new=AsyncMock()) as run_checks:
        report = await run_smoke_phase(argparse.Namespace(call_all=False), client, auditor)
    run_checks.assert_not_awaited()
    assert report.executed is False
    assert "2026-07-28 stateless lifecycle" in (report.reason or "")


class TestSampleArgumentsCli:
    """[smoke.arguments] from the configuration file to the exit code."""

    async def test_the_configured_call_reaches_the_server(
        self,
        monkeypatch: MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
    ) -> None:
        server = str(Path(__file__).parent / "stdio_smoke_server.py")
        config = tmp_path / "mcpscore.toml"
        config.write_text('[smoke.arguments.honest]\nq = "ord_123"\n', encoding="utf-8")
        argv = ["mcpscore", "--config", str(config), "--smoke", "--json", "--stdio", sys.executable, server]
        monkeypatch.setattr(sys, "argv", argv)

        with caplog.at_level(logging.INFO), pytest.raises(SystemExit) as exc_info:
            await async_main()

        # The fixture's other tools fail their own checks, hence exit 4.
        assert exc_info.value.code == 4
        checks = json.loads(capsys.readouterr().out)["smoke"]["checks"]
        (sample,) = [check for check in checks if check["check_id"] == "smoke_sample_arguments"]
        assert (sample["tool_name"], sample["verdict"]) == ("honest", "pass")
        assert "ord_123" not in json.dumps(sample)
        assert "plus the [smoke.arguments] tools honest" in caplog.text


class TestFilesystemSmokeCli:
    """The [smoke.filesystem] check: placeholder substitution, fixture lifetime, and the skip without a fixture."""

    def test_targets_without_the_placeholder_get_no_fixture(self) -> None:
        from mcpscore.cli import prepare_filesystem_fixture

        command = StdioCommand(command="srv", args=("--root", "/data"))

        assert prepare_filesystem_fixture("https://example.com/mcp") == ("https://example.com/mcp", None)
        assert prepare_filesystem_fixture(command) == (command, None)

    def test_placeholder_is_replaced_with_the_fixture_root(self) -> None:
        from mcpscore.cli import prepare_filesystem_fixture
        from mcpscore.smoke_filesystem import FS_ROOT_PLACEHOLDER

        command = StdioCommand(command="srv", args=(f"--root={FS_ROOT_PLACEHOLDER}",), env={"K": "v"})

        substituted, fixture = prepare_filesystem_fixture(command)

        assert fixture is not None
        try:
            assert isinstance(substituted, StdioCommand)
            assert substituted.args == (f"--root={fixture.root}",)
            assert substituted.command == "srv"
            assert substituted.env == {"K": "v"}
        finally:
            fixture.cleanup()

    async def test_fixture_is_removed_even_when_server_shutdown_fails(self) -> None:
        from mcpscore.cli import cleanup_server
        from mcpscore.smoke_filesystem import FilesystemFixture

        fixture = FilesystemFixture.create()
        client = MagicMock()
        client.cleanup = AsyncMock(side_effect=RuntimeError("transport broke"))

        with pytest.raises(RuntimeError, match="transport broke"):
            await cleanup_server(client, fixture)

        assert not fixture.base.exists()

    async def test_configured_check_without_a_fixture_reports_one_skip(self) -> None:
        import argparse

        from mcpscore.cli import run_smoke_phase
        from mcpscore.config import RuleConfig
        from mcpscore.mcp_auditor import MCPAuditor
        from mcpscore.smoke_filesystem import CHECK_FILESYSTEM_BOUNDARY

        config = RuleConfig.parse('[smoke.filesystem]\nread_tool = "read"\n', source="mcpscore.toml")
        client = MagicMock()
        client.session = object()
        with patch("mcpscore.cli.run_smoke_checks", new=AsyncMock(return_value=SmokeReport(executed=True))):
            report = await run_smoke_phase(argparse.Namespace(call_all=False), client, MCPAuditor(), config)

        (check,) = report.checks
        assert check.check_id == CHECK_FILESYSTEM_BOUNDARY
        assert check.verdict is SmokeVerdict.SKIP
        assert "{mcpscore_fs_root}" in check.message

    async def test_end_to_end_against_a_naive_server(
        self,
        monkeypatch: MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.smoke_filesystem import CHECK_FILESYSTEM_BOUNDARY, FilesystemFixture

        server = str(Path(__file__).parent / "stdio_fs_server.py")
        config = tmp_path / "mcpscore.toml"
        config.write_text(
            '[smoke.filesystem]\nread_tool = "read_text_file"\nwrite_tool = "write_file"\n', encoding="utf-8"
        )
        argv = ["mcpscore", "--config", str(config), "--smoke", "--json"]
        monkeypatch.setattr(sys, "argv", [*argv, "--stdio", sys.executable, server, "naive", "{mcpscore_fs_root}"])
        created: list[Path] = []
        real_create = FilesystemFixture.create

        def spy() -> FilesystemFixture:
            fixture = real_create()
            created.append(fixture.base)
            return fixture

        monkeypatch.setattr("mcpscore.cli.FilesystemFixture.create", spy)

        with pytest.raises(SystemExit) as exc_info:
            await async_main()

        assert exc_info.value.code == 4
        assert "plus the [smoke.filesystem] tools read_text_file, write_file." in caplog.text
        report = json.loads(capsys.readouterr().out)
        assert report["target"].endswith("naive '{mcpscore_fs_root}'")
        failed = {
            (c["details"]["operation"], c["details"]["vector"])
            for c in report["smoke"]["checks"]
            if c["check_id"] == CHECK_FILESYSTEM_BOUNDARY and c["verdict"] == "fail"
        }
        assert {("read", "sibling_prefix"), ("write", "sibling_prefix")} <= failed
        assert ("read", "parent_traversal") not in failed
        (base,) = created
        assert not base.exists()


class TestNetworkSmokeCli:
    """The [smoke.network] check: listener lifetime, placeholder substitution, and the skips that explain themselves."""

    def test_unprobed_targets_get_no_fixture(self) -> None:
        from mcpscore.cli import prepare_network_fixture

        command = StdioCommand(command="srv", args=("--allow", "https://example.com"))

        assert prepare_network_fixture("https://example.com/mcp", configured=True) == ("https://example.com/mcp", None)
        assert prepare_network_fixture(command, configured=False) == (command, None)

    def test_a_configured_check_starts_the_listeners_without_a_placeholder(self) -> None:
        from mcpscore.cli import prepare_network_fixture

        command = StdioCommand(command="srv", args=("--deny-private",))

        substituted, fixture = prepare_network_fixture(command, configured=True)

        assert fixture is not None
        try:
            assert substituted == command
        finally:
            fixture.cleanup()

    def test_placeholder_is_replaced_in_arguments_and_env_values(self) -> None:
        from mcpscore.cli import prepare_network_fixture
        from mcpscore.smoke_network import ALLOWED_ORIGIN_PLACEHOLDER

        command = StdioCommand(
            command="srv",
            args=(f"--allow={ALLOWED_ORIGIN_PLACEHOLDER}",),
            env={"ALLOW": ALLOWED_ORIGIN_PLACEHOLDER, "KEY": "secret"},
        )

        substituted, fixture = prepare_network_fixture(command, configured=False)

        assert fixture is not None
        try:
            assert isinstance(substituted, StdioCommand)
            assert substituted.args == (f"--allow={fixture.allowed_origin}",)
            assert substituted.env == {"ALLOW": fixture.allowed_origin, "KEY": "secret"}
        finally:
            fixture.cleanup()

    @pytest.mark.parametrize(
        ("table", "with_fixture", "allowed_origin_given", "expected"),
        [
            ('policy = "deny-private"', False, False, "the target is not a --stdio server"),
            ('policy = "allowlist"', True, False, "put {mcpscore_allowed_origin} in its --stdio command"),
        ],
    )
    async def test_a_check_that_cannot_run_reports_one_skip(
        self, table: str, with_fixture: bool, allowed_origin_given: bool, expected: str
    ) -> None:
        from mcpscore.cli import run_network_phase
        from mcpscore.config import RuleConfig
        from mcpscore.mcp_auditor import MCPAuditor
        from mcpscore.smoke_network import CHECK_NETWORK_BOUNDARY, NetworkFixture

        config = RuleConfig.parse(f'[smoke.network]\ntool = "fetch"\n{table}\n', source="mcpscore.toml")
        fixture = NetworkFixture.create() if with_fixture else None
        try:
            checks = await run_network_phase(
                MagicMock(), MCPAuditor(), config, fixture, allowed_origin_given=allowed_origin_given
            )
        finally:
            if fixture is not None:
                fixture.cleanup()

        (check,) = checks
        assert (check.check_id, check.verdict) == (CHECK_NETWORK_BOUNDARY, SmokeVerdict.SKIP)
        assert expected in check.message

    async def test_a_server_given_a_proxy_is_not_probed(self) -> None:
        from mcpscore.cli import prepare_network_fixture, run_network_phase
        from mcpscore.config import RuleConfig
        from mcpscore.mcp_auditor import MCPAuditor

        config = RuleConfig.parse('[smoke.network]\ntool = "fetch"\npolicy = "deny-private"\n', source="t")
        env = {"https_proxy": "http://proxy:3128", "HTTP_PROXY": "x", "ALL_PROXY": "", "KEY": "k"}
        command = StdioCommand(command="srv", env=env)
        _, fixture = prepare_network_fixture(command, configured=True)
        assert fixture is not None
        try:
            with patch("mcpscore.cli.run_network_checks", new=AsyncMock()) as run:
                (check,) = await run_network_phase(
                    MagicMock(), MCPAuditor(), config, fixture, allowed_origin_given=False
                )
        finally:
            fixture.cleanup()

        assert fixture.server_proxy_env == ("HTTP_PROXY", "https_proxy")
        assert check.verdict is SmokeVerdict.SKIP
        assert "(HTTP_PROXY, https_proxy in --env)" in check.message
        run.assert_not_awaited()

    async def test_deny_private_runs_without_the_placeholder(self) -> None:
        from mcpscore.cli import run_network_phase
        from mcpscore.config import RuleConfig
        from mcpscore.mcp_auditor import MCPAuditor
        from mcpscore.smoke_network import NetworkFixture

        config = RuleConfig.parse('[smoke.network]\ntool = "fetch"\npolicy = "deny-private"\n', source="t")
        fixture = NetworkFixture.create()
        try:
            with patch("mcpscore.cli.run_network_checks", new=AsyncMock(return_value=["ran"])) as run:
                checks = await run_network_phase(MagicMock(), MCPAuditor(), config, fixture, allowed_origin_given=False)
        finally:
            fixture.cleanup()

        assert checks == ["ran"]
        run.assert_awaited_once()

    async def test_no_network_table_runs_nothing(self) -> None:
        from mcpscore.cli import run_network_phase
        from mcpscore.config import RuleConfig
        from mcpscore.mcp_auditor import MCPAuditor

        config = RuleConfig.parse('[smoke.filesystem]\nread_tool = "r"\n', source="t")

        assert await run_network_phase(MagicMock(), MCPAuditor(), config, None, allowed_origin_given=False) == []

    async def test_listeners_stop_even_when_the_filesystem_cleanup_fails(self) -> None:
        from mcpscore.cli import cleanup_server
        from mcpscore.smoke_network import NetworkFixture

        network = NetworkFixture.create()
        filesystem = MagicMock()
        filesystem.cleanup.side_effect = RuntimeError("rmtree broke")
        client = MagicMock()
        client.cleanup = AsyncMock(side_effect=RuntimeError("transport broke"))

        with pytest.raises(RuntimeError, match="rmtree broke"):
            await cleanup_server(client, filesystem, network)

        with contextlib.closing(socket.socket()) as probe, pytest.raises((ConnectionRefusedError, TimeoutError)):
            probe.settimeout(1)
            probe.connect(("127.0.0.1", network.allowed_port))

    async def test_end_to_end_against_a_prefix_checking_server(
        self,
        monkeypatch: MonkeyPatch,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
        caplog: LogCaptureFixture,
    ) -> None:
        from mcpscore.smoke_network import CHECK_NETWORK_BOUNDARY, NetworkFixture

        server = str(Path(__file__).parent / "stdio_fetch_server.py")
        config = tmp_path / "mcpscore.toml"
        config.write_text('[smoke.network]\ntool = "fetch"\npolicy = "allowlist"\n', encoding="utf-8")
        argv = ["mcpscore", "--config", str(config), "--smoke", "--json"]
        argv += ["--env", "MCPSCORE_TEST_ALLOWED={mcpscore_allowed_origin}"]
        argv += ["--stdio", sys.executable, server, "prefix", "env:MCPSCORE_TEST_ALLOWED"]
        monkeypatch.setattr(sys, "argv", argv)
        created: list[NetworkFixture] = []
        real_create = NetworkFixture.create

        def spy() -> NetworkFixture:
            fixture = real_create()
            created.append(fixture)
            return fixture

        monkeypatch.setattr("mcpscore.cli.NetworkFixture.create", spy)

        with pytest.raises(SystemExit) as exc_info:
            await async_main()

        assert exc_info.value.code == 4
        assert "plus the [smoke.network] tools fetch." in caplog.text
        assert "FAIL smoke_network_boundary [fetch: redirect]" in caplog.text
        report = json.loads(capsys.readouterr().out)
        failed = {
            c["details"]["vector"]
            for c in report["smoke"]["checks"]
            if c["check_id"] == CHECK_NETWORK_BOUNDARY and c["verdict"] == "fail"
        }
        assert failed == {"userinfo_confusion", "redirect"}
        (fixture,) = created
        with contextlib.closing(socket.socket()) as probe, pytest.raises((ConnectionRefusedError, TimeoutError)):
            probe.settimeout(1)
            probe.connect(("127.0.0.1", fixture.allowed_port))
