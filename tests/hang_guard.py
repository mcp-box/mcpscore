"""Keeps pytest's time limit running while a failed test cleans up."""

import faulthandler

import pytest


@pytest.hookimpl(trylast=True)
def pytest_exception_interact(node: pytest.Item | pytest.Collector) -> None:
    """Restart the timer, which pytest cancels as soon as a test fails."""
    plugin = node.config.pluginmanager.get_plugin("faulthandler")
    timeout = float(node.config.getini("faulthandler_timeout") or 0)
    # Only a test's timer is cancelled again when it ends, not a collection error's.
    if isinstance(node, pytest.Item) and plugin is not None and timeout > 0:
        # pytest's own copy of stderr: the real one is captured during a test.
        stderr = node.config.stash[plugin.fault_handler_stderr_fd_key]
        exits = node.config.getini("faulthandler_exit_on_timeout")
        faulthandler.dump_traceback_later(timeout, file=stderr, exit=exits)
