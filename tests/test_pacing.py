"""Pacing waits out a server's rate limit within one budget per audit, and probes reach the same verdicts."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from email.utils import format_datetime
import json
import time

import httpx2
import pytest

from mcpscore import pacing
from mcpscore.pacing import (
    DEFAULT_MAX_WAIT_S,
    MAX_ATTEMPTS,
    ThrottlePacer,
    paced_send,
    paced_timeout,
    paced_wait_budget,
    wait_hint,
)
from mcpscore.probes import ProbeOutcome, run_all_probes
from mcpscore.tls import async_client

from .test_probes import URL, _modern_server_handler

NOW_WALL = 1_766_000_000.0


class FakeClock:
    """A monotonic and wall clock that only the pacer's sleep moves."""

    def __init__(self) -> None:
        super().__init__()
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def wall(self) -> float:
        return NOW_WALL + self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _pacer(clock: FakeClock, max_wait_s: float = DEFAULT_MAX_WAIT_S) -> ThrottlePacer:
    return ThrottlePacer(max_wait_s, clock=clock.monotonic, wall_clock=clock.wall, sleep=clock.sleep)


def _response(status: int, **headers: str) -> httpx2.Response:
    return httpx2.Response(status, headers=headers)


class TestWaitHint:
    @pytest.mark.parametrize(
        ("headers", "expected"),
        [
            ({"Retry-After": "7"}, 7.0),
            ({"Retry-After": format_datetime(datetime.fromtimestamp(NOW_WALL + 12, UTC), usegmt=True)}, 12.0),
            ({"RateLimit-Reset": "30"}, 30.0),
            ({"ratelimit-reset": str(int(NOW_WALL) + 42)}, 42.0),
            ({"X-RateLimit-Reset": str(int(NOW_WALL) + 5)}, 5.0),
            ({"RateLimit": '"default";r=0;t=9'}, 9.0),
            ({"RateLimit": "limit=30, remaining=0, reset=15"}, 15.0),
            ({"Retry-After": "3", "RateLimit-Reset": "60"}, 3.0),
            ({"ratelimit-reset": str(int(NOW_WALL) - 5)}, 0.0),
        ],
        ids=[
            "retry-after-seconds",
            "retry-after-date",
            "reset-delta",
            "reset-unix-time",
            "x-reset-unix-time",
            "structured-t",
            "structured-reset",
            "retry-after-first",
            "reset-in-the-past",
        ],
    )
    def test_reads_the_wait_the_server_names(self, headers: dict[str, str], expected: float) -> None:
        assert wait_hint(_response(429, **headers), NOW_WALL) == pytest.approx(expected)

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"Retry-After": "soon"},
            {"RateLimit": "limit=30"},
            {"Retry-After": "9" * 400},
            {"RateLimit-Reset": "9" * 5000},
        ],
        ids=["none", "not-a-number", "no-reset", "beyond-float", "beyond-int-digits"],
    )
    def test_no_usable_hint_is_none(self, headers: dict[str, str]) -> None:
        assert wait_hint(_response(429, **headers), NOW_WALL) is None


class TestSchedule:
    def test_a_429_without_a_hint_backs_off_and_doubles(self) -> None:
        clock = FakeClock()
        pacer = _pacer(clock)
        assert pacer.schedule(_response(429), attempt=1)
        assert pacer.waited_s == 2.0
        clock.now = 2.0
        assert pacer.schedule(_response(429), attempt=2)
        assert pacer.waited_s == 6.0

    @pytest.mark.parametrize("status", [408, 503])
    def test_408_and_503_are_retried_only_with_a_hint(self, status: int) -> None:
        pacer = _pacer(FakeClock())
        assert not pacer.schedule(_response(status), attempt=1)
        assert pacer.schedule(_response(status, **{"Retry-After": "1"}), attempt=1)

    @pytest.mark.parametrize("status", [200, 401, 500])
    def test_other_statuses_are_never_retried(self, status: int) -> None:
        assert not _pacer(FakeClock()).schedule(_response(status, **{"Retry-After": "1"}), attempt=1)

    def test_one_shared_pause_is_counted_once(self) -> None:
        pacer = _pacer(FakeClock())
        for _ in range(20):
            assert pacer.schedule(_response(429, **{"Retry-After": "30"}), attempt=1)
        assert pacer.waited_s == 30.0

    def test_the_budget_ends_retrying_for_the_rest_of_the_audit(self) -> None:
        clock = FakeClock()
        pacer = _pacer(clock, max_wait_s=50)
        assert pacer.schedule(_response(429, **{"Retry-After": "40"}), attempt=1)
        clock.now = 40.0
        assert not pacer.schedule(_response(429, **{"Retry-After": "40"}), attempt=1)
        assert not pacer.schedule(_response(429, **{"Retry-After": "1"}), attempt=1)

    def test_a_zero_budget_never_retries(self) -> None:
        assert not _pacer(FakeClock(), max_wait_s=0).schedule(_response(429, **{"Retry-After": "1"}), attempt=1)

    def test_attempts_are_bounded(self) -> None:
        pacer = _pacer(FakeClock())
        assert not pacer.schedule(_response(429, **{"Retry-After": "0"}), attempt=MAX_ATTEMPTS)

    def test_the_last_attempt_still_pauses_the_requests_after_it(self) -> None:
        clock = FakeClock()
        pacer = _pacer(clock)
        assert not pacer.schedule(_response(429, **{"Retry-After": "5"}), attempt=MAX_ATTEMPTS)
        assert pacer.pause_left() == 5


class TestPacedSend:
    async def test_without_a_pacer_the_answer_is_returned_as_is(self) -> None:
        calls = []

        async def send() -> httpx2.Response:
            calls.append(1)
            return _response(429, **{"Retry-After": "1"})

        response = await paced_send(send, _close)
        assert response.status_code == 429
        assert calls == [1]
        assert paced_wait_budget() == 0.0

    async def test_a_throttled_request_is_retried_after_the_wait(self, use_pacer) -> None:
        clock = FakeClock()
        use_pacer(_pacer(clock))
        answers = [_response(429, **{"Retry-After": "5"}), _response(200)]
        closed: list[int] = []

        async def send() -> httpx2.Response:
            return answers.pop(0)

        async def close(response: httpx2.Response) -> None:
            closed.append(response.status_code)

        response = await paced_send(send, close)
        assert response.status_code == 200
        assert closed == [429]
        assert clock.sleeps == [5.0]

    async def test_requests_wait_behind_the_shared_pause(self, use_pacer) -> None:
        clock = FakeClock()
        pacer = use_pacer(_pacer(clock))
        pacer.schedule(_response(429, **{"Retry-After": "8"}), attempt=1)

        async def send() -> httpx2.Response:
            return _response(200)

        await paced_send(send, _close)
        assert clock.sleeps == [8.0]


async def test_a_tool_call_is_never_sent_twice(use_pacer) -> None:
    clock = FakeClock()
    use_pacer(_pacer(clock))
    calls: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(json.loads(request.content)["method"])
        return httpx2.Response(503, headers={"Retry-After": "1"})

    async with async_client(transport=httpx2.MockTransport(handler)) as client:
        tool = await client.post(URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}})
        listing = await client.post(URL, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

    assert tool.status_code == listing.status_code == 503
    assert calls.count("tools/call") == 1
    assert calls.count("tools/list") > 1


async def test_a_throttled_tool_call_still_pauses_the_requests_after_it(use_pacer) -> None:
    clock = FakeClock()
    use_pacer(_pacer(clock))
    answers = iter([httpx2.Response(429, headers={"Retry-After": "5"}), httpx2.Response(200)])

    async with async_client(transport=httpx2.MockTransport(lambda _request: next(answers))) as client:
        tool = await client.post(URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}})
        assert clock.sleeps == []
        after = await client.post(URL, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

    assert (tool.status_code, after.status_code) == (429, 200)
    assert clock.sleeps == [5.0]


async def test_a_smoke_call_timeout_leaves_room_for_the_running_pause(use_pacer) -> None:
    assert pacing.plus_running_pause(30) == 30
    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))
    pacer.schedule(_response(429, **{"Retry-After": "40"}), attempt=1)
    assert pacing.plus_running_pause(30) == pytest.approx(70, abs=0.1)


async def test_smoke_calls_get_the_running_pause_on_top_of_their_timeout(use_pacer) -> None:
    from unittest.mock import AsyncMock, MagicMock

    from mcpscore.smoke import SMOKE_CALL_TIMEOUT_S
    from mcpscore.smoke_probe import call_tool_raw

    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))
    pacer.schedule(_response(429, **{"Retry-After": "40"}), attempt=1)
    session = MagicMock()
    session.send_request = AsyncMock(return_value=MagicMock(model_extra={"content": []}))

    await call_tool_raw(session, "echo", {})

    timeout = session.send_request.await_args.kwargs["request_read_timeout_seconds"]
    assert timeout == pytest.approx(SMOKE_CALL_TIMEOUT_S + 40, abs=0.1)


def test_a_post_whose_body_was_not_read_is_never_retried() -> None:
    async def body():
        yield b'{"method": "tools/call"}'

    from mcpscore.tls import _calls_a_tool

    assert _calls_a_tool(httpx2.Request("POST", URL, content=body()))
    assert not _calls_a_tool(httpx2.Request("POST", URL, json={"method": "tools/list"}))
    assert not _calls_a_tool(httpx2.Request("POST", URL, content=b"not json"))
    assert not _calls_a_tool(httpx2.Request("GET", URL))


async def _close(response: httpx2.Response) -> None:
    await response.aclose()


async def test_a_paced_wait_does_not_count_against_the_deadline(use_pacer) -> None:
    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))
    pacer.schedule(_response(429, **{"Retry-After": "1"}), attempt=1)

    async with paced_timeout(0.5):
        await pacer.wait_turn()


async def test_a_deadline_without_a_limit_stays_without_one(use_pacer) -> None:
    pacer = use_pacer(_pacer(FakeClock()))
    pacer.schedule(_response(429, **{"Retry-After": "5"}), attempt=1)

    async with paced_timeout(None) as deadline:
        await pacer.wait_turn()
    assert deadline.when() is None


async def test_starting_pacing_sets_the_budget_for_this_task(use_pacer) -> None:
    pacer = pacing.start_throttle_pacing(30)
    assert pacing._current_pacer.get() is pacer
    assert paced_wait_budget() == 30


async def test_a_waiter_honors_a_pause_extended_while_it_slept() -> None:
    clock = FakeClock()
    pacer = _pacer(clock)
    pacer.schedule(_response(429, **{"Retry-After": "2"}), attempt=1)
    original_sleep = clock.sleep

    async def sleep_while_another_answer_extends_the_pause(seconds: float) -> None:
        await original_sleep(seconds)
        if len(clock.sleeps) == 1:
            pacer.schedule(_response(429, **{"Retry-After": "4"}), attempt=1)

    pacer._sleep = sleep_while_another_answer_extends_the_pause

    await pacer.wait_turn()

    assert clock.now == 6.0
    assert clock.sleeps == [2.0, 4.0]


async def test_a_pause_moves_back_deadlines_in_other_tasks(use_pacer) -> None:
    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))

    async def request_in_flight() -> None:
        async with paced_timeout(0.2):
            await asyncio.sleep(0.4)

    async def throttled_answer_elsewhere() -> None:
        await asyncio.sleep(0.05)
        pacer.schedule(_response(429, **{"Retry-After": "1"}), attempt=1)

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(request_in_flight())
        tasks.create_task(throttled_answer_elsewhere())


async def test_a_deadline_set_during_a_pause_starts_after_it(use_pacer) -> None:
    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))
    pacer.schedule(_response(429, **{"Retry-After": "30"}), attempt=1)

    with pacing.paced_deadline(1) as deadline:
        assert deadline.remaining() == pytest.approx(1, abs=0.1)
        assert deadline._at - time.monotonic() == pytest.approx(31, abs=0.1)
        pacer.schedule(_response(429, **{"Retry-After": "60"}), attempt=1)
        assert deadline.remaining() == pytest.approx(1, abs=0.1)
        assert deadline._at - time.monotonic() == pytest.approx(61, abs=0.1)
    assert pacer._deadlines == []


async def test_a_page_timeout_from_a_deadline_counts_the_running_pause_once(use_pacer) -> None:
    pacer = use_pacer(ThrottlePacer(DEFAULT_MAX_WAIT_S))
    with pacing.paced_deadline(5) as deadline:
        pacer.schedule(_response(429, **{"Retry-After": "20"}), attempt=1)
        async with paced_timeout(deadline.remaining()) as page:
            when = page.when()
            assert when is not None
            assert when - asyncio.get_running_loop().time() == pytest.approx(25, abs=0.1)


async def test_paced_wait_for_with_no_time_left_never_runs_the_call() -> None:
    ran = []

    async def call() -> None:
        ran.append(1)

    with pytest.raises(TimeoutError):
        await pacing.paced_wait_for(call(), 0)
    assert ran == []
    assert await pacing.paced_wait_for(asyncio.sleep(0, "done"), 1) == "done"


async def test_an_unpaced_wait_still_times_out() -> None:
    with pytest.raises(TimeoutError):
        async with paced_timeout(0.05):
            await asyncio.sleep(1)


class RateLimitedServer:
    """A server allowing ``limit`` requests per ``window_s`` window, answering 429 with an absolute reset time."""

    def __init__(self, clock: FakeClock, limit: int, window_s: float = 60.0) -> None:
        super().__init__()
        self.clock = clock
        self.limit = limit
        self.window_s = window_s
        self.window_start = 0.0
        self.used = 0
        self.throttled = 0

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        if self.clock.now >= self.window_start + self.window_s:
            self.window_start = self.clock.now - (self.clock.now % self.window_s)
            self.used = 0
        if self.used >= self.limit:
            self.throttled += 1
            reset = int(NOW_WALL + self.window_start + self.window_s)
            return httpx2.Response(
                429,
                headers={"ratelimit-limit": str(self.limit), "ratelimit-reset": str(reset)},
                json={"code": 429, "error": True, "message": "Rate limit exceeded"},
            )
        self.used += 1
        return _modern_server_handler(request)


async def _probe_with(handler, pacer: ThrottlePacer | None = None) -> dict[str, ProbeOutcome]:
    token = pacing._current_pacer.set(pacer)
    try:
        transport = httpx2.MockTransport(handler)
        async with async_client(transport=transport) as client, async_client(transport=transport) as fresh:
            results = await run_all_probes(URL, client=client, fresh_client=fresh)
    finally:
        pacing._current_pacer.reset(token)
    return {probe_id: result.outcome for probe_id, result in results.items()}


async def test_a_rate_limited_server_gets_the_same_verdicts_as_an_unlimited_one() -> None:
    unlimited = await _probe_with(_modern_server_handler)
    clock = FakeClock()
    server = RateLimitedServer(clock, limit=30)

    paced = await _probe_with(server.handler, _pacer(clock))

    assert server.throttled > 0
    assert paced == unlimited
    assert clock.now <= DEFAULT_MAX_WAIT_S


async def test_without_pacing_the_same_server_leaves_probes_unjudged() -> None:
    clock = FakeClock()
    server = RateLimitedServer(clock, limit=5)

    outcomes = await _probe_with(server.handler, _pacer(clock, max_wait_s=0))

    assert ProbeOutcome.ERROR in outcomes.values()
    assert clock.sleeps == []


async def test_a_retry_cut_off_by_its_deadline_reports_the_throttled_answer(use_pacer) -> None:
    from mcpscore.probes import _watch_throttling

    use_pacer(ThrottlePacer())
    attempts: list[int] = []

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        attempts.append(1)
        if len(attempts) == 1:
            return httpx2.Response(429, headers={"retry-after": "0"})
        await asyncio.sleep(3600)
        return httpx2.Response(200)

    with _watch_throttling() as answers:
        async with async_client(transport=httpx2.MockTransport(handler)) as client:
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.2):
                    await client.post(URL, json={})

    assert len(attempts) == 2
    assert answers == [429]
    assert pacing.interruptions_since((None, 0)) == [429]


async def test_a_retry_that_is_answered_reports_nothing(use_pacer) -> None:
    from mcpscore.probes import _watch_throttling

    use_pacer(ThrottlePacer())
    statuses = iter([429, 200])

    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(next(statuses), headers={"retry-after": "0"})

    with _watch_throttling() as answers:
        async with async_client(transport=httpx2.MockTransport(handler)) as client:
            assert (await client.post(URL, json={})).status_code == 200

    assert answers == []
    assert pacing.interruptions_since((None, 0)) == []


async def test_each_audit_counts_only_its_own_interruptions_on_a_shared_pacer(use_pacer) -> None:
    pacer = use_pacer(ThrottlePacer())
    pacer.note_interrupted(503)
    mark = pacing.throttle_mark()
    pacer.note_interrupted(429)

    assert pacing.interruptions_since(mark) == [429]


async def test_a_pacer_started_after_the_mark_counts_from_its_start(use_pacer) -> None:
    mark = pacing.throttle_mark()
    pacer = use_pacer(ThrottlePacer())
    pacer.note_interrupted(429)

    assert pacing.interruptions_since(mark) == [429]
