"""Wait out a server's rate limit and retry, within one budget per audit.

When a server answers 429 (or 408/503 with a wait it names), every request of the audit waits behind one shared
pause, so a reset is not spent on a burst. The total time paused is capped; past the cap a throttled answer reaches
the caller unchanged, and the probes and listings report it as throttled.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from contextvars import ContextVar
from email.utils import parsedate_to_datetime
import logging
import re
import time
from typing import TYPE_CHECKING

from .throttling import THROTTLED_STATUSES

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Awaitable, Callable

    import httpx2

logger = logging.getLogger(__name__)

DEFAULT_MAX_WAIT_S = 150.0
"""Enough for a server allowing 30 requests a minute to answer a whole audit."""

MAX_ATTEMPTS = 10
"""Sends of one request, the first included, before its throttled answer is returned."""

_UNHINTED_429_WAIT_S = 2.0
"""First wait on a 429 that names no wait; it doubles on each retry of the same request."""

_EPOCH_THRESHOLD = 1_000_000_000
"""A reset value above this is a Unix time, not a number of seconds."""

_RESET_PARAM = re.compile(r"(?:^|[;,\s])(?:reset|t)\s*=\s*(\d+)")


def _seconds(value: str, now_wall: float) -> float | None:
    """Read a wait from a ``Retry-After`` or reset value: delta seconds, a Unix time, or an HTTP date."""
    value = value.strip()
    if value.isdigit():
        number = int(value)
        return max(0.0, number - now_wall) if number > _EPOCH_THRESHOLD else float(number)
    try:
        return max(0.0, parsedate_to_datetime(value).timestamp() - now_wall)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def wait_hint(response: httpx2.Response, now_wall: float) -> float | None:
    """Return how long the server asks a client to wait, in seconds, or None when it names no wait.

    Reads ``Retry-After`` (RFC 9110 §10.2.3), then ``RateLimit-Reset`` / ``X-RateLimit-Reset`` (delta seconds or a
    Unix time, both in use), then the ``reset``/``t`` parameter of a structured ``RateLimit`` header.
    """
    headers = response.headers
    for name in ("retry-after", "ratelimit-reset", "x-ratelimit-reset"):
        if (value := headers.get(name)) is not None and (seconds := _seconds(value, now_wall)) is not None:
            return seconds
    if (structured := headers.get("ratelimit")) is not None and (match := _RESET_PARAM.search(structured)):
        return float(match.group(1))
    return None


class ThrottlePacer:
    """One audit's shared pause and wait budget."""

    def __init__(
        self,
        max_wait_s: float = DEFAULT_MAX_WAIT_S,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> None:
        super().__init__()
        self.max_wait_s = max_wait_s
        self.waited_s = 0.0
        self._clock = clock
        self._wall_clock = wall_clock
        self._sleep = sleep
        self._paused_until = 0.0
        self._exhausted = max_wait_s <= 0

    async def wait_turn(self) -> None:
        """Wait out the shared pause, if one is running, moving this request's deadlines back by the wait."""
        remaining = self._paused_until - self._clock()
        if remaining > 0:
            for deadline in _deadlines.get():
                when = deadline.when()
                if when is not None:
                    deadline.reschedule(when + remaining)
            await self._sleep(remaining)

    def schedule(self, response: httpx2.Response, attempt: int) -> bool:
        """Pause for a throttled *response* and say whether to retry, or False to hand it back to the caller."""
        if self._exhausted or response.status_code not in THROTTLED_STATUSES or attempt >= MAX_ATTEMPTS:
            return False
        wait = wait_hint(response, self._wall_clock())
        if wait is None:
            if response.status_code != 429:
                return False
            wait = _UNHINTED_429_WAIT_S * 2 ** (attempt - 1)
        now = self._clock()
        until = now + wait
        extension = until - max(self._paused_until, now)
        if extension > 0:
            if self.waited_s + extension > self.max_wait_s:
                self._exhausted = True
                logger.warning(
                    "The server is throttling (HTTP %d) and the %.0fs wait budget is spent; reporting what stayed "
                    "throttled",
                    response.status_code,
                    self.max_wait_s,
                )
                return False
            if self.waited_s == 0:
                logger.info(
                    "The server is throttling (HTTP %d); waiting %.0fs before retrying", response.status_code, wait
                )
            self.waited_s += extension
            self._paused_until = until
        return True


_deadlines: ContextVar[tuple[asyncio.Timeout, ...]] = ContextVar("_deadlines", default=())
"""The ``paced_timeout`` deadlines around the code running in this context, outermost first."""

_current_pacer: ContextVar[ThrottlePacer | None] = ContextVar("_current_pacer", default=None)


@asynccontextmanager
async def paced_timeout(seconds: float | None) -> AsyncGenerator[asyncio.Timeout]:
    """Bound the block like ``asyncio.timeout``, not counting the time it waits out a server's rate limit."""
    async with asyncio.timeout(seconds) as deadline:
        token = _deadlines.set((*_deadlines.get(), deadline))
        try:
            yield deadline
        finally:
            _deadlines.reset(token)


def paced_wait_budget() -> float:
    """Return the most time pacing can add to a request in this context: 0 when pacing is off."""
    pacer = _current_pacer.get()
    return pacer.max_wait_s if pacer is not None else 0.0


def start_throttle_pacing(max_wait_s: float = DEFAULT_MAX_WAIT_S) -> ThrottlePacer:
    """Pace every later request of the current task, and of the tasks it starts, through one new pacer."""
    pacer = ThrottlePacer(max_wait_s)
    _current_pacer.set(pacer)
    return pacer


async def paced_send(
    send: Callable[[], Awaitable[httpx2.Response]],
    close: Callable[[httpx2.Response], Awaitable[None]],
) -> httpx2.Response:
    """Send a request through the current pacer, retrying a throttled answer while the budget lasts."""
    pacer = _current_pacer.get()
    if pacer is None:
        return await send()
    attempt = 1
    while True:
        await pacer.wait_turn()
        response = await send()
        if not pacer.schedule(response, attempt):
            return response
        await close(response)
        attempt += 1
