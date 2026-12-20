"""Wait out a server's rate limit and retry, within one budget per audit.

When a server answers 429 (or 408/503 with a wait it names), every request of the audit waits behind one shared
pause, so a reset is not spent on a burst. The total time paused is capped; past the cap a throttled answer reaches
the caller unchanged, and the probes and listings report it as throttled.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
from contextvars import ContextVar
from email.utils import parsedate_to_datetime
import logging
import re
import time
from typing import TYPE_CHECKING, TypeVar

from .throttling import THROTTLED_STATUSES

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Awaitable, Callable, Generator

    import httpx2

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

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
    try:
        if value.isdigit():
            number = int(value)
            return max(0.0, number - now_wall) if number > _EPOCH_THRESHOLD else float(number)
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
        self._deadlines: list[Callable[[float], None]] = []
        self.interruptions: list[int] = []
        """The throttled status of each request cut off while waiting to retry, or retrying, that answer."""

    def note_interrupted(self, status: int) -> None:
        """Count a request cut off after the server answered it with the throttled *status*."""
        self.interruptions.append(status)

    def pause_left(self) -> float:
        """Return the seconds left of the shared pause, 0 when none is running."""
        return max(self._paused_until - self._clock(), 0.0)

    async def wait_turn(self) -> None:
        """Wait until the shared pause is over, however often it is extended meanwhile."""
        while (remaining := self._paused_until - self._clock()) > 0:
            await self._sleep(remaining)

    @contextmanager
    def deadline(self, extend: Callable[[float], None]) -> Generator[None]:
        """Move a deadline back by every pause from now until the block ends, the one already running included."""
        if (running := self._paused_until - self._clock()) > 0:
            extend(running)
        self._deadlines.append(extend)
        try:
            yield
        finally:
            self._deadlines.remove(extend)

    def schedule(self, response: httpx2.Response, attempt: int) -> bool:
        """Pause for a throttled *response* and say whether to retry, or False to hand it back to the caller."""
        if self._exhausted or response.status_code not in THROTTLED_STATUSES:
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
            for extend in list(self._deadlines):
                extend(extension)
        # The last attempt's pause still holds back the requests after it.
        return attempt < MAX_ATTEMPTS


_current_pacer: ContextVar[ThrottlePacer | None] = ContextVar("_current_pacer", default=None)

_interrupted_throttling: ContextVar[list[int] | None] = ContextVar("_interrupted_throttling", default=None)
"""Where a request cut off after a throttled answer records that answer's status; None when nobody watches."""

_RETRY_EXTENSION = "mcpscore.throttle_retry"


@contextmanager
def watch_interrupted_throttling(answers: list[int]) -> Generator[None]:
    """Append to *answers* the throttled status of each request in the block cut off before its retry answered."""
    token = _interrupted_throttling.set(answers)
    try:
        yield
    finally:
        _interrupted_throttling.reset(token)


def mark_retry(request: httpx2.Request) -> None:
    """Mark *request* as sent again after a throttled answer, for hooks that tell a retry from a new call."""
    request.extensions[_RETRY_EXTENSION] = True


@asynccontextmanager
async def paced_timeout(seconds: float | None) -> AsyncGenerator[asyncio.Timeout]:
    """Bound the block like ``asyncio.timeout``, not counting the time the audit waits out a server's rate limit."""
    async with asyncio.timeout(seconds) as timeout:
        pacer = _current_pacer.get()
        if pacer is None:
            yield timeout
            return

        def extend(seconds: float) -> None:
            when = timeout.when()
            if when is not None and not timeout.expired():
                timeout.reschedule(when + seconds)

        with pacer.deadline(extend):
            yield timeout


async def paced_wait_for(call: Awaitable[_T], seconds: float) -> _T:
    """Await *call* within *seconds*, not counting rate-limit pauses; with no time left, close it unawaited."""
    if seconds <= 0:
        if asyncio.iscoroutine(call):
            call.close()
        raise TimeoutError
    async with paced_timeout(seconds):
        return await call


class PacedDeadline:
    """A point in time that moves back by every pause of the audit, for loops that budget several calls."""

    def __init__(self, seconds: float, pacer: ThrottlePacer | None = None) -> None:
        super().__init__()
        self._at = time.monotonic() + seconds
        self._pacer = pacer

    def remaining(self) -> float:
        """Return the seconds of work left, never below 0: a running pause is not counted.

        A pace-aware timeout given this value adds the running pause itself.
        """
        pause = self._pacer.pause_left() if self._pacer is not None else 0.0
        return max(self._at - time.monotonic() - pause, 0.0)

    def extend(self, seconds: float) -> None:
        """Move the deadline back by *seconds*."""
        self._at += seconds


@contextmanager
def paced_deadline(seconds: float) -> Generator[PacedDeadline]:
    """Yield a deadline *seconds* away that the audit's rate-limit pauses move back until the block ends."""
    pacer = _current_pacer.get()
    deadline = PacedDeadline(seconds, pacer)
    if pacer is None:
        yield deadline
        return
    with pacer.deadline(deadline.extend):
        yield deadline


def plus_running_pause(seconds: float) -> float:
    """Return *seconds* plus what is left of the shared pause, for a request about to wait behind it."""
    pacer = _current_pacer.get()
    return seconds + (pacer.pause_left() if pacer is not None else 0.0)


def paced_wait_budget() -> float:
    """Return the most time pacing can add to a request in this context: 0 when pacing is off."""
    pacer = _current_pacer.get()
    return pacer.max_wait_s if pacer is not None else 0.0


ThrottleMark = tuple[ThrottlePacer | None, int]
"""Where an audit started in the current pacer's interruptions."""


def throttle_mark() -> ThrottleMark:
    """Mark the start of an audit, so its interruptions can be told from earlier audits' on a shared pacer."""
    pacer = _current_pacer.get()
    return pacer, len(pacer.interruptions) if pacer is not None else 0


def interruptions_since(mark: ThrottleMark) -> list[int]:
    """Return the statuses of the requests cut off after a throttled answer since *mark*.

    A pacer started after the mark counts from its first interruption.
    """
    pacer = _current_pacer.get()
    if pacer is None:
        return []
    started, offset = mark
    return pacer.interruptions[offset if pacer is started else 0 :]


def start_throttle_pacing(max_wait_s: float = DEFAULT_MAX_WAIT_S) -> ThrottlePacer:
    """Pace every later request of the current task, and of the tasks it starts, through one new pacer."""
    pacer = ThrottlePacer(max_wait_s)
    _current_pacer.set(pacer)
    return pacer


async def paced_send(
    send: Callable[[], Awaitable[httpx2.Response]],
    close: Callable[[httpx2.Response], Awaitable[None]],
    *,
    retry: bool = True,
) -> httpx2.Response:
    """Send a request through the current pacer, retrying a throttled answer while the budget lasts.

    Without *retry* the request still waits out a running pause, but is sent once and its answer returned as is.
    """
    pacer = _current_pacer.get()
    if pacer is None:
        return await send()
    attempt = 1
    throttled: int | None = None
    try:
        while True:
            await pacer.wait_turn()
            response = await send()
            # Scheduled even when not retried, so the shared pause still holds back the requests after it.
            if not pacer.schedule(response, attempt) or not retry:
                return response
            throttled = response.status_code
            await close(response)
            attempt += 1
    except BaseException:
        # Cut off while waiting to retry or retrying: the last answer the server gave was throttled.
        if throttled is not None:
            pacer.note_interrupted(throttled)
            if (answers := _interrupted_throttling.get()) is not None:
                answers.append(throttled)
        raise


def is_retry(request: httpx2.Request) -> bool:
    """Say whether *request* is being sent again after a throttled answer."""
    return bool(request.extensions.get(_RETRY_EXTENSION))
