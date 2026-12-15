"""The suite freezes the wall clock. Playwright's own timeouts must still run."""

import asyncio
import time


def test_the_asyncio_clock_runs_while_the_wall_clock_is_frozen() -> None:
    loop = asyncio.new_event_loop()
    try:
        wall, before = time.time(), loop.time()
        time.sleep(0.01)
        assert time.time() == wall
        assert loop.time() > before
    finally:
        loop.close()
