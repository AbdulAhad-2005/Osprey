"""Exercise terminal completion through Textual's real key handling."""

from __future__ import annotations

import asyncio

import pytest
from textual.widgets import Input

from cli.tui.app import OspreyShell


class OfflineShell(OspreyShell):
    def _setup(self) -> None:
        self._runtime = object()


@pytest.mark.parametrize(
    ("typed", "keys", "prompt", "queued"),
    [
        ("/he", ["enter"], "/health ", []),
        ("/he", ["down", "enter"], "/help ", []),
        ("/he", ["down", "tab"], "/help ", []),
        ("/he", ["down", "enter", "enter"], "", ["/help"]),
        ("/model", ["enter"], "", ["/model"]),
        ("/model", ["down", "enter"], "/models ", []),
        ("/health", ["escape", "enter"], "", ["/health"]),
        ("/models local", ["enter"], "", ["/models local"]),
    ],
)
def test_completion_requires_explicit_submission(typed, keys, prompt, queued):
    async def run() -> None:
        app = OfflineShell()
        async with app.run_test(size=(110, 35)) as pilot:
            assert app.get_css_variables()["primary"].lower() == "#4b8cff"
            await pilot.press(*typed)
            for key in keys:
                await pilot.press(key)
            assert app.query_one("#prompt", Input).value == prompt
            assert [app._jobs.get_nowait() for _ in range(app._jobs.qsize())] == queued

    asyncio.run(run())
