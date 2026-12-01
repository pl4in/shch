"""SHCH demo app: two endpoints, plus a SIGUSR1 switch that fails /healthz (FR-37)."""

import asyncio
import os
import signal
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response

VERSION = os.environ.get("APP_VERSION", "dev")
COMMIT = os.environ.get("APP_COMMIT", "unknown")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.started = time.monotonic()
    app.state.degraded = False

    def degrade() -> None:
        app.state.degraded = True

    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGUSR1, degrade)
    try:
        yield
    finally:
        loop.remove_signal_handler(signal.SIGUSR1)


# Docs are off and slashes are not redirected so every other path is a plain 404.
app = FastAPI(
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    redirect_slashes=False,
)


@app.get("/healthz")
async def healthz(response: Response) -> dict[str, str | int]:
    if os.environ.get("AC6_BREAK_HEALTH"):
        raise RuntimeError("deliberate failure for AC-6")
    if app.state.degraded:
        response.status_code = 503
        return {"status": "degraded"}
    return {
        "status": "ok",
        "version": VERSION,
        "uptimeSec": int(time.monotonic() - app.state.started),
    }


@app.get("/version")
async def version() -> dict[str, str]:
    return {"version": VERSION, "commit": COMMIT}
