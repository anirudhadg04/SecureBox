"""SecureBox ASGI gateway.

    python -m uvicorn main:app --reload --host 127.0.0.1 --port 8081

uvicorn serves the built React app (dist/) and forwards /api/* to the existing
Node/Express backend, which this module starts as a child process on a private
loopback port and stops again on shutdown. The backend code, database and tests
are unchanged; the gateway is the only thing that faces the network.

Environment (all optional; .env is loaded too):
  SECUREBOX_BACKEND_PORT   loopback port for the Node backend (default: a free port)
  SECUREBOX_BACKEND_URL    use an already-running backend instead of starting one
  SECUREBOX_BUILD          "auto" (default: build dist/ if missing), "always", "never"
  SECUREBOX_NODE_WATCH     "1" to restart the backend on server/*.ts changes
                           (default: on unless NODE_ENV=production)
  NODE_ENV                 "production" adds HSTS to static responses
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from typing import AsyncIterator

import httpx
from dotenv import load_dotenv
from starlette.applications import Starlette
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Receive, Scope, Send

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"

load_dotenv(ROOT / ".env")

IS_PRODUCTION = os.environ.get("NODE_ENV") == "production"

# Content-Security-Policy for everything the gateway serves. Keep in sync with server/index.ts.
# 'wasm-unsafe-eval' lets hash-wasm compile the password KDF; data:/blob: cover the inline favicon
# and client-side download URLs. No inline or eval'd script is allowed.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)

# Headers that describe a single connection and must not be forwarded (RFC 9110 §7.6.1).
HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}
# Client-supplied forwarding headers are dropped and rebuilt from what uvicorn verified.
FORWARDING = {"forwarded", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip"}


def log(msg: str) -> None:
    print(f"[SecureBox gateway] {msg}", flush=True)


# --------------------------------------------------------------------------- build


def npm() -> str:
    exe = shutil.which("npm.cmd" if os.name == "nt" else "npm") or shutil.which("npm")
    if not exe:
        raise RuntimeError("npm not found on PATH; install Node.js 22+ to build the frontend.")
    return exe


def ensure_frontend_built() -> None:
    mode = os.environ.get("SECUREBOX_BUILD", "auto").lower()
    built = (DIST / "index.html").is_file()
    if mode == "never" or (mode == "auto" and built):
        if not built:
            log("dist/ is missing and SECUREBOX_BUILD=never; only /api will work.")
        return
    log("Building frontend (npm run build)…")
    subprocess.run([npm(), "run", "build"], cwd=ROOT, check=True)


# --------------------------------------------------------------------------- backend


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _linux_child_setup() -> None:
    """Runs in the child: own process group, and SIGTERM if the gateway dies (e.g. reload, OOM-kill)."""
    os.setsid()
    if sys.platform.startswith("linux"):
        import ctypes

        with contextlib.suppress(Exception):
            ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, 15)  # PR_SET_PDEATHSIG, SIGTERM


def _windows_kill_with_parent(proc: subprocess.Popen[bytes]) -> None:
    """Put the child in a Job Object that is killed when this process exits, however it exits."""
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BASIC(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD),
        ]

    class EXTENDED(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BASIC), ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    info = EXTENDED()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    ok = job and k32.SetInformationJobObject(wintypes.HANDLE(job), 9, ctypes.byref(info), ctypes.sizeof(info))
    ok = ok and k32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(int(proc._handle)))  # type: ignore[attr-defined]
    if not ok:
        log("Warning: could not tie the backend's lifetime to the gateway (Job Object failed).")
    # Deliberately keep the handle open for our lifetime; the OS closes it (and kills the job) when we exit.
    _windows_kill_with_parent.job = job  # type: ignore[attr-defined]


class Backend:
    """Owns the Node/Express child process."""

    def __init__(self) -> None:
        self.proc: subprocess.Popen[bytes] | None = None
        self.url = os.environ.get("SECUREBOX_BACKEND_URL", "").rstrip("/")

    def start(self) -> None:
        if self.url:
            log(f"Using external backend at {self.url}")
            return
        node = shutil.which("node")
        tsx_cli = ROOT / "node_modules" / "tsx" / "dist" / "cli.mjs"
        if not node:
            raise RuntimeError("node not found on PATH; install Node.js 22+.")
        if not tsx_cli.is_file():
            raise RuntimeError("node_modules is missing; run `npm install` first.")

        port = int(os.environ.get("SECUREBOX_BACKEND_PORT") or free_port())
        watch = os.environ.get("SECUREBOX_NODE_WATCH", "0" if IS_PRODUCTION else "1") == "1"
        cmd = [node, str(tsx_cli)] + (["watch", "--clear-screen=false"] if watch else []) + ["server/index.ts"]

        env = os.environ.copy()
        env.update(
            HOST="127.0.0.1",  # never exposed directly; only the gateway talks to it
            PORT=str(port),
            # The gateway is exactly one trusted hop and rewrites X-Forwarded-* itself.
            TRUST_PROXY="1",
        )
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["preexec_fn"] = _linux_child_setup
        self.proc = subprocess.Popen(cmd, cwd=ROOT, env=env, **kwargs)
        if os.name == "nt":
            _windows_kill_with_parent(self.proc)
        self.url = f"http://127.0.0.1:{port}"
        log(f"Started Node backend (pid {self.proc.pid}) on {self.url}{' [watch]' if watch else ''}")

    async def wait_ready(self, client: httpx.AsyncClient, timeout: float = 60.0) -> None:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            if self.proc and self.proc.poll() is not None:
                raise RuntimeError(f"Node backend exited with code {self.proc.returncode} during startup.")
            with contextlib.suppress(httpx.HTTPError):
                if (await client.get(f"{self.url}/api/health", timeout=2)).status_code == 200:
                    log("Backend is healthy.")
                    return
            if asyncio.get_running_loop().time() > deadline:
                raise RuntimeError("Node backend did not become healthy in time.")
            await asyncio.sleep(0.25)

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        if not proc or proc.poll() is not None:
            return
        log("Stopping Node backend…")
        try:
            if os.name == "nt":
                # Kill the whole tree (tsx watch spawns a grandchild node process).
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
            else:
                # SIGTERM to tsx only; it relays to the server, which closes the DB cleanly.
                # (Signalling the whole group would deliver it twice.)
                proc.terminate()
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001 - last resort on shutdown
            with contextlib.suppress(Exception):
                if os.name != "nt":
                    os.killpg(proc.pid, 9)
                proc.kill()


backend = Backend()


# --------------------------------------------------------------------------- proxy


async def proxy(request: Request) -> Response:
    client: httpx.AsyncClient = request.app.state.http
    url = httpx.URL(backend.url + request.url.path, query=request.url.query.encode())

    headers = [
        (k, v)
        for k, v in request.headers.items()
        if k.lower() not in HOP_BY_HOP and k.lower() not in FORWARDING
    ]
    # uvicorn (with --proxy-headers) has already resolved the real client/scheme.
    client_ip = request.client.host if request.client else "unknown"
    headers += [
        ("x-forwarded-for", client_ip),
        ("x-forwarded-proto", request.url.scheme),
        ("x-forwarded-host", request.headers.get("host", "")),
    ]

    upstream_req = client.build_request(request.method, url, headers=headers, content=request.stream())
    try:
        upstream = await client.send(upstream_req, stream=True)
    except httpx.HTTPError:
        return JSONResponse({"error": "Backend unavailable. Please try again shortly."}, status_code=502)

    response = StreamingResponse(
        upstream.aiter_raw(), status_code=upstream.status_code, background=BackgroundTask(upstream.aclose)
    )
    # Copy raw headers so repeated ones (Set-Cookie) survive.
    response.raw_headers = [
        (k, v) for k, v in upstream.headers.raw if k.decode("latin-1").lower() not in HOP_BY_HOP
    ]
    return response


# --------------------------------------------------------------------------- static


class SPAStaticFiles(StaticFiles):
    """Serves dist/ and falls back to index.html for client-side routes."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            response = await super().get_response(path, scope)
        except HTTPException as exc:
            if exc.status_code != 404:
                raise
            response = await super().get_response("index.html", scope)
        if path.startswith("assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"  # hashed filenames
        elif response.media_type == "text/html":
            response.headers["Cache-Control"] = "no-cache"
        return response


class SecurityHeaders:
    """Same baseline headers the Express server sets, applied to everything the gateway serves."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: dict) -> None:
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message.get("headers", [])}
                extra = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"content-security-policy", CONTENT_SECURITY_POLICY.encode("latin-1")),
                ]
                if IS_PRODUCTION:
                    extra.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                message["headers"] = list(message.get("headers", [])) + [h for h in extra if h[0] not in present]
            await send(message)

        await self.app(scope, receive, send_with_headers)


# --------------------------------------------------------------------------- app


@contextlib.asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[None]:
    await asyncio.to_thread(ensure_frontend_built)
    backend.start()
    app.state.http = httpx.AsyncClient(timeout=httpx.Timeout(120.0, connect=5.0), follow_redirects=False)
    try:
        await backend.wait_ready(app.state.http)
        if (DIST / "index.html").is_file():
            app.router.routes.append(Mount("/", app=SPAStaticFiles(directory=DIST, html=True), name="spa"))
        yield
    finally:
        await app.state.http.aclose()
        backend.stop()


METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]

app = Starlette(
    routes=[
        Route("/api/{path:path}", proxy, methods=METHODS),
        Route("/api", proxy, methods=METHODS),
    ],
    middleware=[Middleware(SecurityHeaders)],
    lifespan=lifespan,
)


if __name__ == "__main__":  # convenience: `python main.py`
    import uvicorn

    uvicorn.run("main:app", host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8081")))
    sys.exit(0)
