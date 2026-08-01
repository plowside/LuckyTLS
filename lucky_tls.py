import os
import sys
import asyncio
import logging
import time
import random
import argparse
from typing import Optional, Dict, List, Any, Set
from dataclasses import dataclass
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from curl_cffi.requests import AsyncSession
from curl_cffi import CurlOpt


# =========================================================
class WinErrorFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage().lower()
        if "10022" in msg or "wsaeinval" in msg or "недопустимый аргумент" in msg:
            return False
        if record.exc_info:
            exc_text = str(record.exc_info[1]).lower()
            if "10022" in exc_text or "wsaeinval" in exc_text or "недопустимый аргумент" in exc_text:
                return False
        return True

uvicorn_logger = logging.getLogger("uvicorn")
uvicorn_error_logger = logging.getLogger("uvicorn.error")
win_filter = WinErrorFilter()
uvicorn_logger.addFilter(win_filter)
uvicorn_error_logger.addFilter(win_filter)


# =========================================================
def parse_cli_args():
    parser = argparse.ArgumentParser(description="LuckyTLS Proxy")
    parser.add_argument("--port", type=int, default=6969, help="Proxy port")
    parser.add_argument("--workers", type=int, default=4, help="Number of worker processes")
    parser.add_argument("--recycle-after", type=int, default=0, help="Reset TLS session every N reqs")
    args, _ = parser.parse_known_args()
    return args

CLI_ARGS = parse_cli_args()


# =========================================================
ALL_PROFILES = [
    "chrome131",
    "chrome131_android",
    "chrome133a",
    "chrome136",
    "firefox133",
    "firefox135",
    "safari18_0",
    "safari18_0_ios",
    "tor145",
    "okhttp_custom",
]

PROFILE_GROUPS: Dict[str, List[str]] = {
    "chrome": ["chrome131", "chrome131_android", "chrome133a", "chrome136"],
    "firefox": ["firefox133", "firefox135"],
    "safari": ["safari18_0", "safari18_0_ios"],
    "ios": ["safari18_0_ios"],
    "android": ["chrome131_android", "okhttp_custom"],
    "tor": ["tor145"],
    "custom": ["okhttp_custom"],
    "okhttp": ["okhttp_custom"],
}

OKHTTP_JA3 = ",".join([
    "771",
    "4865-4866-4867-49195-49196-52393-49199-49200-52392-49171-49172-156-157-47-53",
    "0-23-65281-10-11-35-16-5-13-51-45-43-21",
    "29-23-24",
    "0",
])
OKHTTP_AKAMAI = "4:16777216|16711681|0|m,p,a,s"
OKHTTP_EXTRA_FP = {
    "tls_signature_algorithms": [
        "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pkcs1_sha256",
        "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha384", "rsa_pkcs1_sha384",
        "rsa_pss_rsae_sha512", "rsa_pkcs1_sha512", "rsa_pkcs1_sha1",
    ]
}

SESSION_POOL_SIZE = 8
CONNECT_TIMEOUT_MS = 10_000
REQUEST_TIMEOUT_MS = 30_000
DNS_CACHE_TIMEOUT = 600
MAX_CONN_CACHE = 1000
MAX_BODY_SIZE = 10 * 1024 * 1024
BLOCK_STATUS_CODES = {403, 429, 503, 406}
MIN_REQUESTS_FOR_SWITCH = 10

STRIP_REQ_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection", "keep-alive",
    "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade",
    "x-url", "x-proxy", "x-tls", "x-impersonate", "x-identifier", "x-redirect", "x-shuffle-headers"
}

STRIP_RESP_HEADERS = {
    "content-encoding", "content-length", "transfer-encoding", "connection",
    "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade",
}


def resolve_allowed_profiles(identifier_str: Optional[str]) -> List[str]:
    if not identifier_str:
        return ALL_PROFILES

    tokens = [t.strip().lower() for t in identifier_str.split(",") if t.strip()]
    selected: Set[str] = set()

    for token in tokens:
        if token in PROFILE_GROUPS:
            selected.update(PROFILE_GROUPS[token])
        elif token in ALL_PROFILES:
            selected.add(token)

    return list(selected) if selected else ALL_PROFILES


# =========================================================
def parse_proxy(proxy_str: str) -> Optional[str]:
    if not proxy_str:
        return None
    proxy_str = proxy_str.strip()
    if proxy_str.startswith(("http://", "https://", "socks4://", "socks4a://", "socks5://", "socks5h://")):
        return proxy_str
    parts = proxy_str.split(":")
    if len(parts) == 4:
        host, port, user, password = parts
        return f"http://{user}:{password}@{host}:{port}"
    return f"http://{proxy_str}"


# =========================================================
@dataclass
class ProfileStats:
    requests: int = 0
    blocks: int = 0
    errors: int = 0
    successes: int = 0
    last_used: float = 0.0
    avg_latency_ms: float = 0.0

    @property
    def fail_rate(self) -> float:
        if self.requests == 0:
            return 0.0
        return (self.blocks + self.errors) / self.requests

    @property
    def score(self) -> float:
        if self.requests == 0:
            return 0.5
        latency_penalty = min(self.avg_latency_ms / 2000.0, 1.0)
        return (1.0 - self.fail_rate) * 0.7 + (1.0 - latency_penalty) * 0.3


class StatsCollector:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._stats: Dict[str, ProfileStats] = {p: ProfileStats() for p in ALL_PROFILES}
        self._current_profile: str = ALL_PROFILES[0]
        self._history: List[Dict[str, Any]] = []

    async def record(self, profile: str, status_code: int, latency_ms: float, error: bool = False):
        async with self._lock:
            s = self._stats.setdefault(profile, ProfileStats())
            s.requests += 1
            s.last_used = time.time()

            if error:
                s.errors += 1
            elif status_code in BLOCK_STATUS_CODES:
                s.blocks += 1
            elif 200 <= status_code < 400:
                s.successes += 1

            if s.avg_latency_ms == 0:
                s.avg_latency_ms = latency_ms
            else:
                s.avg_latency_ms = s.avg_latency_ms * 0.7 + latency_ms * 0.3

            if profile == self._current_profile and s.requests >= MIN_REQUESTS_FOR_SWITCH:
                await self._auto_switch()

            self._history.append({
                "ts": time.time(),
                "profile": profile,
                "status": status_code,
                "latency_ms": round(latency_ms, 2),
                "error": error,
            })
            if len(self._history) > 1000:
                self._history.pop(0)

    async def _auto_switch(self):
        best_profile = self._current_profile
        best_score = self._stats[self._current_profile].score

        for prof, stat in self._stats.items():
            if stat.score > best_score:
                best_score = stat.score
                best_profile = prof

        if best_profile != self._current_profile:
            old = self._current_profile
            self._current_profile = best_profile
            print(f"[PID {os.getpid()} AUTO-SWITCH] {old} -> {best_profile} (score={best_score:.2f})")

    def get_best_profile(self, allowed_profiles: Optional[List[str]] = None) -> str:
        candidates = allowed_profiles if allowed_profiles else ALL_PROFILES
        if not candidates:
            candidates = ALL_PROFILES

        if random.random() < 0.05:
            return random.choice(candidates)

        best_p = candidates[0]
        best_s = -1.0
        for p in candidates:
            stat = self._stats.get(p)
            score = stat.score if stat else 0.5
            if score > best_s:
                best_s = score
                best_p = p

        return best_p

    def get_stats(self) -> Dict[str, Any]:
        return {
            "current_profile": self._current_profile,
            "profiles": {
                k: {
                    "requests": v.requests,
                    "blocks": v.blocks,
                    "errors": v.errors,
                    "successes": v.successes,
                    "fail_rate": round(v.fail_rate, 3),
                    "score": round(v.score, 3),
                    "avg_latency_ms": round(v.avg_latency_ms, 2),
                }
                for k, v in self._stats.items()
            },
            "history_tail": self._history[-20:],
        }


# =========================================================
class ProfileSessionPool:
    def __init__(self, profile: str, size: int, recycle_after: int = 0):
        self.profile = profile
        self._pool: asyncio.Queue[AsyncSession] = asyncio.Queue(maxsize=size)
        self._size = size
        self._closed = False
        self.recycle_after = recycle_after

        for _ in range(size):
            self._pool.put_nowait(self._create_session())

    def _create_session(self) -> AsyncSession:
        curl_options = {
            CurlOpt.MAXCONNECTS: MAX_CONN_CACHE,
            CurlOpt.CONNECTTIMEOUT_MS: CONNECT_TIMEOUT_MS,
            CurlOpt.TIMEOUT_MS: REQUEST_TIMEOUT_MS,
            CurlOpt.TCP_KEEPALIVE: 1,
            CurlOpt.TCP_KEEPIDLE: 120,
            CurlOpt.TCP_KEEPINTVL: 60,
            CurlOpt.DNS_CACHE_TIMEOUT: DNS_CACHE_TIMEOUT,
            CurlOpt.NOSIGNAL: 1,
            CurlOpt.SSL_SESSIONID_CACHE: 1,
        }

        if self.profile == "okhttp_custom":
            session = AsyncSession(
                ja3=OKHTTP_JA3,
                akamai=OKHTTP_AKAMAI,
                extra_fp=OKHTTP_EXTRA_FP,
                curl_options=curl_options,
            )
        else:
            session = AsyncSession(
                impersonate=self.profile,
                curl_options=curl_options,
            )

        session._req_count = 0
        return session

    async def acquire(self) -> AsyncSession:
        if self._closed:
            raise RuntimeError(f"Pool {self.profile} is closed")
        return await self._pool.get()

    async def release(self, session: AsyncSession):
        if self._closed:
            await session.aclose()
            return

        if hasattr(session, "cookies") and session.cookies:
            session.cookies.clear()

        session._req_count += 1

        if self.recycle_after > 0 and session._req_count >= self.recycle_after:
            try:
                await session.aclose()
            except Exception:
                pass
            new_session = self._create_session()
            await self._pool.put(new_session)
        else:
            await self._pool.put(session)

    async def close(self):
        self._closed = True
        for _ in range(self._size):
            try:
                s = self._pool.get_nowait()
                await s.aclose()
            except asyncio.QueueEmpty:
                break


class MultiProfilePool:
    def __init__(self, profiles: List[str], pool_size: int, recycle_after: int = 0):
        self.pools: Dict[str, ProfileSessionPool] = {}
        for p in profiles:
            self.pools[p] = ProfileSessionPool(p, pool_size, recycle_after)

    async def acquire(self, profile: str) -> AsyncSession:
        pool = self.pools.get(profile)
        if not pool:
            raise ValueError(f"Unknown profile: {profile}")
        return await pool.acquire()

    async def release(self, profile: str, session: AsyncSession):
        await self.pools[profile].release(session)

    async def close(self):
        await asyncio.gather(*(p.close() for p in self.pools.values()))


# =========================================================
_multi_pool: Optional[MultiProfilePool] = None
_stats: Optional[StatsCollector] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _multi_pool, _stats
    recycle = CLI_ARGS.recycle_after
    _multi_pool = MultiProfilePool(ALL_PROFILES, SESSION_POOL_SIZE, recycle_after=recycle)
    _stats = StatsCollector()
    yield
    await _multi_pool.close()


app = FastAPI(lifespan=lifespan)


# =========================================================
@app.api_route("/", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def handle_proxy(request: Request):
    if _multi_pool is None or _stats is None:
        return JSONResponse({"status": "ERROR|Z|Not initialized"}, status_code=503)

    url = request.headers.get("x-url")
    proxy_raw = request.headers.get("x-proxy")

    identifier_raw = request.headers.get("x-identifier") or request.headers.get("x-impersonate")

    autoredirect_raw = request.headers.get("x-redirect", "false").strip().lower()
    allow_redirects = autoredirect_raw in ("true", "1", "yes", "t")
    shuffle_raw = request.headers.get("x-shuffle-headers", "false").strip().lower()

    if not url:
        return JSONResponse({"status": "ERROR|Z|Missing x-url header"}, status_code=400)

    allowed_profiles = resolve_allowed_profiles(identifier_raw)
    profile = _stats.get_best_profile(allowed_profiles)

    headers: Dict[str, str] = {}
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in STRIP_REQ_HEADERS:
            continue
        headers[k] = v

    if shuffle_raw in ("true", "1", "yes", "t"):
        keys = list(headers.keys())
        random.shuffle(keys)
        headers = {k: headers[k] for k in keys}

    body = await request.body()
    if len(body) > MAX_BODY_SIZE:
        return JSONResponse({"status": "ERROR|Z|Body too large"}, status_code=413)

    proxies = None
    if proxy_raw:
        formatted = parse_proxy(proxy_raw)
        if formatted:
            proxies = {"http": formatted, "https": formatted}

    session = await _multi_pool.acquire(profile)
    start = time.perf_counter()
    status_code = 0

    try:
        resp = await session.request(
            method=request.method,
            url=url,
            headers=headers,
            data=body if body else None,
            proxies=proxies,
            allow_redirects=allow_redirects,
        )
        status_code = resp.status_code
    except Exception as e:
        err_msg = str(e) if str(e) else type(e).__name__
        latency_ms = (time.perf_counter() - start) * 1000
        await _stats.record(profile, 0, latency_ms, error=True)
        return JSONResponse({"status": f"ERROR|Z|{err_msg}"}, status_code=502)
    finally:
        await _multi_pool.release(profile, session)

    latency_ms = (time.perf_counter() - start) * 1000
    await _stats.record(profile, status_code, latency_ms, error=False)

    resp_headers: Dict[str, str] = {}
    for k, v in resp.headers.items():
        if k.lower() in STRIP_RESP_HEADERS:
            continue
        resp_headers[k] = v

    resp_headers["x-response-url"] = str(resp.url)
    resp_headers["x-status"] = str(status_code)
    resp_headers["x-impersonate-used"] = profile

    return Response(
        content=resp.content,
        status_code=status_code,
        headers=resp_headers,
        media_type=None,
    )


# =========================================================
@app.get("/stats")
async def get_stats():
    if _stats is None:
        return JSONResponse({"status": "ERROR|Z|Not initialized"}, status_code=503)
    return JSONResponse(_stats.get_stats())


@app.get("/stats/text")
async def get_stats_text():
    if _stats is None:
        return PlainTextResponse("Not initialized", status_code=503)

    s = _stats.get_stats()
    lines = [
        f"Current profile: {s['current_profile']}",
        f"{'Profile':<20} {'Req':>6} {'Succ':>6} {'Block':>6} {'Err':>6} {'Fail%':>7} {'Score':>6} {'AvgMs':>7}",
        "-" * 80,
    ]
    for prof, st in s["profiles"].items():
        marker = " <<<" if prof == s["current_profile"] else ""
        lines.append(
            f"{prof:<20} {st['requests']:>6} {st['successes']:>6} {st['blocks']:>6} "
            f"{st['errors']:>6} {st['fail_rate']:>7.2%} {st['score']:>6.2f} {st['avg_latency_ms']:>7.1f}{marker}"
        )
    return PlainTextResponse("\n".join(lines))


@app.get("/profiles")
async def list_profiles():
    return JSONResponse({
        "all_profiles": ALL_PROFILES,
        "groups": PROFILE_GROUPS,
    })


# =========================================================
def print_banner(args):
    CYAN = "\033[96m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    WHITE = "\033[97m"
    RESET = "\033[0m"
    BOLD = "\033[1m"

    banner = rf"""
{CYAN}    __               __        ________   _____
   / /   __  _______/ /____  _/_  __/ /  / ___/
  / /   / / / / ___/ //_/ / / // / / /   \__ \ 
 / /___/ /_/ / /__/ ,< / /_/ // / / /______/ / 
/_____/\__,_/\___/_/|_|\__, //_/ /_____/____/  
                      /____/                   {RESET}{BOLD}v2.0.0{RESET}

{GREEN}[+]{RESET} Make requests using GET, POST, PUT, DELETE, etc.
{GREEN}[+]{RESET} Include the following headers with your requests:

{YELLOW}-- [required]{RESET}
x-url: https://example.com/api

{YELLOW}-- [optional]{RESET}
x-proxy: http://user:pass@ip:port
x-identifier: chrome | firefox | safari | ios | android | tor | custom
              OR specific profiles: chrome131, firefox135, okhttp_custom
              OR combination: chrome, ios, tor145
x-redirect: true | {WHITE}false{RESET}
x-shuffle-headers: true | {WHITE}false{RESET}

Server active on http://127.0.0.1:{args.port} (Workers: {args.workers})"""
    print(banner)


# =========================================================
if __name__ == "__main__":
    if sys.platform == "win32":
        os.system("")

    print_banner(CLI_ARGS)
    uvicorn.run(
        "lucky_tls:app",
        host="127.0.0.1",
        port=CLI_ARGS.port,
        workers=CLI_ARGS.workers,
        access_log=False,
    )