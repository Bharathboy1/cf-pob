#!/usr/bin/env python3
"""HTTP wrapper around the cf-solve binary.

Endpoints:
  POST /solve              — Run cf-solve, return rich JSON
  POST /session-request    — Follow-up request using stored session
  GET  /response/<id>      — Retrieve stored response body
  GET  /health             — Health check

Listens on 0.0.0.0:9989 by default (POB_PORT env var).
"""

import base64
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BINARY = os.environ.get("POB_BINARY", "/opt/pob/cf-solve")
MACHINE = os.environ.get("POB_MACHINE", "/opt/pob/profile")
DEFAULT_PROXY = os.environ.get("POB_PROXY", "")
COUNTRY = os.environ.get("POB_COUNTRY", "US")
PORT = int(os.environ.get("POB_PORT", 9989))

# Selectable V8 flag sets. Use {"profile": "name"} per request or POB_PROFILE.
PARALLEL = "--parallel-compile-tasks-for-eager-toplevel --parallel-compile-tasks-for-lazy"
PROFILE_FLAGS = {
    "base": "--turbofan",
    "parallel_only": f"--turbofan {PARALLEL}",
    "tuned": "--turbofan --invocation-count-for-maglev=100 --invocation-count-for-turbofan=200 --no-lazy-feedback-allocation --no-single-threaded-gc",
    "tuned_m50": "--turbofan --invocation-count-for-maglev=50 --invocation-count-for-turbofan=100 --no-lazy-feedback-allocation --no-single-threaded-gc",
    "tuned_m200": "--turbofan --invocation-count-for-maglev=200 --invocation-count-for-turbofan=300 --no-lazy-feedback-allocation --no-single-threaded-gc",
    "nomag_tf200": "--turbofan --no-maglev --invocation-count-for-turbofan=200 --no-lazy-feedback-allocation --no-single-threaded-gc",
    "tuned_parallel": f"--turbofan --invocation-count-for-maglev=100 --invocation-count-for-turbofan=200 --no-lazy-feedback-allocation --no-single-threaded-gc --no-lazy {PARALLEL}",
    "tuned_parallel_aggr": f"--turbofan --invocation-count-for-maglev=50 --invocation-count-for-turbofan=100 --no-lazy-feedback-allocation --no-single-threaded-gc {PARALLEL}",
    "tuned_parallel_aggressive": f"--turbofan --invocation-count-for-maglev=10 --invocation-count-for-turbofan=50 --no-lazy-feedback-allocation --no-single-threaded-gc {PARALLEL}",
}
DEFAULT_PROFILE = os.environ.get("POB_PROFILE", "tuned_parallel")

# Selectable allocator LD_PRELOAD libraries. Use {"allocator": "name"} or POB_ALLOCATOR.
ALLOCATOR_PATTERNS = {
    "jemalloc": ["libjemalloc.so.2"],
    "tcmalloc": ["libtcmalloc_minimal.so.4", "libtcmalloc.so.4"],
    "mimalloc": ["libmimalloc.so.2"],
}
DEFAULT_ALLOCATOR = os.environ.get("POB_ALLOCATOR", "tcmalloc")
TIMER_SCALE = os.environ.get("POB_TIMER_SCALE", "1.0")
DEFAULT_MINIFY = os.environ.get("POB_MINIFY", "1")
DEFAULT_COPY_PROP_MODE = os.environ.get("POB_COPY_PROP_MODE", "linear_constants")

# Deobfuscation: external rewrite command applied to challenge scripts.
# Set POB_DEOBF_CMD to the cfsolve binary path to enable; empty disables.
# _run_solve retries without deobf when the deobf attempt fails or produces
# script errors / no token.
DEOBF_CMD = os.environ.get("POB_DEOBF_CMD", "")
DEOBF_ROUNDS = os.environ.get("POB_DEOBF_ROUNDS", "2")
DEOBF_FIRST_TIMEOUT = int(os.environ.get("POB_DEOBF_FIRST_TIMEOUT", "5"))
DEOBF_SKIP = os.environ.get("POB_DEOBF_SKIP", "dead properties,statements,control flow,state machines,int32 helpers,arrow blocks,dispatch,helper objects")
_deobf_counter = 0
_deobf_lock = threading.Lock()


def _resolve_allocator(name):
    if not name or name.lower() in ("none", "off", "glibc", "0"):
        return ""
    if "/" in name:
        return name if os.path.exists(name) else ""
    patterns = ALLOCATOR_PATTERNS.get(name.lower())
    if not patterns:
        return ""
    for pattern in patterns:
        matches = sorted(glob.glob(f"/usr/lib/*/{pattern}") + glob.glob(f"/usr/local/lib/{pattern}"))
        if matches:
            return matches[0]
    return ""

# Auth: comma-separated API keys. Empty = auth disabled.
_raw_api_keys = os.environ.get("API_KEY", "").strip()
API_KEYS: set = {k.strip() for k in _raw_api_keys.split(",") if k.strip()}
_PUBLIC_PATHS = {"/health"}

# --- Session & response storage (in-memory, TTL-based) ---

_sessions = {}       # session_id -> {cookies, headers, user_agent, proxy, host, fingerprint, exit, expires_at}
_responses = {}      # request_id -> {url, status, headers, body, body_encoding, expires_at}
_store_lock = threading.Lock()

SESSION_TTL = 25 * 60     # 25 minutes
RESPONSE_TTL = 24 * 3600  # 24 hours
_next_request_id = 1
_id_lock = threading.Lock()


def _new_request_id():
    global _next_request_id
    with _id_lock:
        rid = _next_request_id
        _next_request_id += 1
    return rid


def _new_session_id():
    return "ss_" + hashlib.sha256(os.urandom(24)).hexdigest()[:24]


def _gc_expired():
    """Remove expired sessions and responses."""
    now = time.time()
    with _store_lock:
        for sid in [k for k, v in _sessions.items() if v["expires_at"] < now]:
            del _sessions[sid]
        for rid in [k for k, v in _responses.items() if v["expires_at"] < now]:
            del _responses[rid]


def _proxy_to_url(proxy):
    """Convert structured proxy object to URL string, or pass through strings."""
    if proxy is None:
        return ""
    if isinstance(proxy, str):
        return proxy
    if isinstance(proxy, dict):
        ptype = proxy.get("type", "http")
        host = proxy.get("host", "")
        port = proxy.get("port", "")
        user = proxy.get("username", "")
        pwd = proxy.get("password", "")
        if not host:
            return ""
        auth = f"{user}:{pwd}@" if user else ""
        return f"{ptype}://{auth}{host}:{port}"
    return ""


def _exec_solve(args, env, timeout):
    """Run cf-solve subprocess, return (data_or_error, elapsed_secs, stderr_lines)."""
    t_spawn = time.monotonic()
    try:
        result = subprocess.run(
            args, capture_output=True, text=True,
            timeout=timeout + 15, env=env,
        )
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "message": f"binary timed out after {timeout + 15}s"}, time.monotonic() - t_spawn, []
    elapsed = time.monotonic() - t_spawn

    stderr_lines = result.stderr.strip().split('\n') if result.stderr else []
    timing_lines = [l for l in stderr_lines if 'summary' in l.lower() or 'ms' in l.lower()]
    for line in timing_lines[:5]:
        print(f"[timing] binary: {line.strip()}", flush=True)
    print(f"[timing] subprocess: spawn→done={elapsed*1000:.0f}ms returncode={result.returncode}", flush=True)

    if result.returncode != 0:
        err = {"error": "solve_failed", "message": result.stderr[:500].strip()}
        raw = result.stdout.strip()
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    serr = parsed.get("script_errors")
                    if isinstance(serr, list):
                        serr = serr[:5]
                    err["_outcome"] = {
                        "cleared": parsed.get("cleared"),
                        "verdict": parsed.get("verdict"),
                        "elapsed_ms": parsed.get("elapsed_ms"),
                        "script_errors": serr,
                        "turnstile_len": len(parsed.get("turnstile") or ""),
                    }
            except (ValueError, TypeError):
                pass
        return err, elapsed, stderr_lines

    raw = result.stdout.strip()
    if not raw:
        return {"error": "solve_failed", "message": "binary returned empty output"}, elapsed, stderr_lines

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        return {"error": "solve_failed", "message": f"invalid JSON: {e}"}, elapsed, stderr_lines

    return data, elapsed, stderr_lines


def _run_solve(params: dict) -> dict:
    """Synchronous cf-solve execution."""
    url = params.get("url", "")
    sitekey = params.get("sitekey")
    timeout = int(params.get("timeout", params.get("timeout_ms", 45000)) if "timeout_ms" in params else params.get("timeout", 45))
    # Handle timeout_ms (milliseconds) from ProofOfBot-compatible clients
    if "timeout_ms" in params and "timeout" not in params:
        timeout = max(5, min(45, int(params["timeout_ms"]) // 1000))
    proxy = _proxy_to_url(params.get("proxy")) or DEFAULT_PROXY
    preclearance = params.get("preclearance", False)
    challenge_mode = params.get("_challenge", False)

    if not url:
        return {"error": "url required"}

    args = [
        BINARY, url,
        "--wait", str(timeout),
        "--machine", MACHINE,
        "--country", COUNTRY,
        "--json",
    ]
    if proxy:
        args.extend(["--proxy", proxy])

    action = params.get("action")
    cdata = params.get("cdata")

    # Turnstile mode: build widget page from sitekey
    if sitekey:
        args.extend(["--sitekey", sitekey])
        args.append("--turnstile")
    if action:
        args.extend(["--action", str(action)])
    if cdata:
        args.extend(["--cdata", str(cdata)])

    # Challenge mode: return clearance headers, not page body
    if preclearance or challenge_mode:
        args.append("--clearance")

    # V8 flags: selectable performance profiles (or explicit override)
    profile = str(params.get("profile") or DEFAULT_PROFILE)
    raw_flags = params.get("v8_flags")
    if isinstance(raw_flags, str) and raw_flags.strip():
        profile = "custom"
        v8_flags = raw_flags.strip()[:2048]
    elif profile == "custom":
        v8_flags = os.environ.get("POB_V8_FLAGS", "")
    else:
        if profile not in PROFILE_FLAGS:
            profile = DEFAULT_PROFILE if DEFAULT_PROFILE in PROFILE_FLAGS else "tuned_parallel"
        v8_flags = PROFILE_FLAGS[profile]
    if v8_flags:
        args.extend(["--v8-flags", v8_flags])

    allocator = str(params.get("allocator") or DEFAULT_ALLOCATOR)
    preload = _resolve_allocator(allocator)
    timer_scale = str(params.get("timer_scale") or TIMER_SCALE)

    env = {**os.environ}
    env["CF_TIMING"] = "1"
    if preload:
        existing = env.get("LD_PRELOAD", "")
        env["LD_PRELOAD"] = f"{preload}:{existing}" if existing else preload
    else:
        env.pop("LD_PRELOAD", None)
    if timer_scale:
        env["CF_TIMER_SCALE"] = timer_scale
    if preclearance:
        env["CF_PRECLEARANCE"] = "1"
        if sitekey:
            env["CF_PRECLEARANCE_SITEKEY"] = str(sitekey)

    # Deobfuscation: set up per-request dump directory and env vars
    deobf_enabled = bool(DEOBF_CMD) and not params.get("no_deobf", False)
    deobf_dir = ""
    if deobf_enabled:
        global _deobf_counter
        with _deobf_lock:
            _deobf_counter += 1
            deobf_dir = f"/tmp/pob-deobf-{_deobf_counter}"
        os.makedirs(deobf_dir, exist_ok=True)
        env["CF_REWRITE_CMD"] = DEOBF_CMD
        env["CF_REWRITE_DUMP"] = deobf_dir
        env["CF_LOG"] = "1"
        env["CFSOLVE_ROUNDS"] = DEOBF_ROUNDS
        env["CFSOLVE_NO_PRINT_EQ"] = "1"
        if params.get("deobf_rounds") is not None:
            try:
                env["CFSOLVE_ROUNDS"] = str(max(1, min(10, int(params["deobf_rounds"]))))
            except (TypeError, ValueError):
                pass
        copy_prop_mode = params.get("copy_prop_mode")
        if copy_prop_mode is None:
            copy_prop_mode = DEFAULT_COPY_PROP_MODE
        copy_prop_mode = str(copy_prop_mode).strip().lower()
        if copy_prop_mode:
            env["CFSOLVE_COPY_PROP_MODE"] = copy_prop_mode[:32]
        else:
            env.pop("CFSOLVE_COPY_PROP_MODE", None)
        if params.get("deobf_only_decode"):
            env["CFSOLVE_ONLY_DECODE"] = "1"
        if params.get("no_hygiene"):
            env["CFSOLVE_NO_HYGIENE"] = "1"
        minify = params.get("minify", DEFAULT_MINIFY)
        if isinstance(minify, str):
            minify = minify.strip().lower() not in ("", "0", "false", "off", "no")
        if minify:
            env["CFSOLVE_MINIFY"] = "1"
        else:
            env.pop("CFSOLVE_MINIFY", None)
        skip = str(params.get("deobf_skip") or DEOBF_SKIP)
        if skip:
            env["CFSOLVE_SKIP_STEPS"] = skip

    t_args = time.monotonic()
    print(f"[timing] cmd: {' '.join(args[:6])}... deobf={'on' if deobf_enabled else 'off'}", flush=True)

    attempts = []

    def summary(strategy, data, elapsed_s, stderr_lines):
        s = {"strategy": strategy, "elapsed_ms": round(elapsed_s * 1000)}
        if isinstance(data, dict):
            if data.get("error"):
                s["error"] = data.get("error")
                s["message"] = str(data.get("message", ""))[:300]
            else:
                token = data.get("turnstile") or ""
                s["cleared"] = bool(data.get("cleared"))
                s["verdict"] = data.get("verdict")
                s["token_len"] = len(token)
                s["elapsed_ms_binary"] = data.get("elapsed_ms")
                serr = data.get("script_errors")
                s["script_errors"] = len(serr) if isinstance(serr, list) else serr
            if isinstance(data.get("_outcome"), dict):
                s["outcome"] = data["_outcome"]
        err_lines = [l.strip()[:300] for l in stderr_lines
                     if "script error" in l.lower() or l.strip().startswith("error ")][:3]
        if err_lines:
            s["stderr_errors"] = err_lines
        return s

    # With deobf, use shorter timeout so retry has headroom
    first_timeout = min(timeout, DEOBF_FIRST_TIMEOUT) if deobf_enabled else timeout
    first_args = list(args)
    wait_idx = first_args.index("--wait") if "--wait" in first_args else -1
    if wait_idx >= 0 and deobf_enabled:
        first_args[wait_idx + 1] = str(first_timeout)
    data, elapsed, stderr_lines = _exec_solve(first_args, env, first_timeout)
    if deobf_enabled:
        attempt = summary("deobf", data, elapsed, stderr_lines)
        try:
            files = []
            for root, _dirs, names in os.walk(deobf_dir):
                for name in sorted(names):
                    path = os.path.join(root, name)
                    files.append([name, os.path.getsize(path)])
            if files:
                attempt["dumps"] = files
            if params.get("debug_dumps") and isinstance(data, dict):
                failed_attempt = bool(data.get("error")) or not (data.get("cleared") or data.get("turnstile"))
                if failed_attempt:
                    contents = {}
                    for root, _dirs, names in os.walk(deobf_dir):
                        for name in sorted(names):
                            if name.endswith(".deobf.js"):
                                continue
                            path = os.path.join(root, name)
                            with open(path, "rb") as handle:
                                contents[name] = base64.b64encode(handle.read()).decode()
                    if contents:
                        attempt["dump_contents"] = contents
        except OSError:
            pass
        attempts.append(attempt)

    # Retry without deobf on failure (timeout, binary failure, script errors, no token)
    if deobf_enabled:
        need_retry = False
        if isinstance(data, dict) and data.get("error"):
            need_retry = True
            print(f"[deobf] binary failed with deobf: {data.get('message','')[:200]}, retrying without", flush=True)
        elif isinstance(data, dict):
            script_errors = data.get("script_errors") or []
            cleared = data.get("cleared", False)
            token = data.get("turnstile") or ""
            if script_errors or (not cleared and not token):
                need_retry = True
                print(f"[deobf] solve failed with deobf (serr={len(script_errors) if isinstance(script_errors, list) else script_errors}), retrying without", flush=True)
        if need_retry:
            env2 = {k: v for k, v in env.items()
                    if not k.startswith("CFSOLVE_") and k not in ("CF_REWRITE_CMD", "CF_REWRITE_DUMP", "CF_LOG")}
            env2["CF_TIMING"] = "1"
            data2, elapsed2, stderr_lines2 = _exec_solve(args, env2, timeout)
            attempts.append(summary("plain", data2, elapsed2, stderr_lines2))
            if isinstance(data2, dict) and not data2.get("error"):
                cleared2 = data2.get("cleared", False)
                token2 = data2.get("turnstile") or ""
                if cleared2 or token2:
                    data, elapsed, stderr_lines = data2, elapsed + elapsed2, stderr_lines2
                    deobf_enabled = False
                    print(f"[deobf] retry without deobf succeeded in {elapsed2*1000:.0f}ms (total {elapsed*1000:.0f}ms)", flush=True)
            else:
                elapsed = elapsed + elapsed2

    # Clean up deobf dump directory
    if deobf_dir:
        shutil.rmtree(deobf_dir, ignore_errors=True)

    if isinstance(data, dict) and data.get("error"):
        if attempts:
            data["_attempts"] = attempts
        return data

    # Enrich with server-side data
    request_id = _new_request_id()
    data["request_id"] = request_id
    data["_elapsed"] = round(elapsed, 3)
    data["_profile"] = profile
    data["_allocator"] = os.path.basename(preload) if preload else "none"
    if attempts:
        data["_attempts"] = attempts
    timings = {}
    js_timings = {}
    for line in stderr_lines:
        line = line.strip()
        m = re.match(r"timing total ([\d.]+) ms, waited ([\d.]+) ms on network or workers, ([\d.]+) ms on timers only, busy ([\d.]+) ms", line)
        if m:
            timings.update({
                "total_ms": round(float(m.group(1)), 1),
                "wait_network_ms": round(float(m.group(2)), 1),
                "wait_timers_ms": round(float(m.group(3)), 1),
                "busy_ms": round(float(m.group(4)), 1),
            })
            continue
        m = re.match(r"timing js\s+([\d.]+) ms realm (\S+) (.+)", line)
        if m:
            js_timings[f"realm {m.group(2)} {m.group(3)}"] = round(float(m.group(1)), 1)
    if js_timings:
        timings["js"] = js_timings
    if timings:
        data["_timings"] = timings

    # Determine proxy indicator
    if proxy == DEFAULT_PROXY and DEFAULT_PROXY:
        data["proxy"] = "pool"
    elif proxy:
        data["proxy"] = "caller"
    else:
        data["proxy"] = "direct"

    # Store response body for later retrieval
    body = data.get("body", "")
    body_encoding = "utf8"
    try:
        body.encode("utf-8")
    except (UnicodeDecodeError, AttributeError):
        import base64
        body = base64.b64encode(body.encode("latin-1", errors="replace")).decode()
        body_encoding = "base64"

    resp_expires = time.time() + RESPONSE_TTL
    with _store_lock:
        _responses[request_id] = {
            "request_id": request_id,
            "url": data.get("url", url),
            "status": data.get("status", 0),
            "headers": [],  # response headers (not request headers)
            "body": body,
            "body_encoding": body_encoding,
            "truncated": False,
            "expires_at": resp_expires,
        }

    # Add response reference
    data["response"] = {
        "status": data.get("status", 0),
        "url": data.get("url", url),
        "bytes": len(body),
        "truncated": False,
        "content_type": "text/html; charset=utf-8",
        "href": f"/response/{request_id}",
        "expires_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(resp_expires)),
    }

    # Create session for follow-up requests (same egress IP and cookie jar)
    if data.get("cleared"):
        session_id = _new_session_id()
        sess_expires = time.time() + SESSION_TTL
        with _store_lock:
            _sessions[session_id] = {
                "cookies": {c["name"]: c["value"] for c in data.get("cookies", [])},
                "headers": data.get("headers", []),
                "user_agent": data.get("user_agent", ""),
                "proxy": proxy,
                "host": data.get("host", ""),
                "fingerprint": data.get("fingerprint"),
                "exit": data.get("exit"),
                "expires_at": sess_expires,
            }
        data["session"] = {
            "id": session_id,
            "href": f"/session-request/{session_id}",
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(sess_expires)),
        }

    return data


def _session_request(session_id: str, params: dict) -> dict:
    """Make a follow-up request using a stored session."""
    with _store_lock:
        session = _sessions.get(session_id)
    if not session or session["expires_at"] < time.time():
        return {"error": "not_found", "message": "unknown or expired session"}

    url = params.get("url", "")
    method = params.get("method", "GET").upper()
    extra_headers = params.get("headers", {})
    body = params.get("body", params.get("body_base64", ""))

    if not url:
        return {"error": "bad_request", "message": "url required"}

    # Validate same host
    req_host = urlparse(url).hostname or ""
    sess_host = session["host"]
    if sess_host and req_host and not (req_host == sess_host or req_host.endswith("." + sess_host)):
        return {"error": "bad_request", "message": f"url host {req_host} doesn't match session host {sess_host}"}

    # Build curl command using the session's TLS fingerprint proxy
    # We use curl_cffi or plain curl with the same headers/cookies
    import urllib.request
    import urllib.error

    # Build request headers from session
    req_headers = {}
    for pair in session["headers"]:
        if isinstance(pair, (list, tuple)) and len(pair) == 2:
            name, value = pair
            # Skip headers that shouldn't be forwarded
            if name.lower() not in ("host", "content-length", "transfer-encoding"):
                req_headers[name] = value

    # Apply extra headers
    if isinstance(extra_headers, dict):
        req_headers.update(extra_headers)
    elif isinstance(extra_headers, list):
        for pair in extra_headers:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                req_headers[pair[0]] = pair[1]

    # Add cookies
    cookies = session["cookies"]
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        existing = req_headers.get("cookie", "")
        req_headers["cookie"] = f"{existing}; {cookie_str}" if existing else cookie_str

    try:
        req = urllib.request.Request(url, method=method, headers=req_headers)
        if body and method in ("POST", "PUT", "PATCH"):
            if isinstance(body, str):
                body = body.encode("utf-8")
            req.data = body

        # Use the session proxy
        proxy = session["proxy"]
        if proxy:
            proxy_handler = urllib.request.ProxyHandler({
                "http": proxy,
                "https": proxy,
            })
            opener = urllib.request.build_opener(proxy_handler)
        else:
            opener = urllib.request.build_opener()

        with opener.open(req, timeout=30) as resp:
            resp_body = resp.read()
            resp_status = resp.status
            resp_headers = list(resp.headers.items())
    except urllib.error.HTTPError as e:
        resp_body = e.read()
        resp_status = e.code
        resp_headers = list(e.headers.items())
    except Exception as e:
        return {"error": "request_failed", "message": str(e)}

    # Update session cookies from Set-Cookie headers
    for name, value in resp_headers:
        if name.lower() == "set-cookie":
            cookie_part = value.split(";")[0]
            if "=" in cookie_part:
                cname, cval = cookie_part.split("=", 1)
                with _store_lock:
                    if session_id in _sessions:
                        _sessions[session_id]["cookies"][cname.strip()] = cval.strip()

    # Determine body encoding
    body_encoding = "utf8"
    try:
        resp_body_str = resp_body.decode("utf-8")
    except UnicodeDecodeError:
        import base64
        resp_body_str = base64.b64encode(resp_body).decode()
        body_encoding = "base64"

    request_id = _new_request_id()
    resp_expires = time.time() + RESPONSE_TTL

    # Store response
    with _store_lock:
        _responses[request_id] = {
            "request_id": request_id,
            "url": url,
            "status": resp_status,
            "headers": resp_headers,
            "body": resp_body_str,
            "body_encoding": body_encoding,
            "truncated": len(resp_body) > 1_000_000,
            "expires_at": resp_expires,
        }

    # Refresh session TTL
    with _store_lock:
        if session_id in _sessions:
            _sessions[session_id]["expires_at"] = time.time() + SESSION_TTL

    result_cookies = []
    with _store_lock:
        if session_id in _sessions:
            result_cookies = [{"name": k, "value": v} for k, v in _sessions[session_id]["cookies"].items()]

    return {
        "request_id": request_id,
        "session": {
            "id": session_id,
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z",
                                        time.gmtime(_sessions.get(session_id, {}).get("expires_at", 0))),
        },
        "url": url,
        "status": resp_status,
        "protocol": "h2",
        "headers": resp_headers,
        "body": resp_body_str if len(resp_body_str) <= 500_000 else resp_body_str[:500_000],
        "body_encoding": body_encoding,
        "truncated": len(resp_body) > 500_000,
        "cookies": result_cookies,
        "response": {
            "href": f"/response/{request_id}",
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(resp_expires)),
        },
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        msg = fmt % args
        if "/health" not in msg:
            print(f"[pob-server] {msg}", flush=True)

    def _respond(self, status: int, body: dict):
        data = json.dumps(body, separators=(",", ":")).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _check_auth(self) -> bool:
        """Return True if authorized. Sends 401 and returns False otherwise."""
        if not API_KEYS:
            return True
        path = self.path.split("?")[0]
        if path in _PUBLIC_PATHS:
            return True
        key = self.headers.get("X-API-Key", "")
        if not key:
            # Check query param
            if "?" in self.path and "api_key=" in self.path:
                from urllib.parse import parse_qs, urlparse as _up
                qs = parse_qs(_up(self.path).query)
                key = qs.get("api_key", [""])[0]
        if not key:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                key = auth[7:].strip()
        if key not in API_KEYS:
            self._respond(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if not self._check_auth():
            return
        if self.path == "/health" or self.path.startswith("/health?"):
            self._respond(200, {
                "status": "ok",
                "binary": BINARY,
                "sessions": len(_sessions),
                "responses": len(_responses),
            })
        elif self.path.startswith("/response/"):
            try:
                request_id = int(self.path.split("/")[-1])
            except ValueError:
                self._respond(400, {"error": "bad_request", "message": "invalid request_id"})
                return
            with _store_lock:
                resp = _responses.get(request_id)
            if not resp or resp["expires_at"] < time.time():
                self._respond(404, {"error": "not_found", "message": "unknown or expired response"})
                return
            self._respond(200, resp)
        else:
            self._respond(404, {"error": "not_found"})

    def do_POST(self):
        try:
            self._do_POST()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            try:
                self._respond(500, {"error": "internal", "message": f"{type(e).__name__}: {e}"})
            except Exception:
                pass

    def _do_POST(self):
        if not self._check_auth():
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            params = json.loads(raw.decode())
        except Exception as e:
            self._respond(400, {"error": "bad_request", "message": str(e)})
            return

        path = self.path.split("?")[0]

        # Translate standard API field names
        if "siteurl" in params and "url" not in params:
            params["url"] = params.pop("siteurl")

        if path == "/solve-challenge":
            # CF challenge solve — return clearance headers, not page body
            params.pop("sitekey", None)
            params["_challenge"] = True

        if path == "/solve-preclearance":
            # Preclearance — same as /solve but with clearance flag
            params["preclearance"] = True

        if path == "/solve" or path == "/solve-challenge" or path == "/solve-preclearance":
            t0 = time.monotonic()
            print(f"[timing] === REQUEST {path} url={params.get('url','?')[:40]} ===", flush=True)
            result = _run_solve(params)
            t_solve_done = time.monotonic()
            elapsed = t_solve_done - t0
            print(f"[timing] _run_solve total: {elapsed*1000:.0f}ms", flush=True)
            status = 200 if "error" not in result else (
                504 if result.get("error") == "timeout" else 502
            )

            # For /solve-challenge, transform to standard API format
            if path == "/solve-challenge" and status == 200:
                cf_clearance = ""
                user_agent = ""
                for h in result.get("headers", []):
                    if h[0].lower() == "cookie" and "cf_clearance=" in h[1]:
                        for part in h[1].split("; "):
                            if part.startswith("cf_clearance="):
                                cf_clearance = part[len("cf_clearance="):]
                    if h[0].lower() == "user-agent":
                        user_agent = h[1]
                if not user_agent:
                    user_agent = result.get("user_agent", "")
                extras = {k: result[k] for k in ("_elapsed", "_timings", "_profile", "_allocator", "_attempts", "session") if k in result}
                result = {
                    "cf_clearance": cf_clearance,
                    "user_agent": user_agent,
                    "status": result.get("status", 0),
                    "challenged": result.get("verdict", "") != "unchallenged",
                    "elapsed": f"{elapsed:.2f}s",
                    "final_url": result.get("url", ""),
                }
                result.update(extras)
                if not cf_clearance:
                    result["message"] = "No cf_clearance obtained"

            url = params.get("url", "?")
            sitekey = params.get("sitekey", "")
            key_short = sitekey[:10] + "…" if len(sitekey) > 10 else sitekey
            if status == 200:
                token_len = len(result.get("body", ""))
                session_id = (result.get("session") or {}).get("id", "-")
                print(f"[pob-server] ✓ {elapsed:.2f}s {url} key={key_short} "
                      f"token={token_len}ch verdict={result.get('verdict','?')} "
                      f"session={session_id}", flush=True)
            else:
                print(f"[pob-server] ✗ {elapsed:.2f}s {url} key={key_short} "
                      f"error={result.get('error','?')}: {result.get('message','')[:80]}", flush=True)
            self._respond(status, result)

        elif self.path.startswith("/session-request/"):
            session_id = self.path.split("/")[-1]
            result = _session_request(session_id, params)
            status = 200 if "error" not in result else (
                404 if result.get("error") == "not_found" else 502
            )
            print(f"[pob-server] session {session_id[:12]}… {params.get('method','GET')} "
                  f"{params.get('url','?')} → {result.get('status', '?')}", flush=True)
            self._respond(status, result)

        else:
            self._respond(404, {"error": "not_found"})

        # Periodic GC
        _gc_expired()


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[pob-server] listening on http://0.0.0.0:{PORT}", flush=True)
    print(f"[pob-server] binary={BINARY} machine={MACHINE}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    server.server_close()


if __name__ == "__main__":
    main()
