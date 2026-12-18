#!/usr/bin/env python3
"""Runtime page test (v3.5): runs the ACTUAL served app.js in Node's WebCrypto
against a live relay + simulated daemon channel, driving real approve and
auth_failed-retry flows plus read-only re-open of expired/denied requests; the
result is sealed to the page's own result keypair
(read out of the E2EE decision blob) so the page must decrypt it and show it
inline. Asserts the page never issues a /request/status poll.
Requires node(>=18) + cryptography; skips gracefully if absent."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import approve_server  # noqa: E402
import approve_client  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
NODE = shutil.which("node")
if not NODE:
    print("SKIP test_js_runtime: node not available")
    sys.exit(0)
try:
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: F401
except Exception:
    print("SKIP test_js_runtime: cryptography not available")
    sys.exit(0)

PORT = 8097
CFG = dict(approve_server.DEFAULTS)
CFG.update({"psk": "test-psk-123", "bind": "127.0.0.1", "port": PORT,
            "ping_interval_s": 1, "dead_after_s": 30, "sse_heartbeat_s": 2})
approve_server.REGISTRY = approve_server.Registry(CFG)
threading.Thread(target=approve_server.reaper, daemon=True).start()


class Server(ThreadingHTTPServer):
    daemon_threads = True


srv = Server(("127.0.0.1", PORT), approve_server.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{PORT}"

# the harness loads the exact bytes the relay serves as app.js
APPJS = os.path.join(tempfile.gettempdir(), "isudo_app_runtime.js")
with open(APPJS, "w", encoding="utf-8") as fh:
    fh.write(approve_server.APP_JS)

ch = approve_client.ApproveChannel(
    f"ws://127.0.0.1:{PORT}/ws/v1/client", "test-psk-123", "jsruntime",
    log=lambda *a: None)
ch.start()
time.sleep(1.0)
assert ch.connected, "channel did not connect"

FAILED = []


def check(name, cond, extra=""):
    print(("  ok  " if cond else "  FAIL") + f" {name} {extra}")
    if not cond:
        FAILED.append(name)


def open_blob(dec, key):
    p = (dec or {}).get("payload") or {}
    try:
        return approve_client.open_payload(key, p.get("ek"), p.get("iv"),
                                           p.get("ct"))
    except Exception:
        return None


def daemon_sim(rid, key, mode, summary):
    """Simulates the InteractiveSudo daemon side of one request."""
    dec = ch.wait(rid, 60)
    if not (dec and dec.get("decision") == "approve"):
        return
    blob = open_blob(dec, key)
    if mode == "auth":
        ch.report(rid, "auth_failed")
        dec = ch.wait(rid, 60)
        if not (dec and dec.get("decision") == "approve"):
            return
        blob = open_blob(dec, key) or blob
    ch.report(rid, "executing")
    time.sleep(0.2)
    ek = (blob or {}).get("result_ek")
    payload = (approve_client.seal_payload(ek, summary) if ek
               else {"ek": "e" * 20, "iv": "i" * 12, "ct": "c" * 40})
    ch.report(rid, "done", payload=payload)


def run_page(mode, rid, summary, pw="hunter2"):
    url, key = ch.register(rid, "bash -c echo hi", f"{mode} test", [], 120)
    token = url.split("#/r/")[1]
    t = threading.Thread(target=daemon_sim, args=(rid, key, mode, summary),
                         daemon=True)
    t.start()
    proc = subprocess.run(
        [NODE, os.path.join(HERE, "test_js_page.mjs"), BASE, token, pw,
         APPJS, mode],
        capture_output=True, text=True, timeout=120)
    out = (proc.stdout + proc.stderr).strip()
    print("    node:", out.replace("\n", " | ")[:300])
    check(f"page runtime [{mode}]", "PAGE-RUNTIME-OK" in out,
          "" if "PAGE-RUNTIME-OK" in out else "-> " + out[-250:])


def run_dead(rid, how):
    """Re-open a finished request (expired/denied): the harness (mode dead)
    asserts command stays visible, decision UI gone, outcome shown."""
    url, key = ch.register(rid, "bash -c echo hi", f"{rid} dead test",
                           [], 120)
    token = url.split("#/r/")[1]
    if how == "expired":
        e, _ = approve_server.REGISTRY.find(token)
        e.expires = time.time() - 1  # reaper/find now report 'expired'
    else:
        req = urllib.request.Request(
            BASE + "/api/v1/request/decision",
            data=json.dumps({"decision": "deny"}).encode(),
            headers={"Authorization": "Bearer " + token,
                     "Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req).read()
    proc = subprocess.run(
        [NODE, os.path.join(HERE, "test_js_page.mjs"), BASE, token, "x",
         APPJS, "dead"],
        capture_output=True, text=True, timeout=120)
    out = (proc.stdout + proc.stderr).strip()
    print("    node:", out.replace("\n", " | ")[:300])
    check(f"page runtime [dead-{how}]", "PAGE-RUNTIME-OK" in out,
          "" if "PAGE-RUNTIME-OK" in out else "-> " + out[-250:])


SUMMARY = {"status": "done", "command": "bash -c echo hi", "exit_code": 0,
           "stdout": "JS-PUSH-OUT ok", "stderr": "ein warning"}

print("== page runtime: approve -> inline result (E2EE result decrypt) ==")
run_page("ok", "s-js-1", SUMMARY)

print("== page runtime: auth_failed -> form returns -> retry -> result ==")
run_page("auth", "s-js-2", SUMMARY)

print("== page runtime: expired request re-opens read-only (cmd stays) ==")
run_dead("s-js-3", "expired")

print("== page runtime: denied request re-opens read-only (cmd stays) ==")
run_dead("s-js-4", "denied")

ch.stop()
srv.shutdown()
os.remove(APPJS)
if FAILED:
    print("FAILED:", FAILED)
    sys.exit(1)
print("ALL PAGE-RUNTIME TESTS PASSED")
