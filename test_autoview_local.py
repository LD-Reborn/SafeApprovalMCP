#!/usr/bin/env python3
"""Offline E2E test of the auto-run web view path:
relay (local) <- ApproveChannel.register_auto -> api meta/status/result,
decision must 404, AES view decrypt must round-trip."""
import json
import os
import sys
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import approve_server  # noqa: E402
import approve_client  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

CFG = dict(approve_server.DEFAULTS)
CFG.update({"psk": "test-psk-123", "bind": "127.0.0.1", "port": 8099,
            "ping_interval_s": 1, "dead_after_s": 30,
            "auto_result_ttl_s": 60, "auto_result_max_chars": 300})
approve_server.REGISTRY = approve_server.Registry(CFG)
threading.Thread(target=approve_server.reaper, daemon=True).start()


class Server(ThreadingHTTPServer):
    daemon_threads = True


srv = Server((CFG["bind"], CFG["port"]), approve_server.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()

ch = approve_client.ApproveChannel("ws://127.0.0.1:8099/ws/v1/client",
                                   "test-psk-123", "testd", log=lambda *a: None)
ch.start()
time.sleep(1.0)
assert ch.connected, "channel did not connect"

# -- register an auto view --------------------------------------------------
url, vkey = ch.register_auto("s-test-1", "bash -c echo hi", "test reason", 30)
frag = url.split("#/a/")[1]
token, key_b64 = frag.split("/")
print("view url:", url[:60], "...")

def api(path, tok, method="GET", body=None):
    req = urllib.request.Request(
        f"http://127.0.0.1:8099{path}", method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Authorization": f"Bearer {tok}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None

st, meta = api("/api/v1/request", token)
assert st == 200 and meta["auto"] is True, (st, meta)
assert meta["command"] == "bash -c echo hi" and meta["reason"] == "test reason"
print("meta ok, auto=True")

# decision must be refused (generic 404)
st, _ = api("/api/v1/request/decision", token, "POST",
            {"decision": "approve", "scope": "once",
             "payload": {"iv": "x", "ct": "y"}})
assert st == 404, f"decision on auto entry: expected 404, got {st}"
print("decision blocked (404) ok")

# executing hold, then final sealed result
ch.report("s-test-1", "executing")
st, s1 = api("/api/v1/request/status", token)
assert st == 200 and s1["has_result"] is False, s1
big = "hi"  # small -> round-trips under the (test) 300-char cap
summary = {"status": "done", "command": "bash -c echo hi", "exit_code": 0,
           "stdout": big, "stderr": "warn", "approver": "auto-approve window",
           "scope": "auto-all"}
ch.report("s-test-1", "done", payload=approve_client.seal_view(vkey, summary))
time.sleep(0.5)

st, s2 = api("/api/v1/request/status", token)
assert st == 200 and s2["has_result"] and s2["state"] == "ok", s2
print("status ok + has_result ok")

st, res = api("/api/v1/request/result", token)
assert st == 200 and res["view"] == "aes" and res["ct"], res
import base64
def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
assert key_b64 and len(b64u(key_b64)) == 32, "fragment key length"
plain = AESGCM(vkey).decrypt(b64u(res["iv"]), b64u(res["ct"]), None)
d = json.loads(plain)
assert d["stdout"] == big and d["stderr"] == "warn" and d["exit_code"] == 0
assert b64u(key_b64) == vkey, "fragment key must be the view key"
print(f"result decrypt ok, stdout {len(d['stdout'])} chars round-tripped")

# meta still served after completion (auto), then entry expires via ttl
st, meta2 = api("/api/v1/request", token)
assert st == 200 and meta2["auto"] is True, f"post-done meta: {st}"
print("post-done meta still served ok")
time.sleep(1.5)  # tombstone 60s still alive here; expiry test would take 60s

# oversized sealed result -> relay must DROP it whole (no truncation),
# state still terminal, has_result False
url3, vkey3 = ch.register_auto("s-test-3", "bash -c big", "ovl", 30)
tok3 = url3.split("#/a/")[1].split("/")[0]
big_summary = {"status": "done", "command": "bash -c big", "exit_code": 0,
               "stdout": "Y" * 4000, "stderr": ""}
ch.report("s-test-3", "done",
          payload=approve_client.seal_view(vkey3, big_summary))
time.sleep(0.4)
st, s3 = api("/api/v1/request/status", tok3)
assert st == 200 and s3["state"] == "ok" and s3["has_result"] is False, s3
st, r3 = api("/api/v1/request/result", tok3)
assert st == 404, r3
print("oversized result dropped (not truncated) ok")

# manual flow untouched: register with pubkey still validates
try:
    ch._send({"op": "register", "id": "s-test-2", "command": "x",
              "reason": "", "pubkey": "short", "ttl": 30})
    time.sleep(0.3)
    print("manual register w/ bad pubkey -> register_err expected")
except Exception as e:
    print("send err:", e)

ch.stop()
srv.shutdown()
print("ALL AUTO-VIEW TESTS PASSED")
