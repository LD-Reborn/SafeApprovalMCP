#!/usr/bin/env python3
"""Offline E2E test of the pushed event stream (v3.5): every state
transition must arrive on /api/v1/request/events without the page ever
polling; terminal snapshots also close the stream. Covers manual
approve/auth_failed/ok, deny, revoke, client-loss, and the auto view."""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import approve_server  # noqa: E402
import approve_client  # noqa: E402

CFG = dict(approve_server.DEFAULTS)
CFG.update({"psk": "test-psk-123", "bind": "127.0.0.1", "port": 8098,
            "ping_interval_s": 1, "dead_after_s": 30,
            "sse_heartbeat_s": 2})
approve_server.REGISTRY = approve_server.Registry(CFG)
threading.Thread(target=approve_server.reaper, daemon=True).start()


class Server(ThreadingHTTPServer):
    daemon_threads = True


srv = Server((CFG["bind"], CFG["port"]), approve_server.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:8098"

ch = approve_client.ApproveChannel("ws://127.0.0.1:8098/ws/v1/client",
                                   "test-psk-123", "testd",
                                   log=lambda *a: None)
ch.start()
time.sleep(1.0)
assert ch.connected, "channel did not connect"

FAILED = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(("  ok  " if cond else "  FAIL") + f" {name} {extra}")
    if not cond:
        FAILED.append(name)


def api(path, tok, method="GET", body=None):
    req = urllib.request.Request(
        BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Authorization": f"Bearer {tok}",
                 "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None


class Stream:
    """Reader thread collecting pushed 'data:' frames for one token."""

    def __init__(self, tok):
        self.events, self.ended = [], False
        req = urllib.request.Request(
            BASE + "/api/v1/request/events",
            headers={"Authorization": f"Bearer {tok}"})
        self.fp = urllib.request.urlopen(req, timeout=15)
        assert self.fp.headers["Content-Type"].startswith("text/event-stream")
        self.t = threading.Thread(target=self._read, daemon=True)
        self.t.start()

    def _read(self):
        while True:
            line = self.fp.readline()
            if not line:
                break
            line = line.decode().rstrip("\n")
            if line.startswith("data: "):
                self.events.append(json.loads(line[6:]))
        self.ended = True
        try:
            self.fp.close()
        except Exception:
            pass

    def wait(self, pred, what="event", timeout=8.0):
        t0 = time.time()
        while time.time() - t0 < timeout:
            for ev in self.events:
                if pred(ev):
                    return ev
            time.sleep(0.05)
        raise AssertionError(f"timeout waiting for {what}, got {self.events}")


def rkey(url):
    return url.split("#/r/")[1]


print("== 1. manual flow: pending -> sent -> exec-hold -> ok (all pushed) ==")
url1, _k1 = ch.register("s-p-1", "bash -c echo hi", "push test", [], 60)
tok1 = rkey(url1)
st, meta1 = api("/api/v1/request", tok1)
assert st == 200, st
s1 = Stream(tok1)
s1.wait(lambda e: e["state"] == "pending", "initial snapshot")
payload = approve_client.seal_payload(meta1["pubkey"], {
    "v": 1, "id": "s-p-1", "password": "hunter2", "secrets": {},
    "scope": "once", "ts": int(time.time())})
st, _ = api("/api/v1/request/decision", tok1, "POST",
            {"decision": "approve", "scope": "once", "payload": payload})
check("decision 200", st == 200)
s1.wait(lambda e: e["state"] == "sent", "'sent' push")
dec = ch.wait("s-p-1", 5)
check("decision on channel", dec and dec.get("decision") == "approve")
ch.report("s-p-1", "executing")
s1.wait(lambda e: e["state"] == "sent" and e["expires_in"] > 100,
        "exec-hold snapshot (countdown extension)")
ch.report("s-p-1", "done",
          payload={"ek": "e" * 20, "iv": "i" * 12, "ct": "c" * 40})
s1.wait(lambda e: e["state"] == "ok" and e["has_result"], "terminal push")
s1.t.join(3)
check("stream closed after terminal snapshot", s1.ended)
st, res1 = api("/api/v1/request/result", tok1)
check("sealed result still fetchable", st == 200 and res1.get("ct"), "")

print("== 2. auth_failed is pushed, retry allowed ==")
url2, _k2 = ch.register("s-p-2", "id", "authfail test", [], 60)
tok2 = rkey(url2)
st, meta2 = api("/api/v1/request", tok2)
s2 = Stream(tok2)
s2.wait(lambda e: e["state"] == "pending", "initial snapshot")
pl2 = approve_client.seal_payload(meta2["pubkey"], {
    "v": 1, "id": "s-p-2", "password": "wrong", "secrets": {},
    "scope": "once", "ts": int(time.time())})
st, _ = api("/api/v1/request/decision", tok2, "POST",
            {"decision": "approve", "scope": "once", "payload": pl2})
assert st == 200, st
ch.wait("s-p-2", 5)
ch.report("s-p-2", "auth_failed")
s2.wait(lambda e: e["state"] == "auth_failed", "'auth_failed' push")

print("== 3. deny is pushed ==")
url3, _k3 = ch.register("s-p-3", "true", "deny test", [], 60)
tok3 = rkey(url3)
s3 = Stream(tok3)
s3.wait(lambda e: e["state"] == "pending", "initial snapshot")
st, _ = api("/api/v1/request/decision", tok3, "POST",
            {"decision": "deny"})
check("deny 200", st == 200)
s3.wait(lambda e: e["state"] == "denied", "'denied' push")

print("== 4. client revoke is pushed ==")
url4, _k4 = ch.register("s-p-4", "sleep 9", "revoke test", [], 60)
tok4 = rkey(url4)
s4 = Stream(tok4)
s4.wait(lambda e: e["state"] == "pending", "initial snapshot")
ch.revoke("s-p-4")
s4.wait(lambda e: e["state"] == "denied", "'denied' (revoked) push")

print("== 5. dead client channel -> expired is pushed ==")
ch2 = approve_client.ApproveChannel("ws://127.0.0.1:8098/ws/v1/client",
                                    "test-psk-123", "testd2",
                                    log=lambda *a: None)
ch2.start()
time.sleep(0.8)
assert ch2.connected
url5, _k5 = ch2.register("s-p-5", "true", "client-loss test", [], 60)
tok5 = rkey(url5)
s5 = Stream(tok5)
s5.wait(lambda e: e["state"] == "pending", "initial snapshot")
ch2.stop()  # stop() closes the socket -> relay marks pending entries expired
s5.wait(lambda e: e["state"] == "expired", "'expired' push")

print("== 6. auto view: exec-hold and sealed result are pushed ==")
url6, vkey6 = ch.register_auto("s-p-6", "bash -c echo auto", "auto test", 30)
tok6 = url6.split("#/a/")[1].split("/")[0]
s6 = Stream(tok6)
s6.wait(lambda e: e["state"] == "pending", "initial snapshot")
ch.report("s-p-6", "executing")
s6.wait(lambda e: e["state"] == "pending" and e["expires_in"] > 100,
        "exec-hold snapshot")
summary = {"status": "done", "command": "bash -c echo auto", "exit_code": 0,
           "stdout": "auto\n", "stderr": ""}
ch.report("s-p-6", "done",
          payload=approve_client.seal_view(vkey6, summary))
s6.wait(lambda e: e["state"] == "ok" and e["has_result"],
        "auto terminal push")
s6.t.join(3)
check("auto stream closed after terminal", s6.ended)
st, res6 = api("/api/v1/request/result", tok6)
check("auto sealed result fetchable",
      st == 200 and res6.get("view") == "aes" and res6.get("ct"))

print("== 7. invalid token on the stream -> 404 ==")
try:
    Stream("x" * 40)
    check("bad token stream -> 404", False)
except urllib.error.HTTPError as e:
    check("bad token stream -> 404", e.code == 404, f"(got {e.code})")

ch.stop()
srv.shutdown()
if FAILED:
    print("FAILED:", FAILED)
    sys.exit(1)
print("ALL PUSH-STREAM TESTS PASSED")
