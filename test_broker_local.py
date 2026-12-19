#!/usr/bin/env python3
"""test_broker_local.py — offline tests for the integration layer:
generic approvals (op "approve") and the cross-server secret vault,
exercised through a real Unix socket + real Handler/Daemon, no relay,
no root. The approval round itself (page+E2EE+PAM) is covered by
test_e2e_local.py; here we verify dispatch, vault semantics and that a
value is NEVER released when its required approval round cannot pass.

Run:  python3 test_broker_local.py
"""
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import mcp_server  # noqa: E402
from safeapproval_client import SafeApproval, SafeApprovalError  # noqa: E402

FAILED = []


def check(name: str, cond: bool, extra: str = "") -> None:
    print(f"  {'ok' if cond else 'FAIL'}  {name} {extra}")
    if not cond:
        FAILED.append(name)


def start_daemon(tmp: str):
    cfg = dict(mcp_server.DAEMON_DEFAULTS)
    cfg.update({
        "socket_path": os.path.join(tmp, "agent.sock"),
        "state_dir": os.path.join(tmp, "state"),
        "webhooker_url": "http://127.0.0.1:1",   # unreachable on purpose
        "api_key_file": os.path.join(tmp, "api_key"),
        "approve_url": "",                       # no relay → no channel
        "vault_ttl_s": 2,
    })
    with open(os.path.join(tmp, "api_key"), "w") as fh:
        fh.write("test-key")
    app = mcp_server.Daemon(cfg)
    srv = socketserver.ThreadingUnixStreamServer(cfg["socket_path"],
                                                 mcp_server.Handler)
    srv.app = app
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, SafeApproval(socket_path=cfg["socket_path"])


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        srv, sa = start_daemon(tmp)

        # -- vault: store → fetch (single-use) ------------------------------
        r = sa.secret_store("hunter2", label="test login", ttl_s=60)
        check("store ok", r.get("ok") and r.get("handle", "").startswith("sec-"))
        h = r.get("handle", "")
        r = sa.secret_fetch(h, reason="typing it")
        check("fetch returns the value", r.get("ok") and r.get("value")
              == "hunter2")
        r = sa.secret_fetch(h, reason="replay attempt")
        check("one-time entry is gone after fetch",
              r.get("status") == "not_found")

        # -- values never appear in list/status ------------------------------
        sa.secret_store("topsecret-value", label="meta check", ttl_s=60)
        listed = json.dumps(sa.secret_list())
        check("list hides values", "topsecret-value" not in listed)
        st = json.dumps(sa.status())
        check("status hides values", "topsecret-value" not in st)
        sa.secret_revoke("all")

        # -- revoke -----------------------------------------------------------
        r = sa.secret_store("x", label="to revoke", ttl_s=60)
        r = sa.secret_revoke(r.get("handle", ""))
        check("revoke one", r.get("ok") and r.get("revoked") == 1)
        sa.secret_store("y", ttl_s=60)
        sa.secret_store("z", ttl_s=60)
        r = sa.secret_revoke("all")
        check("revoke all", r.get("ok") and r.get("revoked") == 2
              and not sa.secret_list().get("secrets"))

        # -- ttl expiry ---------------------------------------------------------
        r = sa.secret_store("dying", ttl_s=5.0)
        with srv.app.lock:
            handle = r.get("handle")
            srv.app.vault[handle]["expires"] = time.time() - 1
        r = sa.secret_fetch(handle)
        check("expired entry not fetchable", r.get("status") == "not_found")

        # -- size limit -------------------------------------------------------
        r = sa.secret_store("x" * (int(srv.app.cfg["vault_max_value_chars"]) + 1),
                            label="too big")
        check("oversized value refused", not r.get("ok")
              and "too large" in r.get("detail", ""))
        r = sa.secret_store("", label="empty")
        check("empty value refused", not r.get("ok"))

        # -- require_approval must NOT leak without a passing round ----------
        r = sa.secret_store("gated-value", label="gated", ttl_s=60,
                            require_approval=True)
        gated = r.get("handle", "")
        r = sa.secret_fetch(gated, reason="agent wants it typed")
        # webhooker is unreachable → the approval round fails → refused
        check("gated fetch refused when approval fails",
              not r.get("ok") and "value" not in r
              and str(r.get("status", "")).startswith("approval_"),
              str(r.get("status")))
        check("gated entry survives a failed approval",
              any(e["handle"] == gated for e in
                  sa.secret_list().get("secrets", [])))
        sa.secret_revoke("all")

        # -- caller binding (allowed_caller) --------------------------------
        r = sa.secret_store("bound", label="bound", ttl_s=60,
                            allowed_caller=r"^vaultfetcher\(")
        check("store with allowed_caller ok", r.get("ok"))
        bound = r.get("handle", "")
        r = sa.secret_fetch(bound, reason="wrong process")
        check("foreign caller refused", r.get("status") == "caller_denied"
              and "value" not in r)
        check("refused fetch does not consume entry",
              any(e["handle"] == bound for e in
                  sa.secret_list().get("secrets", [])))
        listed = {e["handle"]: e for e in sa.secret_list()["secrets"]}
        check("list shows binding metadata",
              listed[bound]["allowed_caller"] == r"^vaultfetcher\(")
        r = sa.secret_store("x", label="bad regex", allowed_caller="((")
        check("invalid regex refused at store", not r.get("ok")
              and "regex" in r.get("detail", ""))
        # a process whose comm matches the binding CAN fetch: symlink the
        # interpreter so /proc/pid/comm reads "vaultfetcher"
        fetcher = os.path.join(tmp, "vaultfetcher")
        os.symlink(sys.executable, fetcher)
        script = os.path.join(tmp, "fetch.py")
        with open(script, "w") as fh:
            fh.write("import os,sys\n"
                     f"sys.path.insert(0, {HERE!r})\n"
                     "from safeapproval_client import SafeApproval\n"
                     "r = SafeApproval().secret_fetch(sys.argv[1])\n"
                     "print('FETCHED' if r.get('ok') and r.get('value')"
                     " == 'bound' else 'NO:' + str(r.get('status')))\n")
        out = subprocess.run([fetcher, script, bound], capture_output=True,
                             text=True, timeout=15,
                             env={**os.environ,
                                  "SAFEAPPROVAL_SOCKET":
                                      srv.app.cfg["socket_path"]})
        check("bound caller can fetch", "FETCHED" in out.stdout,
              (out.stdout + out.stderr).strip()[:80])

        # -- generic approval dispatch (no relay → matrix fallback error) -----
        r = sa.request_approval("deploy to prod", reason="smoke test")
        check("approve op dispatched (fails cleanly with no channel)",
              not r.get("ok")
              and ("webhooker" in r.get("detail", "")
                   or "no approval channel" in r.get("detail", "")),
              str(r.get("detail"))[:60])
        check("no request left pending", not sa.status().get("pending"))

        # -- approve requires a title ---------------------------------------
        r = sa.call({"op": "approve", "title": "   "})
        check("blank title refused", not r.get("ok"))

        # -- unknown op ---------------------------------------------------------
        r = sa.call({"op": "bogus"})
        check("unknown op errors", not r.get("ok"))

        srv.shutdown()

    print()
    if FAILED:
        print("FAILED CHECKS:", ", ".join(FAILED))
        return 1
    print("ALL BROKER CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
