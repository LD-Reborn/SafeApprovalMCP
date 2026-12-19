#!/usr/bin/env python3
"""safeapproval_client.py — integration library for OTHER MCP servers.

SafeApproval's root daemon listens on a Unix socket that any local process
the `socket_group` permits may use. This module is a small stdlib-only
client for that socket:

* request_approval(...)  — generic human approval through the normal flow
  (single-use HTTPS link + Matrix + E2EE password). Nothing is executed;
  the verdict is the result.
* secret_store(...) / secret_fetch(handle)  — cross-process relay for
  secret values that must never touch chat or the agent's context: e.g. a
  BitwardenMCP stores a password and hands the opaque handle on; the
  desktopMCP fetches the value by handle and types it. Values live in root
  RAM only, expire (TTL) and are single-use by default; each entry can
  additionally require a fresh approval round for every fetch.

Socket path resolution: explicit argument > $SAFEAPPROVAL_SOCKET >
$SUDOMCP_SOCKET (legacy) > /run/safeapproval/agent.sock.

Usage:
    from safeapproval_client import SafeApproval
    sa = SafeApproval()

    stored = sa.secret_store(password, label="bitwarden: github login",
                             require_approval=True)
    handle = stored["handle"]        # <-- the ONLY thing that travels
    ...
    got = sa.secret_fetch(handle, reason="typing into the login form")
    if got["ok"]:
        type_it(got["value"])        # use immediately; never log it,
                                     # never return it in an MCP result

Thread-safe: every call opens its own connection. Blocking calls can block
for minutes (approval TTL) — call them from a worker thread.
"""

import json
import os
import socket

DEFAULT_SOCKET_PATH = "/run/safeapproval/agent.sock"


def default_socket_path() -> str:
    return (os.environ.get("SAFEAPPROVAL_SOCKET", "").strip()
            or os.environ.get("SUDOMCP_SOCKET", "").strip()
            or DEFAULT_SOCKET_PATH)


class SafeApprovalError(RuntimeError):
    """The daemon is unreachable or replied unusably."""


class SafeApproval:
    def __init__(self, socket_path: str | None = None,
                 timeout_s: float | None = None):
        self.socket_path = socket_path or default_socket_path()
        # None = wait as long as the daemon takes (approvals may take minutes)
        self.timeout_s = timeout_s

    # -- transport -----------------------------------------------------------

    def call(self, msg: dict, on_event=None) -> dict:
        """One request → the daemon's final result dict. Intermediate
        {"event": ...} messages (pending/reminding) go to on_event."""
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            if self.timeout_s:
                s.settimeout(self.timeout_s)
            s.connect(self.socket_path)
        except OSError as exc:
            raise SafeApprovalError(
                f"cannot reach the SafeApproval daemon at "
                f"{self.socket_path}: {exc} — is the safeapproval service "
                f"running and is this process allowed on the socket "
                f"(socket_group)?") from exc
        try:
            f = s.makefile("rw", encoding="utf-8")
            f.write(json.dumps(msg) + "\n")
            f.flush()
            while True:
                line = f.readline()
                if not line:
                    raise SafeApprovalError("daemon closed the connection")
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if "event" in obj:
                    if on_event is not None:
                        try:
                            on_event(obj)
                        except Exception:
                            pass
                    continue
                return obj.get("result") or {"ok": False, "status": "error",
                                             "detail": "malformed daemon "
                                                       "reply"}
        finally:
            s.close()

    # -- generic approval ----------------------------------------------------

    def request_approval(self, title: str, reason: str = "",
                         secret_vars=None, on_event=None) -> dict:
        """Ask the human to approve anything — no command is executed.

        Result: {"ok": true, "status": "approved", ...} or
        status denied|expired|cancelled|error; values typed by the approver
        for declared secret_vars come back under "secrets"."""
        return self.call({"op": "approve", "title": title,
                          "reason": reason or "",
                          "secret_vars": secret_vars or []}, on_event)

    # -- secret relay (vault) --------------------------------------------------

    def secret_store(self, value: str, label: str = "", ttl_s=None,
                     one_time: bool = True,
                     require_approval: bool = False,
                     allowed_caller: str | None = None) -> dict:
        """Store a value in the daemon's RAM vault → {"handle": "sec-…"}.

        Only the handle should ever reach chat, tool arguments or logs.
        require_approval=True gates EVERY fetch with a fresh approval
        round (recommended for passwords); one_time=False allows repeated
        reads until the TTL expires. allowed_caller is an optional regex
        matched against the fetching process's 'comm(pid,uid)' — with it
        set, no other process can fetch the value even with the handle
        (e.g. r"^firefox\\(" for a known runner)."""
        return self.call({"op": "secret_store", "value": value,
                          "label": label, "ttl_s": ttl_s,
                          "one_time": one_time,
                          "require_approval": require_approval,
                          "allowed_caller": allowed_caller or ""})

    def secret_fetch(self, handle: str, reason: str = "") -> dict:
        """Receive {"value": ...} for a handle. May block while a required
        approval round runs. Treat the value as radioactive: use it right
        away; never log it, never include it in an MCP tool result."""
        return self.call({"op": "secret_fetch", "handle": handle,
                          "reason": reason or ""})

    def secret_list(self) -> dict:
        """Live entries, metadata only — values are never exposed."""
        return self.call({"op": "secret_list"})

    def secret_revoke(self, handle: str = "all") -> dict:
        return self.call({"op": "secret_revoke", "handle": handle})

    # -- misc -------------------------------------------------------------------

    def run(self, command, reason: str = "", timeout_s=None,
            secret_vars=None, on_event=None) -> dict:
        """Run a command as root after approval (same as the sudo_run MCP
        tool)."""
        argv = (["sh", "-c", command] if isinstance(command, str)
                else list(command))
        return self.call({"op": "run", "command": argv,
                          "reason": reason or "", "timeout_s": timeout_s,
                          "secret_vars": secret_vars or []}, on_event)

    def status(self) -> dict:
        return self.call({"op": "status"})
