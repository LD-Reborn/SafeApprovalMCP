#!/usr/bin/env python3
"""SafeApproval — human-in-the-loop root for coding agents.

Architecture (v3)
-----------------
Two roles + an approval relay:

* Root daemon (`mcp_server.py daemon`, systemd service): owns the whole
  flow — denylist check, registration with the approval server over a
  persistent WSS channel, Matrix announcement with a one-time HTTPS
  approval link, waiting for the decision, password check, execution as
  root, history. Needs `cryptography` + `approve_client.py`.

* Approval relay (`approve_server.py`, runs on your public host behind
  nginx/TLS): a blind relay. It registers endpoints only while a request
  is pending, serves the approval page, relays E2EE ciphertext to the
  already-open WSS channel. Registration requires a PSK.

* MCP server (`mcp_server.py serve`, runs as you): thin forwarder over a
  Unix socket + desktop notifications. No secrets, no privileges.

MCP tools (stdio):
  sudo_run(command, reason, timeout_s, secret_vars)  Ask, then run as root.
  sudo_status()                                      Daemon health, grants.
  request_approval(title, reason, secret_vars)       Ask, run nothing.
  approval_secrets(action, handle)                   List/revoke vault entries.

CLI (user side):
  mcp_server.py status            Daemon status + recent history.
  mcp_server.py history [-n N]    Recent completed requests.
  mcp_server.py cancel  [id|last] Cancel a pending request.
  mcp_server.py revoke  [list|all|auto|secrets|vault|<id>]  Grants, windows, retained secrets, vault.
  mcp_server.py secrets           Live vault entries (metadata only).

Other MCP servers integrate over the daemon socket with
safeapproval_client.py: request_approval(...) gates anything they need
gated, secret_store(...)/secret_fetch(handle) relays values between
processes (root RAM only, single-use, optional per-fetch approval) so
secrets never pass through chat or the agent's context.

How it works (URL approval, the default)
----------------------------------------
1. The agent calls sudo_run; the MCP server forwards it to the daemon.
2. The daemon registers the request with the approval server over WSS
   (PSK-authenticated) together with an ephemeral RSA public key and gets
   back a single-use token. Matrix gets only a short notice + link:
   https://approve.<host>/#/r/<token> (the token is a URL *fragment*: it
   never reaches any server log, referer or link-preview crawler).
3. You open the link, read command + reason + which named secrets the
   command will receive, type your sudo password, and approve. The
   browser encrypts {password, secrets} with the request's ephemeral key
   (RSA-OAEP + AES-256-GCM); the relay forwards ciphertext it cannot read.
4. The daemon verifies your password (PAM service sudo via pam_check — never
   stored, never logged, scrubbed from command output) and executes.
5. 👍/yes in Matrix are IGNORED for approval (the old channel's single-
   factor weakness); 👎/no on the message stays a deny-only emergency
   brake. Scope options: "once", or a time-limited window ("Zeitfenster"
   dropdown, 10/30/60 min) chosen on the page: "same command" (exact
   command re-runs), "all" (every sudo request auto-approved; denylist
   still applies, secret-var requests ride only on retained values) or
   "thumbs-up mode" (👍/yes in Matrix approves again, no password — for
   requests with declared secret vars only once their values were
   retained via the page checkbox, else they keep requiring the link).
   Retained values live in root RAM for the window (`revoke secrets`).
   All windows are announced in Matrix, expire on their own, and are
   revocable via `revoke auto`.

Legacy (pure-Matrix 👍/👎) mode still runs when approve_url is empty; set
fallback_matrix_approve to use it when the relay is unreachable.

Security model
--------------
- Approval requires possession (single-use URL token, short TTL, single
  endpoint registration, rate limits) AND knowledge (your sudo password,
  verified via PAM/pam_check). The bot's own messages are ignored; there are
  no local approval channels — a compromised user account cannot approve.
- The password and named secrets travel only inside per-request E2EE
  blobs; they never enter chat, agent context, the relay, or logs, and
  are scrubbed from captured stdout/stderr.
- The deployed daemon code is root-owned (install.sh). Denylist substrings
  are refused without asking. Commands run as root, minimal env, cwd=/.
- If the requesting client disconnects or you 👎, the request is cancelled
  before execution; a running command always runs to completion.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent

USER_DEFAULTS: dict = {
    "socket_path": "/run/safeapproval/agent.sock",
    "desktop_notify": True,
}

DAEMON_DEFAULTS: dict = {
    "webhooker_url": "http://localhost:8080",
    "bot_name": "mybot",
    "api_key_file": "/etc/safeapproval/api_key",
    "socket_path": "/run/safeapproval/agent.sock",
    "socket_group": "operator",    # group allowed to talk to the daemon
    "state_dir": "/var/lib/safeapproval",
    "poll_interval_s": 1.5,
    "wait_timeout_s": 600,          # how long to wait for 👍/👎
    "remind_after_s": 300,          # Matrix mention ping after this (0 = off)
    "remind_mxid": "",              # your MXID, mentioned so the ping pushes
    "command_timeout_s": 300,       # max runtime of the command itself
    "max_output_chars": 20000,      # stdout/stderr capture cap
    "max_pending": 5,               # refuse new requests beyond this many
    # --- v3 URL approval (approve_server.py relay) ---
    "approve_url": "",              # e.g. wss://approve.example.com/ws/v1/client
    "approve_psk_file": "/etc/safeapproval/approve_psk",
    "approve_user": "operator",     # account whose password approves
    "approve_ttl_s": 300,           # link lifetime; also the wait deadline
    "approve_remind_s": 180,        # Matrix mention ping (0 = off)
    "fallback_matrix_approve": False,  # allow legacy 👍 if relay is down
    "report_results": True,            # E2EE exit code + output to the page
    # scope kinds accepted from the approval page; anything else (or an
    # unknown kind) is downgraded to "once". "all" = auto-approve every
    # sudo request for the window, "thumbsup" = 👍/yes in Matrix approves
    # for the window — remove them here to forbid these modes entirely.
    "allow_scopes": ["same", "all", "thumbsup"],
    # --- cross-server secret relay ("vault", memory-only) ---
    "vault_ttl_s": 300,               # default lifetime of a stored value
    "vault_max_ttl_s": 3600,          # cap for a requested ttl
    "vault_max_entries": 16,          # concurrent entries
    "vault_max_value_chars": 65536,   # size cap per value
    "denylist": [
        "mkfs",
        "dd if=",
        ":() {",
        "rm -rf /",
        "rm -rf /*",
        "> /dev/sd",
        "shred /dev/",
    ],
}

RUN_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
}

APPROVE_WORDS = {
    "yes", "y", "yep", "yeah", "ok", "okay", "approve", "approved", "go", "sure",
    "ja", "bitte", "klar", "👍", "👍🏼", "👍🏽",
}
DENY_WORDS = {
    "no", "n", "nope", "deny", "denied", "abort", "cancel", "stop",
    "nein", "abbrechen", "ablehnen", "ablehne", "👎", "👎🏼", "👎🏽",
}

# Reactions on the request/reminder message itself also decide.
# Keys are normalized: U+FE0F (emoji variation selector, sent by e.g.
# Element as "👍️") is stripped before matching.
REACTION_APPROVE = {"👍", "👍🏼", "👍🏽", "👍🏾", "👍🏿", "✅", "✔"}
REACTION_DENY = {"👎", "👎🏼", "👎🏽", "👎🏾", "👎🏿", "❌", "✖", "🚫"}


def norm_emoji(key: str) -> str:
    return key.strip().replace("\ufe0f", "")


SECRET_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}$")


def normalize_secret_names(names) -> tuple[list[str], dict[str, str]]:
    """Explicitly declared secret variables — name + optional hint.

    Entries are plain names ("GIT_TOKEN"), "NAME: explanation" strings or
    {"name": ..., "hint": ...} dicts. $VAR references in the command are
    NOT auto-detected: only what the agent explicitly declares shows up
    as an input field on the approval page (shell locals like $rc would
    otherwise be mistaken for secrets). The hint tells the approver what
    value that variable is meant to receive; it travels unencrypted as
    page metadata, so it must never contain the secret itself.
    """
    out: list[str] = []
    hints: dict[str, str] = {}

    def add(n: object, hint: object = "") -> None:
        n = str(n or "").strip()
        if not SECRET_NAME_RE.fullmatch(n) or n in out:
            return
        out.append(n)
        h = re.sub(r"[\x00-\x1f\x7f]+", " ", str(hint or "")).strip()[:200]
        if h:
            hints[n] = h

    if isinstance(names, (list, tuple)):
        for n in names:
            if isinstance(n, dict):
                add(n.get("name"), n.get("hint"))
                continue
            head, sep, tail = str(n or "").partition(":")
            add(head, tail if sep else "")
    return out[:12], hints


def verify_login_password(user: str, password: str) -> bool:
    """Check a login password via the pam_check helper (PAM, service 'sudo').

    Runs as root only; the password goes through stdin (never argv, never
    stored). pam_check (small C helper, see pam_check.c) exits 0 ok / 2
    wrong / 3 unknown user / 4 pam error; anything but 0 means "wrong".
    """
    if not password or not user or len(password) > 1024:
        return False
    if any(c in password for c in "\n\r\x00") or any(
            c in user for c in "\n\r\x00:"):
        return False
    helper = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "pam_check")
    if not os.path.exists(helper):
        LOG.error("pam_check binary missing next to daemon: cannot verify "
                  "passwords — denying")
        return False
    try:
        proc = subprocess.run(
            [helper, user, "sudo"], input=password + "\n",
            capture_output=True, text=True, timeout=15, env=RUN_ENV)
        if proc.returncode != 0:
            LOG.info("password check denied for %s (exit %d)",
                     user, proc.returncode)
        return proc.returncode == 0
    except Exception:
        return False


# ---------------------------------------------------------------------------
# config
# ---------------------------------------------------------------------------


def utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_cfg(defaults: dict, env_var, default_path: str) -> dict:
    cfg = dict(defaults)
    names = (env_var,) if isinstance(env_var, str) else tuple(env_var)
    override = ""
    for name in names:
        override = os.environ.get(name, "")
        if override:
            break
    path = Path(override or default_path)
    if path.exists():
        try:
            user_cfg = json.loads(path.read_text())
        except Exception as exc:
            raise SystemExit(f"config error in {path}: {exc}") from exc
        if not isinstance(user_cfg, dict):
            raise SystemExit(f"config error in {path}: top level must be an object")
        cfg.update(user_cfg)
    return cfg


def load_user_config() -> dict:
    return _load_cfg(USER_DEFAULTS, ("SAFEAPPROVAL_CONFIG", "SUDOMCP_CONFIG"),
                     str(PROJECT_DIR / "config.json"))


def load_daemon_config() -> dict:
    return _load_cfg(DAEMON_DEFAULTS,
                     ("SAFEAPPROVAL_DAEMON_CONFIG", "SUDOMCP_DAEMON_CONFIG"),
                     "/etc/safeapproval/config.json")


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------


def normalize_command(command) -> list[str]:
    if isinstance(command, str):
        s = command.strip()
        if not s:
            raise ValueError("command must not be empty")
        return ["sh", "-c", s]
    if isinstance(command, (list, tuple)):
        if not command or not all(isinstance(x, str) and x.strip() for x in command):
            raise ValueError("command must be a non-empty list of strings")
        return [str(x) for x in command]
    raise ValueError("command must be a string or a list of strings")


def cmdline_of(argv: list[str]) -> str:
    if len(argv) >= 2 and argv[0] == "sh" and argv[1] == "-c":
        return argv[2]
    return " ".join(argv)


SCOPE_KINDS = ("same", "all", "thumbsup")


def allowed_scopes(cfg: dict) -> tuple[str, ...]:
    """Scope kinds this daemon accepts (config allow_scopes)."""
    allow = cfg.get("allow_scopes")
    if allow is None:
        return SCOPE_KINDS
    return tuple(k for k in SCOPE_KINDS if k in allow)


def parse_scope(raw, allow: tuple[str, ...]) -> tuple[str, int]:
    """Parse a page scope ("once" | "kind:minutes") -> (kind, minutes).

    Unknown or disallowed kinds collapse to ("once", 0); minutes are
    clamped to 1..60 (garbage -> 1). The relay validates the window list;
    this is the authoritative second check on the decrypted blob.
    """
    s = str(raw or "once")[:24]
    kind, _, mins = s.partition(":")
    if kind not in SCOPE_KINDS:
        return "once", 0
    if kind not in allow:
        return "once", 0
    try:
        minutes = min(max(1, int(mins)), 60)
    except ValueError:
        minutes = 1
    return kind, minutes


def parse_reply(raw: str) -> tuple[str | None, bool]:
    """Parse a human reply into (decision, had_extra_words).

    decision is "approve" | "deny" | None (not a decision).
    """
    text = (raw or "").strip().strip("`").strip().replace("\ufe0f", "")
    if not text:
        return None, False
    words = [w.lower().rstrip("!.") for w in text.split()]
    first = words[0]
    if first in APPROVE_WORDS:
        return "approve", len(text.split()) > 1
    if first in DENY_WORDS:
        return "deny", False
    # Fallback: a decision keyword anywhere in the message.
    if any(w in APPROVE_WORDS for w in words):
        return "approve", False
    if any(w in DENY_WORDS for w in words):
        return "deny", False
    return None, False


def cap(text: str | None, limit: int) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [truncated {len(text) - limit} more chars]"


def desktop_notify(enabled: bool, title: str, body: str) -> None:
    if not enabled or not shutil.which("notify-send"):
        return
    try:
        subprocess.Popen(
            ["notify-send", "-u", "critical", title, body],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def log(msg: str) -> None:
    print(f"[{utc_stamp()}] {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# webhooker (Matrix) client — stdlib only, used by the daemon
# ---------------------------------------------------------------------------


class Webhooker:
    """Tiny stdlib client for MatrixWebhooker."""

    def __init__(self, cfg: dict):
        self.base = cfg["webhooker_url"].rstrip("/")
        key_path = Path(cfg["api_key_file"])
        if not key_path.exists():
            raise RuntimeError(f"api key file not found: {key_path}")
        self.key = key_path.read_text().strip()
        if not self.key:
            raise RuntimeError(f"api key file is empty: {key_path}")
        self.bot_user: str | None = None

    def _req(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"X-API-Key": self.key,
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read().decode())

    def health(self) -> dict:
        return self._req("GET", "/health")

    def me(self) -> dict:
        d = self._req("GET", "/me")
        self.bot_user = d.get("user")
        return d

    def send(self, text: str, html_body: str | None = None,
             msgtype: str = "m.text") -> dict:
        body: dict = {"text": text, "msgtype": msgtype}
        if html_body:
            body["html"] = html_body
        return self._req("POST", "/webhook", body)

    def send_notice(self, text: str) -> str | None:
        """Post an m.notice; returns its event_id (or None on failure)."""
        try:
            return self.send(text, msgtype="m.notice").get("event_id")
        except Exception:
            return None

    def edit_notice(self, event_id: str | None, text: str) -> None:
        """Edit a previous notice in place (m.replace via the webhooker's
        'edit' field). No-op without an event_id."""
        if not event_id:
            return
        try:
            self._req("POST", "/webhook", {"text": text,
                                           "msgtype": "m.notice",
                                           "edit": event_id})
        except Exception:
            pass

    def messages(self, room_id: str, limit: int = 25) -> list[dict]:
        q = urllib.parse.quote(room_id, safe="")
        return self._req("GET", f"/rooms/{q}/messages?limit={limit}").get("messages", [])


# ---------------------------------------------------------------------------
# root daemon
# ---------------------------------------------------------------------------


class ClientGone(Exception):
    """The requesting MCP client disconnected."""


class PendingRequest:
    def __init__(self, request_id: str, argv: list[str], reason: str,
                 timeout_s, secret_names: list[str] | None = None,
                 secret_hints: dict[str, str] | None = None,
                 purpose: str = "exec", title: str = ""):
        self.id = request_id
        self.argv = argv
        self.reason = reason
        self.timeout_s = timeout_s
        self.secret_names = secret_names or []
        self.secret_hints = secret_hints or {}
        # "exec"  — sudo_run: approval gates a root command execution
        # "approve" — approval only (other MCP servers gating anything they
        #             need gated, secret retrievals): nothing is executed,
        #             the result is the verdict itself
        self.purpose = purpose
        # display text for approval-only requests (no command exists)
        self.title = title
        # process that asked for this (unix socket peer, best effort)
        self.caller = ""
        # richer SOCKET-VERIFIED identity of the requesting process
        # (comm+pid+uid+exe+cmdline via SO_PEERCRED) — shown to the human;
        # unlike title/reason the client cannot forge this field
        self.requester = ""
        self.ts = utc_stamp()
        self.cancel = threading.Event()
        # base64url SPKI of the page's ephemeral result key (set from the
        # approval blob when the page supports the E2EE result channel)
        self.result_ek = ""
        # auto-run web view (no approval page): AES key held only here,
        # URL contains the token + the key as fragment for the human
        self.auto_view_key: bytes | None = None
        self.auto_view_url = ""

    @property
    def tag(self) -> str:
        """Human-facing label for notices: sudo command vs bare approval."""
        return "sudo" if self.purpose == "exec" else "approval"


def new_request_id(prefix: str = "s") -> str:
    return (prefix + "-" + datetime.now().strftime("%Y%m%d-%H%M%S")
            + "-" + os.urandom(2).hex())


class Daemon:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.wh = Webhooker(cfg)
        self.state = Path(cfg["state_dir"])
        self.state.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.pending: dict[str, PendingRequest] = {}
        self.claimed: set[str] = set()   # Matrix event ids already acted on
        self.last_id: str | None = None
        # v3: approval relay channel
        self.channel = None
        self.channel_error: str | None = None
        if (cfg.get("approve_url") or "").strip():
            try:
                import approve_client
                psk = Path(cfg["approve_psk_file"]).read_text().strip()
                if not psk:
                    raise RuntimeError(f"empty psk file: "
                                       f"{cfg['approve_psk_file']}")
                self.channel = approve_client.ApproveChannel(
                    cfg["approve_url"].strip(), psk,
                    client_label=f"safeapproval@{socket.gethostname()}",
                    log=log)
                self.channel.start()
            except Exception as exc:
                self.channel = None
                self.channel_error = str(exc)
                log(f"approve channel unavailable: {exc}")
        # "same command for N minutes" grants (memory-only, root daemon)
        self.grants: dict[str, dict] = {}
        # time-limited modes from the approval page (memory-only):
        # auto_all: {"password": str, "expires": float} — every sudo request
        #           runs unattended (denylist + secret requests still ask)
        # thumbsup: {"expires": float} — 👍/yes in Matrix approves again
        # secret_store: {"values": {NAME: value}, "expires": float} —
        #           entered secret-var values kept for the window so later
        #           requests declaring the same names can ride the window
        self.auto_all: dict | None = None
        self.thumbsup: dict | None = None
        self.secret_store: dict | None = None
        # cross-server secret relay (memory-only): one MCP server stores a
        # value and gets a handle; another fetches the value by handle
        # (optionally gated by an approval round). Values live only in root
        # RAM, expire, are single-use by default — and never pass through
        # chat or the agent's context.
        self.vault: dict[str, dict] = {}

    # -- history ----------------------------------------------------------

    def append_history(self, entry: dict) -> None:
        p = self.state / "history.jsonl"
        with open(p, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        os.chmod(p, 0o600)

    def tail_history(self, n: int = 10) -> list[dict]:
        p = self.state / "history.jsonl"
        if not p.exists():
            return []
        out = []
        for line in p.read_text().splitlines()[-n:]:
            try:
                out.append(json.loads(line))
            except Exception:
                pass
        return list(reversed(out))

    # -- Matrix -----------------------------------------------------------

    def announce_text(self, request_id: str, cmd: str,
                      reason: str, requester: str = "") -> tuple[str, str]:
        esc = html.escape
        who = (f"requested by (socket-verified): {requester}\n" if requester
               else "")
        who_html = (f"requested by <b>socket-verified</b>: "
                    f"<code>{esc(requester)}</code><br>" if requester else "")
        plain = (
            f"🔐 sudo request {request_id}\n"
            f"command: {cmd}\n"
            + who +
            f"reason: {reason or '-'}\n"
            "React 👍 on this message to approve · 👎 to deny\n"
            "(or reply: yes / no)"
        )
        body = (
            f"🔐 <b>sudo request</b> <code>{esc(request_id)}</code><br>"
            f"command: <code>{esc(cmd)}</code><br>"
            + who_html +
            f"<i>reason: {esc(reason or '-')}</i><br>"
            "React <b>👍</b> on this message to approve, <b>👎</b> to deny "
            "(or reply <b>yes</b>/<b>no</b>)."
        )
        return plain, body

    def send_reminder(self, p: PendingRequest) -> str | None:
        cfg = self.cfg
        esc = html.escape
        cmd = cmdline_of(p.argv)
        mxid = (cfg.get("remind_mxid") or "").strip()
        left = max(0, int(float(cfg["wait_timeout_s"])
                          - float(cfg.get("remind_after_s") or 0)))
        mention = f"{mxid} " if mxid else ""
        html_mention = (f'<a href="https://matrix.to/#/{esc(mxid)}">{esc(mxid)}</a> '
                        if mxid else "")
        try:
            resp = self.wh.send(
                f"🚨 {mention}sudo request {p.id} is still waiting: {cmd}\n"
                f"Reply 👍/yes or 👎/no — it expires in {left}s.",
                html_body=(
                    f"🚨 {html_mention}<b>sudo {esc(p.id)}</b> still waiting: "
                    f"<code>{esc(cmd)}</code><br>"
                    f"Reply 👍/👎 — expires in {left}s."
                ),
            )
            log(f"{p.id}: reminder ping sent")
            return resp.get("event_id")
        except Exception as exc:
            log(f"{p.id}: reminder ping failed: {exc}")
            return None

    def wait_matrix(self, p: PendingRequest, room_id: str, since_ts_ms: int,
                    deadline: float, remind_at: float | None, emit,
                    watch_ids: set[str], deny_only: bool = False,
                    approve_hint=None, remind=None
                    ) -> tuple[str | None, str | None]:
        """Poll the room for a decision. Returns (decision, actor) or (None, None).

        Decisions: a text reply (yes/no/…), or a 👍/👎 reaction on one of
        watch_ids (this request's announcement or reminder message).
        In deny_only mode (URL approval) approvals via chat are refused —
        only 👎/no acts, and approve_hint() may explain where to go instead.
        Raises ClientGone if the requesting client disconnects (emit fails).
        """
        interval = float(self.cfg["poll_interval_s"])
        while not p.cancel.is_set():
            try:
                for m in self.wh.messages(room_id, limit=25):
                    if m.get("sender") == self.wh.bot_user:
                        continue
                    ts = m.get("ts") or 0
                    if ts < since_ts_ms - 3000:
                        continue
                    if m.get("type") == "m.reaction":
                        if m.get("reacts_to") not in watch_ids:
                            continue  # reaction to some other message
                        rkey = norm_emoji(m.get("key") or "")
                        if rkey in REACTION_APPROVE:
                            decision = "approve"
                        elif rkey in REACTION_DENY:
                            decision = "deny"
                        else:
                            continue
                    else:
                        decision, _ = parse_reply(m.get("body", ""))
                        if decision is None:
                            continue
                    # One decision event approves/denies exactly one request.
                    key = (m.get("event_id")
                           or f"{ts}:{m.get('sender')}:{m.get('body') or m.get('key')}")
                    with self.lock:
                        if key in self.claimed:
                            continue
                        self.claimed.add(key)
                        if len(self.claimed) > 500:
                            self.claimed.clear()
                    if deny_only and decision == "approve":
                        if not getattr(p, "hinted", False) \
                                and approve_hint is not None:
                            p.hinted = True
                            try:
                                approve_hint()
                            except Exception:
                                pass
                        continue  # chat cannot approve URL-mode requests
                    return decision, m.get("sender")
            except Exception:
                pass  # webhooker hiccup; retry on the next tick
            now = time.monotonic()
            if (remind_at is not None and not getattr(p, "reminded", False)
                    and now >= remind_at):
                p.reminded = True
                rid = (remind or self.send_reminder)(p)
                if rid:
                    watch_ids.add(rid)
                emit({"event": "reminding", "request_id": p.id})
            if now >= deadline:
                return None, None
            time.sleep(interval)
        return "cancelled", None

    # -- main flow ----------------------------------------------------------

    def run_flow(self, p: PendingRequest, emit) -> dict:
        cfg = self.cfg
        t0 = time.monotonic()
        cmd = cmdline_of(p.argv) or p.title or "(approval request)"

        def result(extra: dict) -> dict:
            out = {"request_id": p.id, "command": cmd,
                   "duration_s": round(time.monotonic() - t0, 2)}
            out.update(extra)
            return out

        joined = " ".join(p.argv)
        if p.purpose == "exec":
            for pattern in cfg.get("denylist") or []:
                if pattern and pattern in joined:
                    log(f"{p.id}: refused by denylist pattern {pattern!r}")
                    return result({
                        "ok": False, "status": "refused_by_policy",
                        "detail": f"command matches denylist pattern "
                                  f"{pattern!r} — denied without asking. Fix "
                                  "the command or adjust the denylist in "
                                  "/etc/safeapproval/config.json.",
                    })

        # time-limited "approve everything" window (enabled on the approval
        # page): run without a new approval round; the denylist check above
        # always applies, secret-var requests ride only on retained values
        # from the page checkbox (else auto_all_hit says None → ask).
        auto = self.auto_all_hit(p)
        if auto is not None:
            log(f"{p.id}: auto-approve window active — running without "
                f"asking")
            if p.purpose != "exec":
                # approval-only request riding the window: no command, no
                # output view — just record the verdict
                self.wh.send_notice(
                    f"⚡ approval {p.id} auto-approved (time window): "
                    f"{cap(cmd, 300)}")
                return self._finish_approval(
                    p, result, auto,
                    approver="auto-approve window (password verified)",
                    scope="auto-all", source="auto-all")
            # No approval page exists on this path. An E2EE *view* is
            # registered on the relay instead (command + full output,
            # sealed to a key that travels in the URL fragment only); the
            # room message stays one short line + link and is EDITED to
            # the outcome when the command finishes.
            view_url = self.open_auto_view(p, cmd)
            note = (f"⚡ sudo {p.id} auto-approved (time window): "
                    f"{cap(cmd, 160 if view_url else 900)}")
            if p.reason:
                note += f" — reason: {cap(p.reason, 200)}"
            if view_url:
                note += f"\n🔍 {view_url}"
            note_evt = self.wh.send_notice(note)
            with self.lock:
                win_pw = (self.auto_all or {}).get("password", "")
            return self.execute(p, result, auto,
                                approver="auto-approve window "
                                         "(password verified)",
                                password=win_pw,
                                scope="auto-all"
                                      + ("+secrets" if auto else ""),
                                source="auto-all",
                                notice_event=note_evt)

        # v3: URL approval via the relay is the default path.
        if self.channel is not None:
            return self.run_flow_url(p, emit, result, cmd)
        if (cfg.get("approve_url") or "").strip():
            if not cfg.get("fallback_matrix_approve"):
                return result({
                    "ok": False, "status": "channel_down",
                    "detail": "approval relay unavailable"
                              + (f" ({self.channel_error})"
                                 if self.channel_error else "")
                              + " and fallback_matrix_approve is off — "
                                "no approval channel is active."})
            log(f"{p.id}: relay unavailable — legacy Matrix approval")
        return self.run_flow_matrix(p, emit, result, cmd)

    # -- execution ----------------------------------------------------------

    def open_auto_view(self, p: PendingRequest, cmd: str) -> str:
        """Register a web view for a window-auto-approved run on the
        relay. Returns the human URL ('' if unavailable — chat falls back
        to carrying the command itself). The AES view key never leaves
        this process except via the URL fragment the human receives."""
        if not self.cfg.get("report_results", True):
            return ""
        ch = self.channel
        if ch is None or not ch.connected:
            return ""
        try:
            import approve_client
            ttl = max(60, int(self.cfg.get("approve_ttl_s", 300)))
            url, vkey = ch.register_auto(p.id, cmd, p.reason or "", ttl)
            p.auto_view_key = vkey
            p.auto_view_url = url
            return url
        except Exception as exc:
            log(f"{p.id}: auto-view registration failed: {exc}")
            return ""

    def execute(self, p: PendingRequest, result, secrets_d: dict,
                approver: str, password: str = "", scope: str = "once",
                source: str = "url",
                notice_event: str | None = None) -> dict:
        cfg = self.cfg
        cmd = cmdline_of(p.argv)
        timeout = int(p.timeout_s or cfg["command_timeout_s"])
        env = dict(RUN_ENV)
        env.update(secrets_d)
        log(f"{p.id}: approved ({approver}), running as uid={os.getuid()}")

        def edited_notice(sym: str, detail: str) -> str:
            t = (f"⚡ sudo {p.id} auto-approved (time window) → {sym} "
                 f"{detail}\n{cap(cmd, 160 if p.auto_view_url else 900)}")
            if p.reason:
                t += f"\nreason: {cap(p.reason, 200)}"
            if p.auto_view_url:
                t += f"\n🔍 {p.auto_view_url}"
            return t

        if getattr(p, "result_ek", "") or p.auto_view_key is not None:
            # page/view awaits the final result: extend its hold
            try:
                if self.channel and self.channel.connected:
                    self.channel.report(p.id, "executing")
            except Exception:
                pass
        try:
            proc = subprocess.run(p.argv, capture_output=True, text=True,
                                  timeout=timeout, cwd="/", env=env)
        except subprocess.TimeoutExpired:
            self.append_history({"ts": utc_stamp(), "id": p.id, "command": cmd,
                                 "reason": p.reason, "status": "timeout",
                                 "approver": approver, "scope": scope,
                                 "source": source})
            if notice_event:
                self.wh.edit_notice(
                    notice_event,
                    edited_notice("⏱", f"timed out after {timeout}s"))
            else:
                self.wh.send_notice(
                    f"⏱ sudo {p.id} timed out after {timeout}s")
            self._send_page_result(p, {"status": "timeout", "command": cmd,
                                       "exit_code": None,
                                       "stdout": "",
                                       "stderr": f"timed out after {timeout}s"})
            return result({"ok": False, "status": "timeout",
                           "detail": f"command timed out after {timeout}s",
                           "approver": approver})
        except Exception as exc:
            if notice_event:
                self.wh.edit_notice(
                    notice_event,
                    edited_notice("❌", f"error: {str(exc)[:300]}"))
            self._send_page_result(p, {"status": "error", "command": cmd,
                                       "exit_code": None, "stdout": "",
                                       "stderr": str(exc)[:2000]})
            return result({"ok": False, "status": "error", "detail": str(exc),
                           "approver": approver})

        ok = proc.returncode == 0
        self.append_history({"ts": utc_stamp(), "id": p.id, "command": cmd,
                             "reason": p.reason, "status": "done",
                             "exit_code": proc.returncode, "approver": approver,
                             "scope": scope, "source": source})
        if notice_event:
            self.wh.edit_notice(
                notice_event,
                edited_notice("✅" if ok else "❌",
                              f"exit {proc.returncode}"))
        else:
            self.wh.send_notice(
                f"{'✅' if ok else '❌'} sudo {p.id} finished: exit "
                f"{proc.returncode}")
        log(f"{p.id}: done, exit {proc.returncode}")
        limit = int(cfg["max_output_chars"])
        out = self.scrub(cap(proc.stdout, limit), secrets_d, password)
        err = self.scrub(cap(proc.stderr, limit), secrets_d, password)
        summary = {"status": "done", "command": cmd,
                   "exit_code": proc.returncode,
                   "stdout": cap(out, 3500),
                   "stderr": cap(err, 3500)}
        if p.auto_view_key is not None:
            # the auto-run view is the output store — show everything
            # (secret values already scrubbed), not the short chat digest
            big = int(cfg.get("auto_view_max_chars", 200000))
            summary["stdout"] = cap(out, big)
            summary["stderr"] = cap(err, big)
            summary["approver"] = approver
            summary["scope"] = scope
        self._send_page_result(p, summary)
        return result({
            "ok": ok, "status": "done", "approver": approver, "scope": scope,
            "exit_code": proc.returncode, "stdout": out, "stderr": err,
        })

    def _send_page_result(self, p: PendingRequest, summary: dict) -> None:
        """Push an E2EE execution summary to the approval page, sealed to
        the page's ephemeral result key; the relay stores ciphertext only.
        Window-auto-approved runs use the AES view key instead (no page
        keypair exists on that path)."""
        ek = getattr(p, "result_ek", "")
        vkey = getattr(p, "auto_view_key", None)
        if (not ek and not vkey) or not self.cfg.get("report_results", True):
            return
        try:
            import approve_client
            ch = self.channel
            if not ch or not ch.connected:
                return
            status = "done" if summary.get("exit_code") == 0 else "error"
            if vkey is not None:
                ch.report(p.id, status,
                          payload=approve_client.seal_view(vkey, summary))
                ch.done(p.id)
                p.auto_view_key = None
            else:
                ch.report(p.id, status,
                          payload=approve_client.seal_payload(ek, summary))
        except Exception as exc:
            log(f"{p.id}: page result push failed: {exc}")

    # -- "same command for N minutes" grants --------------------------------

    @staticmethod
    def grant_key(argv: list[str]) -> str:
        return hashlib.sha256(json.dumps(list(argv)).encode()).hexdigest()

    def sweep_grants(self) -> None:
        now = time.time()
        with self.lock:
            for k in [k for k, g in self.grants.items()
                      if g["expires"] < now]:
                self.grants.pop(k, None)
            if self.auto_all and self.auto_all["expires"] < now:
                self.auto_all = None
                log("auto-approve window expired")
            if self.thumbsup and self.thumbsup["expires"] < now:
                self.thumbsup = None
                log("thumbs-up mode window expired")
            if self.secret_store and self.secret_store["expires"] < now:
                self.secret_store = None
                log("retained-secrets window expired")

    def grant_list(self) -> list[dict]:
        self.sweep_grants()
        now = time.time()
        with self.lock:
            out = []
            if self.auto_all:
                out.append({"id": "auto-all",
                            "command": "⚡ ALL sudo requests (auto-approve "
                                       "window)",
                            "expires_in_s": max(
                                0, int(self.auto_all["expires"] - now))})
            if self.thumbsup:
                out.append({"id": "thumbsup",
                            "command": "👍 Matrix thumbs-up mode (no password)",
                            "expires_in_s": max(
                                0, int(self.thumbsup["expires"] - now))})
            if self.secret_store:
                names = " ".join("$" + n
                                 for n in sorted(self.secret_store["values"]))
                out.append({"id": "secret-store",
                            "command": f"🔒 retained secrets {names}",
                            "expires_in_s": max(
                                0, int(self.secret_store["expires"] - now))})
            out.extend({"id": k[:8], "command": g["label"],
                        "expires_in_s": max(0, int(g["expires"] - now))}
                       for k, g in self.grants.items())
            return out

    def grant_revoke(self, arg: str) -> dict:
        self.sweep_grants()
        arg = (arg or "all").strip()
        if arg in ("vault", "vault-all"):
            return self.vault_revoke("all")
        window_args = ("all", "auto", "auto-all", "thumbsup")
        with self.lock:
            n = 0
            if arg == "all":
                n += len(self.grants)
                self.grants.clear()
            if arg in ("all", "auto", "auto-all") and self.auto_all:
                self.auto_all = None
                n += 1
            if arg in ("all", "auto", "thumbsup") and self.thumbsup:
                self.thumbsup = None
                n += 1
            if arg in ("all", "auto", "secrets", "secret-store") \
                    and self.secret_store:
                self.secret_store = None
                n += 1
            if arg not in window_args + ("secrets", "secret-store"):
                hits = [k for k in self.grants if k.startswith(arg)]
                if len(hits) != 1:
                    return {"ok": False,
                            "detail": f"grant {arg!r} not unique/unknown "
                                      f"({len(hits)} hits)"}
                self.grants.pop(hits[0], None)
                n += 1
            return {"ok": True, "revoked": n}

    # -- time-limited scopes (all / thumbsup) --------------------------------

    def start_auto_all(self, p: PendingRequest, minutes: int,
                       password: str) -> None:
        with self.lock:
            self.auto_all = {"password": password,
                             "expires": time.time() + minutes * 60}
        log(f"{p.id}: auto-approve ALL enabled for {minutes} min")
        self.wh.send_notice(
            f"⚡ sudo {p.id}: auto-approve ALL sudo requests enabled for "
            f"{minutes} min (denylist + secret requests still ask). "
            f"Revoke: python3 mcp_server.py revoke auto")

    def start_thumbsup(self, p: PendingRequest, minutes: int) -> None:
        with self.lock:
            self.thumbsup = {"expires": time.time() + minutes * 60}
        log(f"{p.id}: thumbs-up mode enabled for {minutes} min")
        self.wh.send_notice(
            f"👍 sudo {p.id}: thumbs-up mode enabled for {minutes} min — "
            f"👍/yes in Matrix now approves sudo requests WITHOUT password. "
            f"Revoke: python3 mcp_server.py revoke auto")

    def thumbsup_active(self) -> bool:
        with self.lock:
            return bool(self.thumbsup
                        and self.thumbsup["expires"] >= time.time())

    # -- retained secret values (page checkbox "Secrets ... behalten") ------

    def store_secrets(self, p: PendingRequest, secrets_d: dict,
                      minutes: int) -> None:
        """Keep the entered secret-var values in root RAM for the window.

        Merged into any live store (names added/updated, window extended);
        later requests whose declared names are fully covered may then
        ride the auto-approve/thumbs-up window instead of asking.
        """
        if not secrets_d:
            return
        with self.lock:
            store = self.secret_store
            if not store or store["expires"] < time.time():
                store = {"values": {}, "expires": 0.0}
                self.secret_store = store
            store["values"].update(secrets_d)
            store["expires"] = max(store["expires"],
                                   time.time()) + minutes * 60
            names = " ".join("$" + n for n in sorted(store["values"]))
            left = int((store["expires"] - time.time()) / 60)
        log(f"{p.id}: retained {len(secrets_d)} secret value(s) "
            f"for {left} min")
        self.wh.send_notice(
            f"🔒 sudo {p.id}: secret values ({names}) retained for {left} "
            f"min — later requests using them run without asking again. "
            f"Revoke: python3 mcp_server.py revoke secrets")

    def retained_secrets(self, p: PendingRequest) -> dict | None:
        """Values covering every declared secret name of p, else None.

        Empty requests (no secret vars) are trivially covered with {}.
        """
        if not p.secret_names:
            return {}
        self.sweep_grants()
        with self.lock:
            store = self.secret_store
        if not store or store["expires"] < time.time():
            return None
        vals = store["values"]
        if all(n in vals for n in p.secret_names):
            return {n: vals[n] for n in p.secret_names}
        return None

    def auto_all_hit(self, p: PendingRequest) -> dict | None:
        """Secrets to run with if a live auto-approve window covers p,
        else None (ask on the page).

        Requests with secret vars ride only on retained values (page
        checkbox, full name coverage) — the stored password can never
        stand in for values only the approver knows. A changed login
        password drops the window (same defence as command grants).
        """
        retained = self.retained_secrets(p) if p.secret_names else {}
        if p.secret_names and retained is None:
            return None
        with self.lock:
            win = self.auto_all
        if not win or win["expires"] < time.time():
            return None
        if not verify_login_password(self.cfg["approve_user"],
                                     win["password"]):
            log("auto-approve window: password no longer valid — dropping")
            self.wh.send_notice(
                "⚠ auto-approve window dropped: login password no longer "
                "valid")
            with self.lock:
                if self.auto_all is win:
                    self.auto_all = None
            return None
        return retained or {}

    def store_grant(self, gkey: str, password: str, secrets_d: dict,
                    minutes: int, label: str) -> None:
        with self.lock:
            self.grants[gkey] = {"password": password,
                                 "secrets": dict(secrets_d),
                                 "expires": time.time() + minutes * 60,
                                 "label": label[:300]}
        log(f"grant stored for {minutes} min: {label[:80]!r}")

    @staticmethod
    def scrub(text: str, secrets_d: dict, password: str) -> str:
        """Remove injected secrets/password from captured output."""
        vals = [password] + [v for v in secrets_d.values()
                             if isinstance(v, str)]
        for v in sorted({v for v in vals if v and len(v) >= 3},
                        key=len, reverse=True):
            text = text.replace(v, "[REDACTED]")
        return text

    # -- cross-server secret relay ("vault") ---------------------------------
    #
    # Integration point for OTHER MCP servers: one process stores an opaque
    # value and receives a handle; another process fetches the value by
    # handle (optionally only after a fresh approval round on the approval
    # page). The value moves daemon→process over the agent socket only —
    # never through chat, never into the agent's context, never into logs
    # or history (those carry labels/metadata only).

    def sweep_vault(self) -> None:
        now = time.time()
        with self.lock:
            for h in [h for h, e in self.vault.items() if e["expires"] < now]:
                self.vault.pop(h, None)
                log(f"vault: {h} expired")

    def vault_store(self, msg: dict, caller: str) -> dict:
        cfg = self.cfg
        value = msg.get("value")
        if not isinstance(value, str) or not value:
            return {"ok": False, "status": "error",
                    "detail": "value must be a non-empty string"}
        if len(value) > int(cfg.get("vault_max_value_chars") or 65536):
            return {"ok": False, "status": "error",
                    "detail": "value too large for the vault"}
        label = re.sub(r"[\x00-\x1f\x7f]+", " ",
                       str(msg.get("label") or "secret")).strip()[:120]
        ttl = msg.get("ttl_s")
        try:
            ttl = float(cfg.get("vault_ttl_s") or 300) if ttl in (None, "") \
                else min(max(float(ttl), 5.0),
                         float(cfg.get("vault_max_ttl_s") or 3600))
        except (TypeError, ValueError):
            ttl = float(cfg.get("vault_ttl_s") or 300)
        one_time = bool(msg.get("one_time", True))
        require = bool(msg.get("require_approval", False))
        # optional caller binding: regex matched against the fetcher's
        # 'comm(pid,uid)' — handles are bearer tokens otherwise, and the
        # socket group may include more processes than intended (e.g. an
        # agent shell running as the same user).
        allowed = str(msg.get("allowed_caller") or "").strip()[:200]
        if allowed:
            try:
                re.compile(allowed)
            except re.error as exc:
                return {"ok": False, "status": "error",
                        "detail": f"allowed_caller is not a valid regex: "
                                  f"{exc}"}
        self.sweep_vault()
        with self.lock:
            if len(self.vault) >= int(cfg.get("vault_max_entries") or 16):
                return {"ok": False, "status": "error",
                        "detail": "vault is full — wait for entries to "
                                  "expire or revoke them "
                                  "('mcp_server.py revoke vault all')"}
            handle = "sec-" + os.urandom(8).hex()
            self.vault[handle] = {
                "value": value, "label": label,
                "expires": time.time() + ttl, "created": utc_stamp(),
                "reads": 0, "one_time": one_time,
                "require_approval": require, "allowed_caller": allowed,
                "stored_by": caller, "fetched_by": "",
            }
        log(f"vault: stored {handle} ({label!r}, {int(ttl)}s, "
            f"one_time={one_time}, approval={require}"
            + (f", caller~/{allowed}/" if allowed else "")
            + f") by {caller}")
        return {"ok": True, "status": "stored", "handle": handle,
                "label": label, "ttl_s": int(ttl), "one_time": one_time,
                "require_approval": require, "allowed_caller": allowed}

    def caller_allowed(self, entry: dict, caller: str) -> bool:
        """Fetch-time caller binding (see vault_store.allowed_caller).
        Unresolvable peer labels ('unknown') never satisfy a binding."""
        allowed = entry.get("allowed_caller") or ""
        if not allowed:
            return True
        if caller == "unknown":
            return False
        try:
            return bool(re.search(allowed, caller))
        except re.error:
            return False

    def vault_entry(self, handle: str) -> dict | None:
        self.sweep_vault()
        with self.lock:
            e = self.vault.get(handle)
            return dict(e) if e else None

    def vault_take(self, handle: str, caller: str, reason: str) -> dict:
        """Release (and usually consume) one vault entry. Call only after
        any required approval round passed."""
        with self.lock:
            e = self.vault.get(handle)
            if e is None or e["expires"] < time.time():
                return {"ok": False, "status": "not_found",
                        "detail": f"no live vault entry {handle!r} (unknown, "
                                  "expired, or already used)"}
            if e["one_time"]:
                self.vault.pop(handle, None)
            else:
                e["reads"] += 1
                e["fetched_by"] = caller
        self.append_history({"ts": utc_stamp(), "id": handle,
                             "kind": "secret",
                             "command": f"secret '{e['label']}'",
                             "reason": cap(reason, 300),
                             "status": "fetched", "approver": caller,
                             "source": "vault"})
        log(f"vault: {handle} fetched by {caller}"
            + (" (one-time, dropped)" if e["one_time"] else ""))
        return {"ok": True, "status": "fetched", "value": e["value"],
                "label": e["label"], "one_time": e["one_time"]}

    def vault_list(self) -> list[dict]:
        """Metadata only — values are never listed, to anyone."""
        self.sweep_vault()
        now = time.time()
        with self.lock:
            return [{"handle": h, "label": e["label"],
                     "expires_in_s": max(0, int(e["expires"] - now)),
                     "one_time": e["one_time"],
                     "require_approval": e["require_approval"],
                     "allowed_caller": e.get("allowed_caller", ""),
                     "reads": e["reads"], "created": e["created"],
                     "stored_by": e["stored_by"],
                     "fetched_by": e["fetched_by"]}
                    for h, e in self.vault.items()]

    def vault_revoke(self, handle: str) -> dict:
        handle = (handle or "all").strip()
        self.sweep_vault()
        with self.lock:
            if handle == "all":
                n = len(self.vault)
                self.vault.clear()
                return {"ok": True, "revoked": n}
            hits = [h for h in self.vault if h.startswith(handle)]
            if len(hits) != 1:
                return {"ok": False,
                        "detail": f"vault entry {handle!r} not unique/"
                                  f"unknown ({len(hits)} hits)"}
            self.vault.pop(hits[0], None)
            return {"ok": True, "revoked": 1, "handle": hits[0]}

    # -- approval-only verdict -------------------------------------------------

    def _finish_approval(self, p: PendingRequest, result, secrets_d: dict,
                         approver: str, scope: str, source: str) -> dict:
        """Approval-only request (other MCP servers gating anything they
        need gated): record the verdict and return it — nothing runs."""
        self.append_history({"ts": utc_stamp(), "id": p.id,
                             "kind": "approval", "command": p.title,
                             "reason": p.reason, "status": "approved",
                             "approver": approver, "scope": scope,
                             "source": source, "caller": p.caller})
        log(f"{p.id}: approved (approval-only, via {approver})")
        out = {"ok": True, "status": "approved", "approver": approver,
               "scope": scope}
        if p.secret_names:
            # values the approver typed on the page: hand them to the
            # requesting process (the point of a prompted secret)
            out["secrets"] = {n: secrets_d.get(n, "")
                              for n in p.secret_names}
        return result(out)

    # -- URL approval (v3) ---------------------------------------------------

    def announce_url(self, p: PendingRequest, url: str,
                     ttl: int) -> tuple[str, str]:
        esc = html.escape
        kind_word = "sudo" if p.purpose == "exec" else "approval"
        subject = "command" if p.purpose == "exec" else "details"
        # 👍 approves only while a thumbs-up window is live AND the request
        # can run from it: secret-var requests need retained values (page
        # checkbox), otherwise only the link approves.
        if self.thumbsup_active() and (not p.secret_names
                                       or self.retained_secrets(p)
                                       is not None):
            deny_txt = ("👎 on this message = deny · 👍 APPROVES "
                        "right now (thumbs-up mode active)")
            deny_html = ("👎 on this message = deny · <b>👍 approves right "
                         "now</b> (thumbs-up mode active).")
        else:
            deny_txt = "👎 on this message = deny · 👍 is ignored here"
            deny_html = "👎 on this message = deny · 👍 is ignored here."
        who = (f"requested by (socket-verified): {p.requester}\n"
               if p.requester else "")
        who_html = (f"requested by <b>socket-verified</b>: "
                    f"<code>{esc(p.requester)}</code><br>"
                    if p.requester else "")
        plain = (
            f"🔐 {kind_word} request {p.id} — approval required\n"
            f"{url}\n"
            + who +
            f"The {subject} + reason will only be shown on the approval "
            "page; after that, your password (E2EE, not stored).\n"
            f"Expiry: {int(ttl / 60)} min · {deny_txt}"
        )
        body = (
            f"🔐 <b>{kind_word} request</b> <code>{esc(p.id)}</code><br>"
            f'<a href="{esc(url)}"><b>Approve in browser</b></a><br>'
            + who_html +
            f"<i>{subject} + reason only on the page · password required "
            f"(E2EE) · expires in {int(ttl / 60)} min</i><br>"
            f"{deny_html}"
        )
        return plain, body

    def run_flow_url(self, p: PendingRequest, emit, result, cmd: str) -> dict:
        cfg = self.cfg
        ch = self.channel
        ttl = int(cfg.get("approve_ttl_s") or 300)

        # "this command again" grant → password check, no new approval round
        # (command grants are meaningless for approval-only requests)
        gkey = self.grant_key(p.argv) if p.purpose == "exec" else ""
        self.sweep_grants()
        with self.lock:
            grant = self.grants.get(gkey) if gkey else None
        if grant:
            if verify_login_password(cfg["approve_user"], grant["password"]):
                log(f"{p.id}: active grant matches — running without "
                    f"a new approval")
                return self.execute(p, result, grant["secrets"],
                                    approver="stored grant",
                                    password=grant["password"],
                                    scope="grant", source="grant")
            log(f"{p.id}: grant password no longer valid — dropping grant")
            with self.lock:
                self.grants.pop(gkey, None)

        try:
            url, key = ch.register(p.id, cmd, p.reason, p.secret_names, ttl,
                                   secret_hints=p.secret_hints,
                                   requester=p.requester)
        except Exception as exc:
            if cfg.get("fallback_matrix_approve"):
                log(f"{p.id}: relay register failed ({exc}); "
                    f"falling back to legacy Matrix approval")
                return self.run_flow_matrix(p, emit, result, cmd)
            return result({"ok": False, "status": "channel_down",
                           "detail": f"approval relay unreachable: {exc}"})

        try:
            me = self.wh.me()
            plain, body_html = self.announce_url(p, url, ttl)
            sent = self.wh.send(plain, body_html)
            room_id = sent.get("room") or me.get("room")
            watch_ids = {sent.get("event_id")} - {None, ""}
            since_ts_ms = int(time.time() * 1000)
        except Exception as exc:
            ch.revoke(p.id)
            return result({"ok": False, "status": "error",
                           "detail": f"cannot announce in Matrix via "
                                     f"{cfg['webhooker_url']}: {exc}"})
        log(f"{p.id}: announced (URL approval) in {room_id}")
        emit({"event": "pending", "request_id": p.id, "command": cmd,
              "url": url})

        def hint() -> None:
            extra = (" — the secret values (" + ", ".join(p.secret_names) +
                     ") can only be entered there" if p.secret_names else "")
            self.wh.send_notice(
                f"🔐 {p.id}: approval only works via the link above "
                f"(including your password){extra} — 👍 no longer approves.")

        def remind_url(pend: PendingRequest) -> str | None:
            try:
                resp = self.wh.send(
                    f"🚨 {pend.id}: approval pending — "
                    f"{url}\nIt expires soon. 👎 = reject.")
                log(f"{pend.id}: URL reminder sent")
                return resp.get("event_id")
            except Exception as exc:
                log(f"{pend.id}: URL reminder failed: {exc}")
                return None

        deadline = time.monotonic() + ttl + 10  # slack past the relay TTL
        remind_after = float(cfg.get("approve_remind_s") or 0)
        remind_at = (time.monotonic() + remind_after
                     if remind_after > 0 else None)
        try:
            return self._wait_url_decision(p, ch, key, gkey, room_id,
                                           since_ts_ms, deadline, remind_at,
                                           emit, watch_ids, hint, remind_url,
                                           result, cmd)
        finally:
            ch.done(p.id)

    def _wait_url_decision(self, p, ch, key, gkey, room_id, since_ts_ms,
                           deadline, remind_at, emit, watch_ids, hint,
                           remind_url, result, cmd) -> dict:
        cfg = self.cfg

        def finish(status: str, extra: dict | None = None,
                   history: dict | None = None) -> dict:
            if history:
                self.append_history(history)
            out = {"ok": False, "status": status}
            out.update(extra or {})
            return result(out)

        while time.monotonic() < deadline:
            if p.cancel.is_set():
                ch.revoke(p.id)
                log(f"{p.id}: cancelled")
                return finish("cancelled",
                              {"detail": "request cancelled (client "
                                         "disconnected or 'cancel')"},
                              {"ts": utc_stamp(), "id": p.id, "command": cmd,
                               "reason": p.reason, "status": "cancelled"})
            ev = ch.wait(p.id, timeout=0.5)
            if ev is not None:
                op = ev.get("op")
                if op == "channel_down":
                    return finish("channel_down",
                                  {"detail": "approval relay connection "
                                             f"lost: {ev.get('detail')}"})
                if op == "expired":
                    self.wh.send_notice(f"⌛ {p.tag} {p.id} expired unused")
                    return finish("expired",
                                  {"detail": f"link unused; nobody approved "
                                             f"within {cfg['approve_ttl_s']}s"},
                                  {"ts": utc_stamp(), "id": p.id,
                                   "command": cmd, "reason": p.reason,
                                   "status": "expired", "source": "url"})
                if op == "decision":
                    log(f"{p.id}: page decision={ev.get('decision')!r} "
                        f"payload={'yes' if ev.get('payload') else 'no'} "
                        f"scope={ev.get('scope')!r}")
                    if ev.get("decision") == "deny":
                        self.wh.send_notice(f"🚫 {p.tag} {p.id} denied on "
                                            f"the approval page")
                        return finish("denied", {"approver": "approval page"},
                                      {"ts": utc_stamp(), "id": p.id,
                                       "command": cmd, "reason": p.reason,
                                       "status": "denied", "source": "url"})
                    verdict = self._consume_approval(p, key, ev, ch)
                    if verdict is None:
                        continue  # bad blob or wrong password — page retries
                    if (isinstance(verdict, tuple) and len(verdict) == 2
                            and verdict[0] == "denied"):
                        # ("denied", reason): crypto/identity failure
                        self.wh.send_notice(f"🚫 {p.tag} {p.id} rejected: "
                                            f"{verdict[1]}")
                        return finish("denied",
                                      {"detail": verdict[1],
                                       "approver": "approval page"})
                    password, secrets_d, kind, minutes, keep = verdict
                    scope_str = "once" if kind == "once" \
                        else f"{kind}:{minutes}"
                    if p.purpose != "exec" and kind != "once":
                        # no command runs here — a window scope chosen on an
                        # approval-only request would arm a sudo-wide window
                        # from a page that never showed a command: refuse it
                        log(f"{p.id}: scope {scope_str} requested on "
                            f"approval-only request — downgraded to once")
                        self.wh.send_notice(
                            f"🔐 {p.id}: scope ignored (nothing was executed "
                            f"to approve) — recorded as once-only")
                        kind, minutes, keep = "once", 0, False
                        scope_str = "once"
                    if kind == "same":
                        self.store_grant(gkey, password, secrets_d, minutes,
                                         cmd)
                    elif kind == "all":
                        self.start_auto_all(p, minutes, password)
                    elif kind == "thumbsup":
                        self.start_thumbsup(p, minutes)
                    if keep:
                        self.store_secrets(p, secrets_d, minutes)
                    if not p.result_ek:
                        ch.report(p.id, "done")  # legacy page, no results
                    if p.purpose != "exec":
                        return self._finish_approval(
                            p, result, secrets_d,
                            approver=f"{cfg['approve_user']} via approve link "
                                     f"(password verified)",
                            scope=scope_str, source="url")
                    return self.execute(
                        p, result, secrets_d,
                        approver=f"{cfg['approve_user']} via approve link "
                                 f"(password verified)",
                        password=password, scope=scope_str, source="url")
            # Matrix watch in short slices: deny-only unless a thumbs-up
            # window is live AND this request can actually run from it —
            # secret-var requests need retained values (page checkbox),
            # a 👍 without them would run an empty env, silently.
            retained = self.retained_secrets(p)
            try:
                decision, actor = self.wait_matrix(
                    p, room_id, since_ts_ms,
                    min(deadline, time.monotonic() + 1.0), remind_at, emit,
                    watch_ids,
                    deny_only=not (self.thumbsup_active()
                                   and (not p.secret_names
                                        or retained is not None)),
                    approve_hint=hint, remind=remind_url)
            except ClientGone:
                p.cancel.set()
                continue
            if decision == "approve":
                log(f"{p.id}: approved via Matrix by {actor} "
                    f"(thumbs-up mode)")
                self.wh.send_notice(f"👍 {p.tag} {p.id} approved via Matrix "
                                    f"by {actor} (thumbs-up mode)")
                if p.purpose != "exec":
                    return self._finish_approval(
                        p, result, retained or {},
                        approver=f"{actor} via Matrix 👍 (thumbs-up mode)",
                        scope="thumbsup", source="matrix-thumbsup")
                return self.execute(p, result, retained or {},
                                    approver=f"{actor} via Matrix 👍 "
                                             f"(thumbs-up mode)",
                                    scope="thumbsup"
                                          + ("+secrets" if retained else ""),
                                    source="matrix-thumbsup")
            if decision == "deny":
                ch.revoke(p.id)
                self.wh.send_notice(f"🚫 {p.tag} {p.id} denied via Matrix "
                                    f"by {actor}")
                return finish("denied", {"approver": actor},
                              {"ts": utc_stamp(), "id": p.id, "command": cmd,
                               "reason": p.reason, "status": "denied",
                               "source": "matrix-deny"})
        return finish("expired",
                      {"detail": f"no approval within "
                                 f"{cfg['approve_ttl_s']}s"},
                      {"ts": utc_stamp(), "id": p.id, "command": cmd,
                       "reason": p.reason, "status": "expired",
                       "source": "url"})

    def _consume_approval(self, p, key, ev, ch):
        """Decrypt + check one approval payload.

        Returns (password, secrets, kind, minutes, keep_secrets) on success
        — kind is "once"|"same"|"all"|"thumbsup", keep_secrets is True when
        the page asked to retain the entered secret values for the window —
        None to let the page retry, or ("denied", reason) for unrecoverable
        problems.
        """
        cfg = self.cfg
        import approve_client
        payload = ev.get("payload") or {}
        try:
            blob = approve_client.open_payload(
                key, payload.get("ek", ""), payload.get("iv", ""),
                payload.get("ct", ""))
        except Exception as exc:
            log(f"{p.id}: cannot decrypt approval payload: {exc}")
            ch.report(p.id, "error")
            return ("denied", f"unreadable approval payload: {exc}")
        finally:
            payload = None
        if blob.get("id") != p.id:
            log(f"{p.id}: approval payload bound to wrong request id "
                f"(got {blob.get('id')!r}) — rejected")
            ch.report(p.id, "error")
            return ("denied", "approval payload was not meant for this "
                              "request")
        # NB: no freshness check on blob["ts"]: the relay TTL + single-use
        # binding already limit replay, and a skewed client clock must not
        # brick approvals. Only logged.
        log(f"{p.id}: approval payload ts={blob.get('ts')!r} "
            f"now={int(time.time())}")
        password = str(blob.get("password") or "")
        secrets_d = {k: str(v) for k, v in (blob.get("secrets") or {}).items()
                     if k in p.secret_names and SECRET_NAME_RE.fullmatch(k)}
        if not verify_login_password(cfg["approve_user"], password):
            log(f"{p.id}: password check failed")
            self.wh.send_notice(f"🔐 {p.tag} {p.id}: wrong password rejected")
            ch.report(p.id, "auth_failed")
            return None
        scope = str(blob.get("scope") or "once")
        kind, minutes = parse_scope(scope, allowed_scopes(cfg))
        if kind == "once" and scope != "once":
            log(f"{p.id}: scope {scope!r} not allowed by allow_scopes or "
                f"malformed — running once")
            self.wh.send_notice(f"🔐 {p.tag} {p.id}: scope {scope!r} not "
                                f"permitted by daemon config — approved "
                                f"once only")
        p.result_ek = str(blob.get("result_ek") or "")[:4096]
        # the "Secrets … behalten" checkbox only makes sense together with
        # a window that can reuse them (all/thumbsup), never for once/same
        keep = bool(blob.get("keep_secrets")) and kind in ("all", "thumbsup")
        return password, secrets_d, kind, minutes, keep

    # -- legacy Matrix approval (fallback; approval only via 👍 from Matrix) --

    def run_flow_matrix(self, p: PendingRequest, emit, result, cmd: str) -> dict:
        cfg = self.cfg
        try:
            me = self.wh.me()
            plain, body_html = self.announce_text(p.id, cmd, p.reason,
                                                  p.requester)
            sent = self.wh.send(plain, body_html)
            room_id = sent.get("room") or me.get("room")
            watch_ids = {sent.get("event_id")} - {None, ""}
            since_ts_ms = int(time.time() * 1000)
        except Exception as exc:
            return result({"ok": False, "status": "error",
                           "detail": f"cannot reach Matrix webhooker at "
                                     f"{cfg['webhooker_url']}: {exc}"})
        log(f"{p.id}: announced in {room_id}: {cmd}")
        emit({"event": "pending", "request_id": p.id, "command": cmd})

        deadline = time.monotonic() + float(cfg["wait_timeout_s"])
        remind_after = float(cfg.get("remind_after_s") or 0)
        remind_at = time.monotonic() + remind_after if remind_after > 0 else None
        try:
            decision, actor = self.wait_matrix(p, room_id, since_ts_ms,
                                               deadline, remind_at, emit,
                                               watch_ids)
        except ClientGone:
            p.cancel.set()
            decision, actor = "cancelled", None

        if decision == "cancelled" or p.cancel.is_set():
            self.append_history({"ts": utc_stamp(), "id": p.id, "command": cmd,
                                 "reason": p.reason, "status": "cancelled"})
            log(f"{p.id}: cancelled")
            return result({"ok": False, "status": "cancelled",
                           "detail": "request cancelled (client disconnected "
                                     "or 'cancel' command)"})
        if decision is None:
            self.append_history({"ts": utc_stamp(), "id": p.id, "command": cmd,
                                 "reason": p.reason, "status": "expired"})
            log(f"{p.id}: expired")
            return result({"ok": False, "status": "expired",
                           "detail": f"no decision within {cfg['wait_timeout_s']}s"})
        if decision != "approve":
            self.append_history({"ts": utc_stamp(), "id": p.id, "command": cmd,
                                 "reason": p.reason, "status": "denied",
                                 "approver": actor})
            self.wh.send_notice(f"🚫 {p.tag} {p.id} denied by {actor or 'user'}")
            log(f"{p.id}: denied by {actor}")
            return result({"ok": False, "status": "denied", "approver": actor})

        if p.purpose != "exec":
            return self._finish_approval(p, result, {},
                                         approver=f"{actor} via Matrix 👍",
                                         scope="once", source="matrix")
        return self.execute(p, result, {},
                            approver=f"{actor} via Matrix 👍",
                            source="matrix")

    # -- ops ----------------------------------------------------------------

    def status(self) -> dict:
        with self.lock:
            pend = [{"id": p.id,
                     "command": cmdline_of(p.argv) or p.title,
                     "kind": p.purpose,
                     "reason": p.reason, "ts": p.ts}
                    for p in self.pending.values()]
        wh = {"url": self.cfg["webhooker_url"], "ok": False}
        try:
            me = self.wh.me()
            wh.update({"ok": True, "bot": me.get("bot"),
                       "bot_user": me.get("user"), "room": me.get("room")})
        except Exception as exc:
            wh["error"] = str(exc)
        relay = {"url": (self.cfg.get("approve_url") or "").strip() or None}
        if self.channel is not None:
            relay["connected"] = self.channel.connected
        elif (self.cfg.get("approve_url") or "").strip():
            relay["connected"] = False
            relay["error"] = self.channel_error or "not initialised"
        return {"running_as_uid": os.getuid(),
                "socket": self.cfg["socket_path"],
                "pending": pend,
                "approval_relay": relay,
                "grants": self.grant_list(),
                "vault": self.vault_list(),
                "recent_history": self.tail_history(5),
                "webhooker": wh}

    def cancel(self, rid: str) -> dict:
        if rid == "last" or not rid:
            rid = self.last_id or ""
        with self.lock:
            p = self.pending.get(rid)
        if p is None:
            return {"ok": False, "status": "not_found",
                    "detail": f"no pending request {rid!r}"}
        p.cancel.set()
        if self.channel is not None:
            self.channel.revoke(rid)
        return {"ok": True, "status": "cancelled", "request_id": rid}


class Handler(socketserver.StreamRequestHandler):
    timeout = 60

    def reply(self, obj: dict) -> None:
        self.wfile.write((json.dumps(obj) + "\n").encode())
        self.wfile.flush()

    def emit(self, event: dict) -> None:
        """Stream an event; raise ClientGone if the client is gone."""
        try:
            self.reply(event)
        except (BrokenPipeError, OSError):
            raise ClientGone()

    def handle(self) -> None:
        app: Daemon = self.server.app
        line = self.rfile.readline()
        if not line:
            return
        try:
            msg = json.loads(line)
            op = msg.get("op")
        except Exception:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": "malformed request"}})
            return
        if op == "run":
            self.handle_run(app, msg)
        elif op == "status":
            self.reply({"result": app.status()})
        elif op == "history":
            self.reply({"result": {"history": app.tail_history(
                int(msg.get("n") or 10))}})
        elif op == "cancel":
            self.reply({"result": app.cancel(str(msg.get("id") or "last"))})
        elif op == "grants":
            self.reply({"result": {"ok": True,
                                   "grants": app.grant_list()}})
        elif op == "revoke_grants":
            self.reply({"result": app.grant_revoke(str(msg.get("id") or ""))})
        elif op == "approve":
            self.handle_approve(app, msg)
        elif op == "secret_store":
            self.reply({"result": app.vault_store(msg, self.peer_label())})
        elif op == "secret_fetch":
            self.handle_secret_fetch(app, msg)
        elif op == "secret_list":
            self.reply({"result": {"ok": True,
                                   "secrets": app.vault_list()}})
        elif op == "secret_revoke":
            self.reply({"result": app.vault_revoke(
                str(msg.get("handle") or "all"))})
        else:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": f"unknown op {op!r}"}})

    def peer_label(self) -> str:
        """'comm(pid,uid)' of the process on the other end of the socket
        (SO_PEERCRED) — audit info for vault stores/fetches. Best effort."""
        try:
            import struct
            pid, uid, _gid = struct.unpack(
                "iii", self.connection.getsockopt(socket.SOL_SOCKET,
                                                  socket.SO_PEERCRED, 12))
            try:
                comm = Path(f"/proc/{pid}/comm").read_text().strip()
            except OSError:
                comm = "?"
            return f"{comm}(pid={pid},uid={uid})"
        except Exception:
            return "unknown"

    def peer_identity(self) -> str:
        """peer_label() enriched with /proc facts the peer cannot forge:
        exe symlink + cmdline. This is what the human sees as 'requested
        by' so a look-alike approval prompt (e.g. a fake 'unlock the
        vault' with a secret prompt) is attributable to the real asking
        process. Best effort, capped."""
        base = self.peer_label()
        m = re.search(r"pid=(\d+)", base)
        if not m:
            return base
        pid = m.group(1)
        parts = [base]
        try:
            parts.append(f"exe={os.readlink(f'/proc/{pid}/exe')}")
        except OSError:
            pass
        try:
            argv = [a.decode("utf-8", "replace")
                    for a in Path(f"/proc/{pid}/cmdline").read_bytes()
                    .split(b"\0") if a]
            if argv:
                parts.append("cmd=" + " ".join(Path(a).name
                                               if i else a
                                               for i, a in enumerate(argv))
                             [:120])
        except OSError:
            pass
        return " ".join(parts)[:400]

    def _register_and_run(self, app, p) -> dict | None:
        """Register a pending request, run the flow, unregister. Returns
        the result dict, or None if nobody is left to receive it."""
        with app.lock:
            if len(app.pending) >= int(app.cfg.get("max_pending") or 5):
                return {"ok": False, "status": "error",
                        "detail": f"too many pending requests "
                                  f"(>= {app.cfg.get('max_pending')})"}
            app.pending[p.id] = p
            app.last_id = p.id
        try:
            res = app.run_flow(p, self.emit)
        except ClientGone:
            p.cancel.set()
            return None  # nobody left to talk to
        finally:
            with app.lock:
                app.pending.pop(p.id, None)
        return res

    def handle_run(self, app: Daemon, msg: dict) -> None:
        try:
            argv = normalize_command(msg.get("command"))
        except ValueError as exc:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": str(exc)}})
            return
        secret_names, secret_hints = normalize_secret_names(
            msg.get("secret_vars"))
        if sum(len(a) for a in argv) > 8000:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": "command too long for the "
                                             "approval page (>8000 chars)"}})
            return
        p = PendingRequest(new_request_id("s"), argv,
                           str(msg.get("reason") or ""),
                           msg.get("timeout_s"), secret_names, secret_hints)
        p.caller = self.peer_label()
        p.requester = self.peer_identity()
        res = self._register_and_run(app, p)
        if res is not None:
            self.reply({"result": res})

    def handle_approve(self, app: Daemon, msg: dict) -> None:
        """Approval-only request for other MCP servers (or the agent): the
        human approves/denies via the normal approval flow, nothing is
        executed. Optional secret_vars are typed on the page and returned
        to the requesting process with the verdict."""
        title = re.sub(r"[\x00-\x1f\x7f]+", " ",
                       str(msg.get("title") or "approval request")).strip()
        if not title:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": "title must not be empty"}})
            return
        if len(title) > 300:
            self.reply({"result": {"ok": False, "status": "error",
                                   "detail": "title too long (max 300 "
                                             "chars)"}})
            return
        secret_names, secret_hints = normalize_secret_names(
            msg.get("secret_vars"))
        p = PendingRequest(new_request_id("a"), [],
                           str(msg.get("reason") or "")[:2000],
                           msg.get("timeout_s"), secret_names, secret_hints,
                           purpose="approve", title=title)
        p.caller = self.peer_label()
        p.requester = self.peer_identity()
        res = self._register_and_run(app, p)
        if res is not None:
            self.reply({"result": res})

    def handle_secret_fetch(self, app: Daemon, msg: dict) -> None:
        """Release a vault value to the fetching process. Entries stored
        with require_approval first trigger a fresh approval round; the
        value itself is only ever written to this socket."""
        caller = self.peer_label()
        handle = str(msg.get("handle") or "")
        reason = str(msg.get("reason") or "")[:500]
        entry = app.vault_entry(handle)
        if entry is None:
            self.reply({"result": {"ok": False, "status": "not_found",
                                   "detail": f"no vault entry {handle!r} "
                                             "(unknown, expired, or already "
                                             "used)"}})
            return
        if not app.caller_allowed(entry, caller):
            # bound to a different fetcher — refuse BEFORE any approval
            # round, so a wrong caller cannot even burn the human's prompts
            app.append_history({"ts": utc_stamp(), "id": handle,
                                 "kind": "secret",
                                 "command": f"secret '{entry['label']}'",
                                 "reason": cap(reason, 300),
                                 "status": "caller_denied",
                                 "approver": caller, "source": "vault"})
            log(f"vault: {handle} fetch by {caller} refused "
                f"(allowed_caller=/{entry['allowed_caller']}/)")
            self.reply({"result": {
                "ok": False, "status": "caller_denied",
                "detail": "this entry is bound to a different fetcher "
                          "(allowed_caller) — ask the process the entry "
                          "names"}})
            return
        if entry["require_approval"]:
            title = (f"🔑 release secret '{entry['label']}'"
                     f" to {caller}")
            why = reason or "(no reason given)"
            p = PendingRequest(new_request_id("a"), [], why, None,
                               purpose="approve", title=title)
            p.caller = caller
            p.requester = self.peer_identity()   # the fetching consumer
            res = self._register_and_run(app, p)
            if res is None:
                return  # client gone
            if not res.get("ok"):
                res["detail"] = ((res.get("detail") or
                                  f"approval {res.get('status')}")
                                 + " — secret not released")
                res["status"] = "approval_" + str(res.get("status")
                                                  or "failed")
                self.reply({"result": res})
                return
        res = app.vault_take(handle, caller, reason)
        self.reply({"result": res})


class UnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False


def serve_daemon() -> None:
    cfg = load_daemon_config()
    app = Daemon(cfg)
    path = Path(cfg["socket_path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.connect(str(path))
            probe.close()
            raise SystemExit(f"another daemon is already listening on {path}")
        except (ConnectionRefusedError, OSError):
            path.unlink()
    srv = UnixServer(str(path), Handler)
    srv.app = app
    os.chmod(str(path), 0o660)
    grp = (cfg.get("socket_group") or "").strip()
    if grp:
        import grp as grpmod
        try:
            os.chown(str(path), 0, grpmod.getgrnam(grp).gr_gid)
        except Exception as exc:
            log(f"warning: could not chown socket to group {grp}: {exc}")
    log(f"daemon up: uid={os.getuid()} socket={path} "
        f"webhooker={cfg['webhooker_url']}")
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# user-side client (MCP forwarder + CLI)
# ---------------------------------------------------------------------------


def daemon_call(cfg: dict, msg: dict, on_event=None) -> dict:
    path = cfg["socket_path"]
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(path)
    except (FileNotFoundError, ConnectionRefusedError, PermissionError) as exc:
        return {"ok": False, "status": "error",
                "detail": f"cannot reach the safeapproval daemon at {path}: "
                          f"{exc} — is 'systemctl start safeapproval' done?"}
    try:
        f = s.makefile("rw", encoding="utf-8")
        f.write(json.dumps(msg) + "\n")
        f.flush()
        while True:
            line = f.readline()
            if not line:
                return {"ok": False, "status": "error",
                        "detail": "daemon closed the connection"}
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
                                         "detail": "malformed daemon reply"}
    finally:
        s.close()


def tool_sudo_run(command, reason: str = "", timeout_s=None,
                  secret_vars=None) -> dict:
    cfg = load_user_config()
    try:
        argv = normalize_command(command)
    except ValueError as exc:
        return {"ok": False, "status": "error", "detail": str(exc)}

    def on_event(e: dict) -> None:
        if not cfg.get("desktop_notify", True):
            return
        if e.get("event") == "pending":
            desktop_notify(True, "SafeApproval — approval needed",
                           f"{e.get('request_id')} — open the approval "
                           f"link (see Matrix)")
        elif e.get("event") == "reminding":
            desktop_notify(True, "SafeApproval — still waiting",
                           f"{e.get('request_id')}: approve via the link "
                           f"or 👎 in Matrix")

    return daemon_call(cfg, {"op": "run", "command": argv,
                             "reason": reason or "", "timeout_s": timeout_s,
                             "secret_vars": secret_vars or []},
                       on_event)


def tool_sudo_status() -> dict:
    return daemon_call(load_user_config(), {"op": "status"})


def tool_sudo_grants(action: str = "list", grant_id: str = "") -> dict:
    op = "grants" if action == "list" else "revoke_grants"
    return daemon_call(load_user_config(), {"op": op, "id": grant_id})


def tool_request_approval(title: str, reason: str = "",
                          secret_vars=None) -> dict:
    cfg = load_user_config()

    def on_event(e: dict) -> None:
        if not cfg.get("desktop_notify", True):
            return
        if e.get("event") == "pending":
            desktop_notify(True, "SafeApproval — approval needed",
                           f"{e.get('request_id')} — open the approval "
                           f"link (see Matrix)")
        elif e.get("event") == "reminding":
            desktop_notify(True, "SafeApproval — still waiting",
                           f"{e.get('request_id')}: approve via the link "
                           f"or 👎 in Matrix")

    return daemon_call(cfg, {"op": "approve", "title": str(title or ""),
                             "reason": reason or "",
                             "secret_vars": secret_vars or []},
                       on_event)


def tool_secrets(action: str = "list", handle: str = "") -> dict:
    op = "secret_list" if action == "list" else "secret_revoke"
    return daemon_call(load_user_config(), {"op": op, "handle": handle})


# ---------------------------------------------------------------------------
# MCP server (user-side)
# ---------------------------------------------------------------------------


def serve() -> None:
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP(
        "safeapproval",
        instructions=(
            "Human-in-the-loop approvals and a secret relay for agents. Use "
            "sudo_run for ANY command that needs root. The user receives a "
            "one-time HTTPS approval link in Matrix: they read the command "
            "there and approve with their password (end-to-end encrypted). "
            "👎/no on the Matrix message denies; 👍 no longer approves — "
            "unless the user activated a time-limited thumbs-up or "
            "auto-approve window from the approval page (visible in "
            "sudo_status grants). Never put secrets in command or reason — "
            "if a command needs one, declare it in secret_vars "
            "(\"NAME\" or \"NAME: what the user should provide\"); only "
            "declared variables appear on the approval page, where the user "
            "types the value and it is injected as an env var at exec time "
            "only (never visible to you). Put a short human-readable reason "
            "in every call. Use request_approval to gate ANY other sensitive "
            "action the same way (no command runs — the verdict is the "
            "result). Other MCP servers can integrate directly over the "
            "daemon socket via safeapproval_client.py (generic approvals + "
            "a memory-only secret vault whose values never touch chat; "
            "see README). This server only lists/revokes vault entries — "
            "values are never exposed to the agent."
        ),
    )

    @mcp.tool()
    def sudo_run(command: str | list[str], reason: str = "",
                 timeout_s: int | None = None,
                 secret_vars: list[str] | None = None) -> dict:
        """Run a command as root after interactive human approval.

        The user gets a single-use approval link (plus a Matrix notice):
        they review command + reason there and approve with their password.
        👎/no on the Matrix message denies. Requests expire unused. If the
        user has an active time-limited auto-approve or thumbs-up window
        (listed by sudo_status), the command may run without a new link.
        Returns ok, exit_code, stdout, stderr (secrets scrubbed from output).

        Args:
            command: argv list (preferred) or shell string.
            reason: short human explanation shown on the approval page.
            timeout_s: max runtime of the command (default from config).
            secret_vars: explicitly declared env vars the command needs, as
                "NAME" or "NAME: short explanation of what to provide" (a
                dict {"name": ..., "hint": ...} also works). Only declared
                names become input fields — $VARS mentioned in the command
                are NOT auto-detected. The explanation is displayed at the
                matching input field; never put the secret itself in it.
        """
        return tool_sudo_run(command, reason=reason, timeout_s=timeout_s,
                             secret_vars=secret_vars)

    @mcp.tool()
    def sudo_status() -> dict:
        """Daemon health, relay connection, grants (incl. active auto-approve/
        thumbs-up windows), pending, recent history."""
        return tool_sudo_status()

    @mcp.tool()
    def request_approval(title: str, reason: str = "",
                         secret_vars: list[str] | None = None) -> dict:
        """Ask the user to approve something — WITHOUT running any command.

        Use for any other sensitive action (sending something, deleting
        something, spending money...): the user reviews title + reason on
        the approval page and approves with their password, or denies via
        the link / 👎 in Matrix. Returns status approved|denied|expired|...
        — act on it. Declared secret_vars become input fields on the page;
        their (never-visible-to-you) values come back in 'secrets' so you
        can pass them on, e.g. to a secret_handle of desktopMCP.

        Args:
            title: what is being approved (max 300 chars, no newlines).
            reason: short human explanation.
            secret_vars: names the APPROVER should type in, as "NAME" or
                "NAME: what to enter" — returned with the verdict.
        """
        return tool_request_approval(title, reason=reason,
                                     secret_vars=secret_vars)

    @mcp.tool()
    def approval_secrets(action: str = "list", handle: str = "") -> dict:
        """List or revoke relayed vault entries (other MCP servers store
        values there for each other via safeapproval_client.py — values
        never touch chat and are NEVER listed here, metadata only).

        Args:
            action: "list" (live entries: handle, label, expiry, who
                stored/fetched) or "revoke" (drop one handle or "all").
            handle: entry to revoke (with action="revoke").
        """
        return tool_secrets(action, handle)

    mcp.run(transport="stdio")


# ---------------------------------------------------------------------------
# CLI (user side)
# ---------------------------------------------------------------------------


def cmd_status(_args) -> int:
    cfg = load_user_config()
    print(f"socket  : {cfg['socket_path']}")
    st = daemon_call(cfg, {"op": "status"})
    if st.get("status") == "error":
        print(st["detail"])
        return 1
    print(f"daemon  : uid={st.get('running_as_uid')} socket={st.get('socket')}")
    wh = st.get("webhooker", {})
    if wh.get("ok"):
        print(f"webhooker: OK  bot={wh.get('bot')} user={wh.get('bot_user')} "
              f"room={wh.get('room')}")
    else:
        print(f"webhooker: FAIL ({wh.get('error')})")
    relay = st.get("approval_relay") or {}
    if relay.get("url"):
        if relay.get("connected"):
            print(f"relay   : connected  {relay['url']}")
        else:
            print(f"relay   : DOWN ({relay.get('error')})  {relay['url']}")
    grants = st.get("grants") or []
    for g in grants:
        print(f"grant   : {g['id']}  {g['expires_in_s']}s left  "
              f"{g['command'][:60]}")
    vault = st.get("vault") or []
    for e in vault:
        print(f"vault   : {e['handle']}  {e['expires_in_s']}s left  "
              f"{e['label'][:50]}")
    pend = st.get("pending") or []
    if pend:
        print("pending requests:")
        for r in pend:
            print(f"  {r['id']}  {r['command']}  (since {r.get('ts')})")
    else:
        print("pending requests: none")
    hist = st.get("recent_history") or []
    if hist:
        print("recent:")
        for h in hist:
            print(f"  {h.get('ts')}  {h.get('id')}  {h.get('status')}  "
                  f"exit={h.get('exit_code')}  {h.get('command', '')[:70]}")
    else:
        print("recent: (none yet)")
    return 0


def cmd_history(args) -> int:
    res = daemon_call(load_user_config(), {"op": "history", "n": args.n})
    for h in res.get("history") or []:
        print(json.dumps(h, ensure_ascii=False))
    return 0


def cmd_cancel(args) -> int:
    res = daemon_call(load_user_config(), {"op": "cancel", "id": args.id})
    if res.get("ok"):
        print(f"cancelled {res.get('request_id')}")
        return 0
    print(res.get("detail") or json.dumps(res))
    return 1


def cmd_revoke(args) -> int:
    what = (args.what or "list").strip()
    if what == "list":
        res = tool_sudo_grants("list")
        grants = res.get("grants") or []
        if not grants:
            print("grants: none")
        for g in grants:
            print(f"{g['id']}  {g['expires_in_s']:>5}s  {g['command'][:80]}")
        secrets = tool_secrets("list").get("secrets") or []
        if not secrets:
            print("vault : none")
        for e in secrets:
            print(f"vault : {e['handle']}  {e['expires_in_s']:>5}s  "
                  f"{e['label'][:60]}")
        return 0
    if what.startswith("sec-"):
        res = tool_secrets("revoke", what)
    else:
        res = tool_sudo_grants("revoke", "" if what == "all" else what)
    if res.get("ok"):
        print(f"revoked {res.get('revoked')} grant(s)/entry(ies)")
        return 0
    print(res.get("detail") or json.dumps(res))
    return 1


def cmd_secrets(_args) -> int:
    secrets = tool_secrets("list").get("secrets") or []
    if not secrets:
        print("vault: empty")
    for e in secrets:
        print(f"{e['handle']}  {e['expires_in_s']:>5}s left  "
              f"one_time={e['one_time']}  approval={e['require_approval']}  "
              + (f"caller~/{e['allowed_caller']}/  "
                 if e.get("allowed_caller") else "")
              + f"{e['label']}  (stored by {e['stored_by']})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="mcp_server.py",
        description="SafeApproval — human-in-the-loop approvals + secret "
                    "relay for agents.",
    )
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="run the MCP stdio server (default)")
    sub.add_parser("daemon", help="run the root daemon (used by systemd)")
    sub.add_parser("status", help="daemon status + recent history")
    p_hist = sub.add_parser("history", help="show recent requests")
    p_hist.add_argument("-n", type=int, default=10)
    p_can = sub.add_parser("cancel", help="cancel a pending request")
    p_can.add_argument("id", nargs="?", default="last")
    p_rev = sub.add_parser("revoke",
                           help="list/revoke grants + auto-approve/"
                                "thumbs-up windows + retained secrets + "
                                "vault entries")
    p_rev.add_argument("what", nargs="?", default="list")
    sub.add_parser("secrets", help="list live vault entries (metadata only)")
    args = parser.parse_args()
    args.cmd = args.cmd or "serve"
    handlers = {
        "serve": lambda _a: serve(),
        "daemon": lambda _a: serve_daemon(),
        "status": cmd_status,
        "history": cmd_history,
        "cancel": cmd_cancel,
        "revoke": cmd_revoke,
        "secrets": cmd_secrets,
    }
    handlers[args.cmd](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
