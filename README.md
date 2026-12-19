# SafeApproval

Human-in-the-loop **approvals** and a **secret relay** for coding agents
(e.g. OpenCode). The agent can never run a privileged command unattended:
every `sudo_run` call produces a **single-use HTTPS approval link** and
only clicking it **plus typing your password** makes the root daemon
execute the command. The same machinery gates *any* other sensitive action
(`request_approval`) — and other MCP servers can integrate directly to get
approvals **and** to hand secret values to each other (store → handle →
fetch) so the value never touches chat or any agent's context. Everything
travels end-to-end-encrypted; passwords and relayed secrets appear nowhere
else — not in chat, not in the agent's context, not in any log.

> Renamed from **InteractiveSudo**: units, paths and env names changed
> `interactivesudo` → `safeapproval` (`install.sh` migrates an existing
> install; legacy `SUDOMCP_*` env vars still work).

## Architecture (v3)

| Part | Runs as | What it does |
|---|---|---|
| **Root daemon** (`mcp_server.py daemon`, systemd) | root | Denylist → registers request with the relay over WSS (PSK) → posts a one-time link in Matrix → waits → decrypts the approval, verifies your password (`pam_check`, PAM) → executes as root → history. |
| **Approval relay** (`approve_server.py`, your public host) | non-root user, behind nginx/TLS | Blind relay: serves the approval page, forwards E2EE ciphertext to the daemon's open WSS. Cannot read passwords/secrets, keeps no state on disk. Stdlib-only. |
| **MCP server** (`mcp_server.py serve`, started by the agent) | you | Thin forwarder over a Unix socket + desktop notifications. No secrets. |

```
agent ──sudo_run(cmd, reason, secret_vars)──▶ MCP forwarder ──unix sock──▶ root daemon
                                                                        │ 1. denylist (instant refusal)
                                                                        │ 2. WSS register (PSK) + ephemeral RSA key
                                                                        │    ◀── one-time token
                                                                        │ 3. Matrix: "approval pending" + link
                                                                        │    https://approve.host/#/r/<token>
                                                                        │    (token = URL fragment → never in any log)
   you ── open link ──▶ relay page ── GET meta + events (Bearer) ─────────┤
       reads command/reason/secrets, types password ──▶ RSA-OAEP+AES-GCM │ 4. relay forwards ciphertext
                                                                        │    over the already-open WSS
                                                                        │ 5. decrypt, PAM verify (pam_check)
                                                                        │ 6. run as root (argv, cwd=/, min env,
                                                                        │    secrets injected, output scrubbed)
                                                                        ▼
                                                              {ok, exit_code, stdout, stderr}
```

Approval is **two-factor**: possession of the single-use URL (registered
only while pending, 256-bit token, TTL, single-use, rate limits) **and**
knowledge of your login password. The Matrix channel is **deny-only**: 👎/no
on the message aborts the request; 👍/yes never approves (that was the
single-factor weakness this replaces) — unless you *explicitly* enable the
time-limited **Thumbs-Up-Mode** from the approval page for a chosen window.

## Features

- **Pushed page updates** — the approval page opens one long-lived
  `GET /api/v1/request/events` stream (Bearer-authed fetch, token stays out
  of URLs and access logs) and reacts to pushed state snapshots the moment
  they happen: decision accepted, execution hold, wrong password, terminal
  result. Zero polling, so open tabs can no longer exhaust the relay rate
  limit. On completion the page keeps the command/reason in view and only
  hides the input fields, showing the sealed result inline.

- **Named secrets as variables** — `sudo_run(secret_vars=["GIT_TOKEN"])`
  declares an input field on the approval page; add an explanation for the
  approver with `"GIT_TOKEN: what value to enter here"`. Only *declared*
  variables appear — `$VAR` mentions in the command are not auto-detected.
  The value is encrypted in the browser (WebCrypto), injected into the
  command's environment at exec time only, scrubbed from stdout/stderr,
  and never visible to the agent or the relay. With a window scope armed
  ("alle …" or "Thumbs-Up"), the page offers **"Secrets ($NAME, …) für
  gewählten Zeitraum behalten"**: the entered values then stay in the
  daemon's root RAM for the chosen Zeitfenster, so later requests
  declaring exactly those names ride the window without asking again
  (listed as `secret-store`, wiped by `revoke secrets` or expiry).
- **Auto-run web view** — commands executed inside an auto-approve window
  get a view page on the relay (`#/a/<token>/<key>`): the AES-256-GCM key
  travels in the URL *fragment* only, so the relay stays blind; the page
  shows command, reason, exit code and the full scrubbed stdout/stderr
  (regular approvals still show the short digest). Matrix gets one short
  ⚡ line with the link, edited to ✅/❌ on completion. Views expire an
  hour after the run (`auto_result_ttl_s`). No approval is possible from
  a view.
- **Scope dropdown ("Freigabe-Scope") + Zeitfenster** — "Nur dieses eine
  Mal" is the default; every mode is "Einmalig + temporär …" and reveals a
  window dropdown (**10 Minuten / 30 Minuten / 1 Stunde**, configurable
  via `scope_minutes`). Each scope still approves
  the current request and additionally arms a time-limited mode:
  - **"… diesen Befehl automatisch"** — the exact same command re-runs
    without a new link (grant lives in root RAM only, listed by
    `sudo_status`, revocable with `revoke`).
  - **"… alle sudo-Anfragen automatisch"** — every sudo request runs
    unattended for the window. Still enforced: the denylist and an
    internal password re-check. Requests that declare secret vars ride
    only if their values were retained via the checkbox (full name
    coverage); otherwise they still ask on the page.
  - **"… Thumbs-Up-Mode aktivieren"** — for the window a 👍/yes in Matrix
    approves again *without password* (deliberately re-enables the single
    factor — only arm it while you are watching the room). Requests with
    declared secret vars are excluded unless their values are retained:
    👍 on them otherwise only hints at the link, where the values (and
    the password) are entered.
  All windows are announced loudly in Matrix when enabled, expire on their
  own, show up in `sudo_status`/`revoke list` as `auto-all`/`thumbsup`/
  `secret-store` and are revoked by `revoke auto` (secrets alone:
  `revoke secrets`; everything: `revoke all`). Denylist substrings are
  refused on every path, windows included; the daemon's `allow_scopes`
  config forbids modes entirely.
- **Denylist** substrings are refused before anyone is even asked.
- **Approve anything, run nothing** — `request_approval(title, reason)`
  gates any other sensitive action through the same link+password flow;
  the verdict is the result. Declared `secret_vars` come back with the
  verdict so the agent can pass them on (e.g. as a `secret_handle` of
  desktopMCP).
- **Cross-server secret relay ("vault")** — other MCP servers store
  values in the daemon's RAM-only vault and pass an opaque `sec-…`
  handle around; the value is released only to the process that fetches
  it over the local daemon socket (single-use, TTL, optionally one human
  approval round per fetch). Example: a Bitwarden MCP stores a login
  password, desktopMCP fetches it and types it — the password never
  touches chat. See [Integration](#integrating-other-mcp-servers).
- **Legacy pure-Matrix mode** still works when `approve_url` is empty;
  `fallback_matrix_approve: true` uses it when the relay is unreachable.
- **Client-initiated everything**: the PC needs no inbound port or cert —
  it dials out to your existing nginx/TLS host.

## Tools (MCP, stdio)

| Tool | What it does |
|---|---|
| `sudo_run(command, reason, timeout_s?, secret_vars?)` | Ask for approval, then run as root. Returns `ok`, `exit_code`, `stdout`, `stderr` (secrets scrubbed). |
| `request_approval(title, reason?, secret_vars?)` | Approve anything else — nothing is executed. Returns `approved`/`denied`/`expired` (+ typed `secrets` if declared). |
| `sudo_status()` | Daemon health, relay connection, active grants, vault entries, pending, history. |
| `approval_secrets(action, handle?)` | List/revoke relayed vault entries — metadata only, values are never exposed to the agent. |

CLI (user side; approval is never possible from the CLI by design):

```sh
python3 mcp_server.py status          # daemon + relay + grants + vault + recent
python3 mcp_server.py history -n 10   # recent completed requests
python3 mcp_server.py cancel last     # cancel a pending request
python3 mcp_server.py revoke list     # grants + windows + retained secrets + vault
python3 mcp_server.py revoke auto     # revoke the time windows only
python3 mcp_server.py revoke secrets  # drop retained secret values only
python3 mcp_server.py revoke vault    # drop all relayed vault values
python3 mcp_server.py revoke sec-ab12cd34  # drop one vault entry
python3 mcp_server.py revoke all      # revoke windows + grants + secrets
python3 mcp_server.py secrets         # live vault entries (metadata only)
```

## Integrating other MCP servers

Any local process the daemon's `socket_group` permits can use
`safeapproval_client.py` (stdlib-only; deployed to
`/usr/local/lib/safeapproval/` by `install.sh`) to talk to the daemon
socket directly. This is how, e.g., a future Bitwarden MCP gates its own
actions and hands passwords to the desktopMCP **without the value ever
passing through chat, a tool result, or any model's context**:

```python
import sys
sys.path.append("/usr/local/lib/safeapproval")   # where install.sh put it
from safeapproval_client import SafeApproval
sa = SafeApproval()                       # or SafeApproval(socket_path=…)

# 1) gate anything you need gated — the human decides via link+password
v = sa.request_approval("delete 42 mails via IMAP", reason="cleanup job")
if not v["ok"]:
    return "user denied"

# 2) stash a secret, pass only the handle on (tool args, chat, logs — safe)
stored = sa.secret_store(password, label="bitwarden: github login",
                         require_approval=True)   # one approval per fetch
# → {"handle": "sec-9f3c…", …}  — only this travels

# 3) the other process fetches by handle (its own socket connection):
got = sa.secret_fetch("sec-9f3c…", reason="typing into the login form")
type_into_focused_window(got["value"])    # value lives for microseconds
```

- The vault is **RAM-only inside the root daemon**: values expire
  (`vault_ttl_s`), are **single-use by default**, and are never listed,
  logged or journalled anywhere — history stores labels, handles and the
  fetching process (`comm(pid,uid)` from `SO_PEERCRED`) only.
- `require_approval: true` makes each fetch run a full approval round on
  the normal approval page ("🔑 release secret '…' to
  firefox(pid,…)") — the strongest setting for passwords.
- **Handles are bearer tokens** — anyone with the handle and socket access
  could fetch them. `allowed_caller="<regex>"` binds an entry to the
  fetching process's `comm(pid,uid)` (e.g. `r"^firefox\("`); every other
  process gets `caller_denied` (logged, refused *before* any approval
  prompt fires). Use it wherever the fetcher is known in advance.
- Values move **process → daemon → process** over the Unix socket. The
  gatekeeping is the socket's file permission (`socket_group`) plus the
  optional caller binding and approval round; give only the MCP servers
  that need it membership in that group. Remember that anything running
  as a socket-group member (including agent shells!) can at least *ask* —
  `require_approval` is what keeps a compromised agent out, because only
  the human holds the password.
- Fetches/approvals can block for minutes (approval TTL) — run them in a
  worker thread.

**desktopMCP is already integrated**: `keyboard_type` and `a11y_set_text`
accept a `secret_handle` instead of `text` — the value is fetched
daemon-to-daemon and injected without ever being displayed; the consent
dialog and tool results only ever show the label (its vendored copy of
the client lives in `desktop_mcp/safeapproval.py`).

## Install

**1) The relay** (once, on your public Linux host; needs root there):
deploy `approve_server.py` behind nginx with a TLS cert, e.g.

```ini
# /etc/approved/config.json  (0640, psk = shared with the daemon)
{"bind": "127.0.0.1", "port": 8095, "psk": "<32+ byte secret>",
 "ttl_s": 300, "max_attempts": 3, "page_title": "approve.example.com",
 "same_cmd_minutes": 10,
 "scope_minutes": [10, 30, 60],
 "allow_scope_all": true, "allow_scope_thumbsup": true}
```

`same_cmd_minutes` is now just the on/off switch for the "Diesen Befehl
nochmal" scope (0 = hide it); the window lengths come from `scope_minutes`
(1–180 min, shown as "Zeitfenster" dropdown). `allow_scope_all` /
`allow_scope_thumbsup` hide + reject the two powerful modes per host.

nginx: `location / { proxy_pass http://127.0.0.1:8095; proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";
proxy_read_timeout 3600; }` — see the relay docs in `approve_server.py` for a complete
example installer (systemd unit, DNS record, certbot, vhost).

**2) The daemon** (this machine — deliberate HUMAN sudo action):

```sh
cd ~/.config/SafeApproval
echo -n '<the same PSK>' > secrets/approve_psk   # chmod 600; removed from /etc
./install.sh
```

`install.sh` deploys the daemon code root-owned to
`/usr/local/lib/safeapproval/`, creates `/etc/safeapproval/`
(config.json 0640, api_key + approve_psk 0600 — kept on re-runs) and
(installs and restarts) the systemd unit.

**3) Enable URL approval** in `/etc/safeapproval/config.json`:

```json
"approve_url": "wss://approve.example.com/ws/v1/client",
"approve_psk_file": "/etc/safeapproval/approve_psk",
"approve_user": "yourlogin"
```

**Important:** never keep `secrets/*` inside a synced/backed-up folder.
`install.sh` imports them to `/etc` and tells you to delete the copies;
rotate anything that ever landed in a chat.

## Configuration (daemon, `/etc/safeapproval/config.json`)

| Key | Default | Meaning |
|---|---|---|
| `webhooker_url` | `http://localhost:8080` | MatrixWebhooker base URL |
| `api_key_file` | `/etc/safeapproval/api_key` | bot API key (root-only) |
| `approve_url` | *(empty = legacy mode)* | relay WSS endpoint |
| `approve_psk_file` | `/etc/safeapproval/approve_psk` | registration key (root-only) |
| `approve_user` | `operator` | account whose password approves |
| `approve_ttl_s` | `300` | link lifetime / wait deadline |
| `approve_remind_s` | `180` | Matrix mention ping (`0` = off) |
| `fallback_matrix_approve` | `false` | legacy 👍 if relay down |
| `allow_scopes` | `["same","all","thumbsup"]` | scope kinds the daemon accepts; anything else runs as "once" (second check inside the E2EE blob) |
| `socket_path` / `socket_group` | `/run/safeapproval/agent.sock` | daemon socket |
| `state_dir` | `/var/lib/safeapproval` | history (root-only) |
| `wait_timeout_s` / `remind_after_s` | `600` / `300` | legacy-mode timing |
| `command_timeout_s` | `300` | max runtime of the command |
| `max_pending` | `5` | refuse new requests beyond this |
| `denylist` | see file | substrings refused without asking |
| `vault_ttl_s` / `vault_max_ttl_s` | `300` / `3600` | default / max lifetime of a relayed vault value |
| `vault_max_entries` | `16` | concurrent vault entries |
| `vault_max_value_chars` | `65536` | size cap per relayed value |

Client (`config.json` next to `mcp_server.py`): `socket_path`,
`desktop_notify`. Env overrides: `SAFEAPPROVAL_CONFIG`, `SAFEAPPROVAL_DAEMON_CONFIG` (legacy `SUDOMCP_*` still work).

## Security model

- Approval = one-time URL (possession) **and** your password (knowledge),
  verified against PAM (service `sudo`) via the small `pam_check` C helper
  inside the root daemon. The time-limited modes (auto-approve-all,
  thumbs-up) can only be armed *from* an already password-approved page,
  are announced in Matrix, expire on their own, and the denylist plus the
  password re-check still gate every auto-approved run.
- Password + named secrets: per-request ephemeral RSA-2048 keypair, browser
  encrypts (WebCrypto RSA-OAEP + AES-256-GCM); the relay only ever handles
  opaque ciphertext; nothing touches disk or logs; output is scrubbed.
- Result channel (v3.1): the page generates a second ephemeral RSA keypair;
  after execution the daemon seals exit code + output tails back to it, so
  the page can show the outcome in a collapsible panel — the relay stores
  ciphertext only. The private key lives in that browser's localStorage
  (per link token), so the same browser can re-open an old link and still
  decrypt; other browsers see "result exists" but cannot read it. Disable
  with `"report_results": false` in the daemon config.
- The token lives in the URL **fragment** — browsers never send fragments,
  so nginx access logs, `Referer` and Matrix link-preview crawlers cannot
  see it. The page strips it from the address bar after loading.
- GET only displays (safe for unfurlers); POST decides; single-use tokens;
  attempts/rate limits; generic 404s; only truncated token hashes in logs.
- Registration with the relay requires the PSK (root-only file) — nobody
  else can inject approval pages.
- No local approval channel: the bot's own messages are ignored; a
  compromised user account cannot approve or (without the password)
  escalate — except during a time-limited 👍-window you armed yourself.
  Denylist still applies to every path, including grants and windows.
- Commands run as root with a minimal environment, `cwd=/`, timeout;
  client disconnect or 👎 cancels before execution.
- Trust anchors: your password, the PSK, the relay host's TLS, and your
  Matrix account (for the deny path). A compromised relay can at most
  refuse/serve stale pages — it cannot forge an approval (no PSK-authorized
  channel ⇒ nowhere to deliver a payload) and cannot read any secret.

## Notes

- The daemon needs `python3-cryptography` (apt) and `approve_client.py`
  beside it; the relay is stdlib-only (Python ≥ 3.10).
- The password must be the daemon user's actual login password; password
  policies/lockouts (`pam_faillock`) apply to failed attempts.
- Registered in `~/.config/opencode/opencode.json` under
  `mcp.servers.sudo` (the key is cosmetic — rename it to `safeapproval`
  whenever convenient; the daemon-side unit/paths migrate via
  `install.sh`).
- Tests (all offline, 127.0.1 only): `test_e2e_local.py` (relay +
  channel + E2EE + page-API parity via Node WebCrypto),
  `test_autoview_local.py` (auto-run views), `test_broker_local.py`
  (generic approvals + vault semantics).
