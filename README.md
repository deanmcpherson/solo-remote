# Solo Remote

> ⚠️ **Not official. Highly experimental. Likely broken.**
> This is a personal hack project for remote-controlling [Solo](https://soloterm.com) from a phone.
> It is not affiliated with or endorsed by the Solo team, it pokes at Solo's internals in
> unsupported ways (including editing its SQLite database), and any Solo update may break it.
> Use at your own risk.

A mobile-first PWA remote control for [Solo](https://soloterm.com). Run it on the Mac
where Solo lives, open it on your phone, and drive your agents from the couch.

## What it does

- **Live screen** — every agent across all projects, ordered by last response, with
  AI session titles and responding / working / waiting status
- **Full interactive terminals** — real colored rendering (xterm.js), keystroke or
  compose-and-send input (multiline composer, grows to three rows), quick keys
  (^C, esc, tab, ⇧tab, all four arrows), scroll gestures forwarded to the TUI with momentum
- **Attachments** — the paperclip uploads photos/screenshots/files from the phone to
  `~/.solo-remote-uploads/` on the Mac and drops the path into your message, so Claude
  can read them
- **Per-screen pty sizing** — sessions reflow to phone width when opened on the phone,
  and hand the pty back to desktop dimensions when you leave
- **Todos** — the full Solo todo model: search + filters (status, priority, tag,
  blocked, sort) with paging, a detail view with rendered markdown body, tags, status /
  priority chips, blockers (add from a picker, remove, tap through), comments (post,
  edit, delete — attributed to the phone via Solo's actor headers), edit everything,
  copy the `solo://` link, lock/unlock, move to another project, delete, and hand a
  todo to an agent (prefills a brief in an existing agent's composer or spawns a new one)
- **Scratchpads** — search, rendered markdown preview / edit toggle, rename, tags,
  archive / unarchive, copy link or content, move to another project
- **Projects & processes** — commands (start/stop/restart), terminals, agent spawning
  (defaults to Claude) and session resume (specific session or picker); long-press a
  process for rename / restart / ports & URLs (rewritten to the Mac's address) / copy
  link / clear output / schedule a message (Solo timer delivered as a user turn);
  long-press a project chip to rename, copy link/path, or remove it
- **Transcript view** — lazy-loaded conversation history read from Claude's session files
- **File chips** — files the agent mentions appear as chips above the keyboard and open
  in a read-only viewer (rendered markdown via marked, syntax highlighting via highlight.js)
- **Notifications** — Web Push when an agent finishes and is waiting for input
  (debounced, deduped, suppressed while you're looking at it), with an in-app inbox
- **Auth** — 6-digit PIN + WebAuthn passkeys, sessions expire after 5 minutes without
  interaction, in-place lock screen
- **Installable PWA** — standalone app on Android/iOS, e-ink-friendly black & white
  theme with light/dark modes

## Requirements

- macOS with [Solo](https://soloterm.com) installed at `/Applications/Solo.app` and running
- Node.js 20+
- Solo's HTTP API discovery file at `~/.config/soloterm/http-api.json` (Solo writes
  this automatically)
- Optional but recommended: [Tailscale](https://tailscale.com) for HTTPS (required for
  passkeys, push notifications, and Android PWA install)

## Setup

```sh
git clone https://github.com/deanmcpherson/solo-remote
cd solo-remote
npm install
node server.mjs
```

The server prints your LAN URL and a generated 6-digit PIN (persisted in `auth.json`;
delete that file to rotate everything). Open the URL on your phone and enter the PIN.

> If you launch the server from a terminal *inside* Solo, that's fine — it strips
> Solo's environment so its MCP helper stays anonymous. See "How it works" for why.

### Colored terminals (optional, invasive)

Solo strips ANSI colors from all output it serves, so out of the box you get plain-text
terminals. Solo Remote can render full color by wrapping Claude sessions in `script(1)`,
which tees the raw pty byte stream to a log the server replays. That takes a small
wrapper on `PATH` plus a rewrite of the Claude agent tool command **in Solo's own
database** (this is the "likely broken" part — schema may change any time; back up
`~/.config/soloterm/solo.db` first).

The wrapper — note the `[ -t 1 ]` guard, which is not optional (see below):

```sh
cat > ~/.local/bin/claude-tee <<'EOF'
#!/bin/sh
[ -t 1 ] || exec claude "$@"          # non-interactive probes: never wrap
mkdir -p "$HOME/.solo-remote-tee"
L="$HOME/.solo-remote-tee/$$.log"
if [ $# -eq 0 ]; then
  exec script -qF "$L" claude --session-id "$(uuidgen | tr A-Z a-z)"
fi
exec script -qF "$L" claude "$@"
EOF
chmod +x ~/.local/bin/claude-tee
```

Point Solo at it (absolute path — Solo's `PATH` may not have `~/.local/bin`):

```sh
sqlite3 ~/.config/soloterm/solo.db <<'SQL'
UPDATE agent_tools
SET command='/Users/you/.local/bin/claude-tee'
WHERE tool_type='claude';
UPDATE agent_tool_installations
SET command='/Users/you/.local/bin/claude-tee'
WHERE agent_tool_id = (SELECT id FROM agent_tools WHERE tool_type='claude');
SQL
```

Solo caches the command in memory, so restart Solo before the change takes effect.

New Claude sessions (spawned from Solo or the remote) then record raw ANSI and get the
full colored terminal. Logs live in `~/.solo-remote-tee/` (not `/tmp`, which macOS
purges — a deleted log permanently kills color for that live session); the server
prunes logs of dead processes on startup. The `--session-id` part also gives each session a known UUID so
titles/transcripts/resume are exact when several agents share a project. Existing
sessions keep the plain-text view until restarted. `$$` is the pid Solo tracks, because
`sh -c <simple command>` execs the wrapper in place rather than forking — that is what
makes `<pid>.log` the name the server looks for.

**Why a wrapper file and not an inline `wrap() { ... exec script ... }` function** (what
this README used to say): Solo does not only *run* that command string, it also parses
it to find the agent binary and probes it non-interactively — `<binary> agents --json
--cwd <project>` to list subagents, for one. With `exec script` in the string, Solo
resolved the binary to `script`, so every probe ran `script agents --json --cwd
<project>`. macOS `script(1)` takes its *output file* as the first positional argument,
so each probe dropped a junk typescript file named `agents` in the project directory —
plus, whenever such a file's own header text was later fed back as a command line,
siblings named `done`, `started` and `started,`. Routing through `claude-tee` means the probe execs plain `claude` — Solo
gets its JSON, the repo stays clean.

To undo: set both commands back to `claude` and restart Solo.

### HTTPS via Tailscale (optional)

Passkeys, push notifications, and Android's "Install app" all require a secure context,
which a LAN IP over HTTP is not. With Tailscale on the Mac and your phone:

```sh
tailscale serve --bg 8123
```

You'll get `https://<machine>.<tailnet>.ts.net` with a valid certificate. Everything
works over plain HTTP on the LAN except those three features.

### Install as an app

Open the HTTPS URL on your phone → browser menu → **Install app** (Android) or
**Add to Home Screen** (iOS). Then, in the app's settings (⚙): add a passkey and
enable push notifications.

## Configuration

| Env var | Default | |
|---|---|---|
| `PORT` | `8123` | Listen port |
| `SOLO_DISCOVERY` | `~/.config/soloterm/http-api.json` | Solo API discovery file |
| `SOLO_MCP_BIN` | `/Applications/Solo.app/Contents/MacOS/mcp` | Solo MCP helper binary |
| `PUSH_CONTACT` | `mailto:solo-remote@example.com` | VAPID contact sent to push services (set to your email) |
| `SOLO_ACTOR_NAME` | `Remote` | Name shown on todo comments / edits made from the phone |

## How it works (and why it's fragile)

Solo's HTTP API binds to loopback only, so `server.mjs` is a LAN/tailnet proxy that
injects Solo's bearer token server-side. Several things the UI needs aren't exposed by
Solo's API at all, so the proxy reaches around it:

- **Blockers, locks, transfers, timers, ports** have no HTTP endpoints, so `POST /mcp`
  forwards an allow-listed set of MCP tools (`todo_add_blocker`, `todo_transfer`,
  `timer_set`, `services_list`, …) through the same helper. Todo/scratchpad writes over
  HTTP carry `x-solo-actor-name` (default `Remote`, override with `SOLO_ACTOR_NAME`) so
  comments made from the phone are attributed in the desktop UI.
- **Typing** goes through Solo's MCP stdio helper (`send_input`), spawned with a
  scrubbed environment and no controlling tty — Solo identifies MCP clients by their
  process context, and a helper that inherits a Solo-managed identity breaks whenever
  Solo restarts and renumbers processes. The bridge also self-heals by respawning on
  stale-identity errors.
- **Color** comes from the `script(1)` tee described above; the inner pty is resized
  per viewing screen with `stty`, and scroll gestures are forwarded as SGR mouse-wheel
  escape sequences (Claude has mouse reporting on, so it scrolls its own content).
  macOS `script` never forwards window-size changes, so a wrapped Claude would
  otherwise be stuck at its launch size when you resize Solo (e.g. drag the sidebar):
  the server polls every wrapped session every 2s and mirrors Solo's pty size onto
  the inner pty, except while the phone holds it at its own dimensions.
- **Session titles, transcripts, resume targets, and "responding" detection** are read
  from Claude Code's session files in `~/.claude/projects/…` — matched to processes via
  `lsof`/`ps` (cwd + `--session-id`/`--resume` in argv). Pty output can't be used for
  activity detection because Claude's idle screen animates constantly.
- **Notifications** come from a server-side watcher polling Solo every 6s.

Every one of those is an implementation detail of Solo and/or Claude Code that can
change without notice. Hence: experimental, likely broken.

## Security notes

- The PIN gates everything; a correct PIN sets a session that dies after 5 minutes
  without user interaction. Passkeys (WebAuthn, verified server-side, no dependencies)
  make re-auth a biometric tap.
- `auth.json` holds the PIN, session secret, VAPID keys, passkey public keys, and push
  subscriptions — it's gitignored and created with mode 600. Don't commit it.
- The proxy has full control over Solo (and therefore your shell). Only expose it on
  networks you trust; Tailscale is the sane way to reach it from outside.

## License

No license granted yet — all rights reserved. Open an issue if you want to do something
with it.
