# Changelog

## Unreleased

### New

- **The machine — the health score as an engine you can read at a glance.** The
  overview now carries a small steam engine, drawn live in 3D, with one working
  part for each posture pillar: the piston, crank and governor are **patrol**
  (they slow, hitch, then stall), the glass reservoir is **capacity** (it fills
  toward the brim and turns from teal to amber to red), the gearbox panels are
  **security** (they loosen, hang, and fall away from the gears), the castings'
  finish is **vulnerabilities** (paint chips, rust spreads), the bolts are
  **compliance** (they back out and drop), the flywheel and belt are **backups**
  (the belt slips, then comes off), the inspection tag is **certificates** (it
  tarnishes, then the wire snaps) and the pressure gauge is **forecast** (the
  needle creeps into the red). A pillar that has not been measured is drawn as
  a blueprint, never as a healthy part. Hover a part to see its pillar, click
  it for the evidence, drag to turn the machine; the list beside it and the
  posture cards light the matching part. It is arithmetic over the same numbers
  as the score ring — no model is asked what the machine looks like — and it is
  built from code alone: hand-written WebGL2 in one file, no library, no model
  files, no images, no CDN. It pauses off-screen, holds still when your OS asks
  for reduced motion, steps down and then stops animating on a computer that
  cannot keep up, and disappears where WebGL2 is not available. **Hide** puts
  it away for good. `scripts/engine_lab.html` is a bench for scrubbing every
  pillar from sound to wrecked.
- **`wrench update` — stay current.** Installs the latest wrench from where
  this copy came from (pipx, or pip in wrench's own environment), proves the
  new copy starts, and seals the change in the audit chain. `--check` only
  looks and lists what changed; `--yes` for scripts; `--json`
  (`wrench.update.v1`). The heartbeat looks once a day and tells you once per
  version (`[update] check = false` to stop); `wrench update --auto on` makes
  it install too, inside `[maintenance]` windows when set. A running hub or
  dashboard re-executes itself onto the new copy (Linux, macOS) — no restart,
  no root. Refused in offline mode.
- **Fleet: which commit each machine runs.** Nodes report their commit; the
  console and `wrench fleet status` show it, and the console marks a machine
  **update available** when the hub knows of a newer one. `wrench version`
  shows the commit too.
- **`wrench telemetry` — one event feed for Splunk, CrowdStrike or any SIEM.**
  The hub keeps an append-only stream of events built from what machines
  report. **Pull:** `GET /api/v1/events?since=<cursor>` (JSON lines, resumable,
  filterable) and `/api/v1/nodes`, with API keys the admin creates in the
  fleet console or with `wrench telemetry key create`; the console shows the
  address to hand out. **Push:** `wrench telemetry forward add` sends the same
  events to Splunk HEC, CrowdStrike Falcon Next-Gen SIEM / LogScale, or any
  URL as JSON lines — at-least-once, picked up by a running hub without a
  restart. Nodes now send full detail (`[telemetry] detail`): security
  findings, listeners, accounts, scheduled jobs, certificates, backups,
  vulnerabilities, end-of-life software, failed hardening checks, forecast,
  drift and audit records; the hub records what changed between reports.
  A report with detail is larger: the hub now accepts up to 512 KB.
- **A live demo on the website.** `scripts/build_demo.py` saves the real
  dashboard and fleet console as static files, with the fictional machine and
  fleet from `scripts/demo_seed.py`, so anyone can click through wrench in a
  browser: <https://sunkencity999.github.io/wrench/demo/>. The website also
  gains a "break something" walkthrough and the fleet console at phone size.
- **A phone and small-screen dashboard.** Fleet rows become cards below 900px,
  the top bar stops sticking on small screens, touch devices get larger
  controls.

### Fixed

- **`wrench backups` no longer crashes on a repository it may not look at.**
  Backups usually run as root and wrench usually does not. Where the
  repository sat under a directory the wrench user could not enter, Python
  3.12 raised `PermissionError` instead of answering "not there", and
  `wrench backups` ended in a traceback; in the patrol the same error was
  swallowed, so the backups check quietly reported nothing. Every look at a
  path in backup detection and verification now tolerates a closed door. Such
  a job is reported **locked** — "repo not readable by this user" — instead of
  **failed**, which is what borg's "repository does not exist" would have
  made it, and `--restore-test` leaves it alone rather than failing it.
- **Root's backups can be verified without running wrench as root.** For a
  job systemd runs, wrench now falls back to the journal for how the unit last
  ended: systemd keeps that in memory only, so after a reboot a backup that
  had run an hour earlier read as "never seen" until its timer fired again,
  and a failure from before the reboot was forgotten. (Reading the journal
  takes membership of `adm` or `systemd-journal`.) Beyond that, wrench
  now confirms that a repository it may not read keeps being written on
  schedule, which takes only permission to *enter* the directory it sits in:
  a borg repository's own timestamp moves with every backup, and a restic
  repository's `snapshots/` does. Where even that is shut, `wrench backups`
  and the dashboard name the directory in the way and the one command that
  opens it (`sudo setfacl -m u:<user>:x <dir>`) — entry, not read access, so
  nothing in the backup becomes visible. Until then the job counts as
  **not verified** (a warning): before, a locked repository that wrench had
  never seen run scored as a healthy backup. `wrench backups --json` carries
  the same text as `hint`.
- **A report the hub refuses as too large now gets its answer.** The hub
  replied 413 and closed while the machine was still sending, so the machine
  saw a dropped connection instead of the refusal and sent the same report
  again. The hub now reads and drops the rest of a refused request, up to
  1 MB, before it closes.
- **The demo seed can no longer land in a real data directory.** Run inside
  the test suite, `scripts/build_demo.py` seeded its fictional machine into
  the data directory of whoever ran the tests, because wrench had already
  fixed its paths. The build now points wrench at its own temporary
  directory explicitly, and `scripts/demo_seed.py` refuses any other.
- Patrols on chat templates that require the system message first (Qwen on
  vLLM) no longer fall back to deterministic mode.

## 3.2.0 — the store tends itself, and MCP for assistants

### New

- **`wrench mcp` — wrench as tools for AI assistants.** A read-only
  [Model Context Protocol](https://modelcontextprotocol.io) server over stdio
  (protocol 2024-11-05, stdlib only — zero new dependencies). Point Claude
  Desktop, OpenClaw, Cursor or any MCP client at `wrench mcp` and it can ask
  the box how it is doing: `wrench_status`, `wrench_health_score`,
  `wrench_latest_report`, `wrench_doctor`, `wrench_notifications`,
  `wrench_fleet_summary` — the same data shapes as the `--json` commands.
  Every tool carries `readOnlyHint`; none mutates — no patrols are run,
  nothing is marked read, no fixes. Running things stays with the operator.
- **`[store]` retention policy + `wrench prune`.** The data store now tends
  itself: per-kind snapshot caps (the newest snapshot of every kind — the live
  drift/security baseline — is never touched), raw-telemetry age-out with
  downsampling of the old band, patrol-report retention, and a one-year floor
  on the operational history (`actions`, approvals, job runs) regardless of
  the knobs. The audit chain and live memories are never pruned. VACUUM runs
  only when at least `vacuum_min_reclaim_mb` would come back, since it
  rewrites the file. Scheduled patrols, `wrench watch` and the dashboard apply
  the policy quietly; `wrench prune [--dry-run] [--json]` applies it on
  demand with a per-table breakdown (`wrench.prune.v1`); the heartbeat gains a
  `prune` action; `wrench doctor` shows the store size (flagged at 512 MB)
  and whether pruning is enabled.

### Fixed

- **Clicking a desktop notification now opens the alert.** On macOS the toast
  belonged to Script Editor, so clicking it (or "Show") opened Script Editor's
  file dialog. wrench now posts through a small helper app of its own, built
  once on the machine, and a click runs `wrench show`, which starts the
  dashboard if it is not running and opens it at that alert. macOS asks once
  whether "wrench" may send notifications. The same behaviour on the other
  platforms: on Windows the toast is filed under a registered "wrench" app id
  and a click runs `wrench show` through a per-user `wrench-show:` link type;
  on Linux the toast carries a Show action where `notify-send` supports one.
  If any of that is unavailable, the plain toast is sent as before.
  `[notify] desktop_click = false` turns it off.

### New

- **`wrench notify` — notification channels.** Alerts can now reach the admin
  by email (SMTP), Telegram, Slack, Microsoft Teams, Discord or any JSON
  webhook, with several channels at once and a severity threshold per channel.
  `wrench notify setup` walks through adding one (for Telegram it finds the
  chat for you), sends a test message before saving, and stores the secret
  owner-only; `wrench notify test` and `wrench notify remove` complete it.
  Patrol, security, backup, certificate and fleet alerts all go through the
  channels, as do scheduled briefs and reminders. `[notify] dashboard_url`
  adds a link back to the alert.
- **`wrench show [id]`** opens the dashboard at an alert (the newest unread by
  default), starting it in the background if needed; `wrench web --detach` and
  `wrench web --stop` run the dashboard without a terminal. The dashboard
  accepts `/#notification=<id>` and highlights that alert.
- **`wrench model` — connect a frontier model.** `wrench model setup` walks
  through connecting Anthropic, OpenAI or Google: it opens the provider's key
  page, takes the key at a hidden prompt, proves it by listing the models the
  account can use (live, newest first), lets you pick an everyday and a deep
  model, stores the key owner-only and runs a tool-calling smoke test.
  `wrench model list`, `use`, `logout` and a bare `wrench model` complete the
  set, and `wrench init -p anthropic|openai|google` runs the same steps.
- **Google Gemini** is a provider (`google`), through Google's
  OpenAI-compatible endpoint (`GEMINI_API_KEY` or `GOOGLE_API_KEY`).
- The model client adapts to newer hosted models that renamed or dropped
  request parameters (`max_completion_tokens`, a fixed temperature): it
  learns from the provider's own error and resends once.
- **Guided fleet setup, in conversation.** Tell `wrench chat` "set this
  machine up as the hub" or "connect this machine to the hub at 192.168.1.10"
  and the agent walks you through it one step at a time and carries each step
  out: the dashboard password, where the hub listens, an optional self-signed
  certificate, starting the hub, connecting a node, installing the schedule.
  Every step waits for your yes, and passwords are typed at a hidden prompt —
  they never pass through the model. `wrench fleet setup [hub|node]` is the
  same guide with no model. New agent tools: `fleet_setup_status`,
  `fleet_setup`.
- **`wrench fleet serve --detach`** and **`wrench fleet stop`** — run the hub
  in the background without keeping a terminal open.
- The agent now retries once when a model returns an empty answer, and shows
  the last thing it found instead of a blank panel if it is still empty.
- Confirmation and password prompts in `chat`, `ask` and `explain` no longer
  appear underneath the "thinking…" spinner.
- **`wrench fleet connect <hub-address>`** — connect a machine to a hub with
  the hub's dashboard password. The password is sent once and exchanged for a
  key that belongs to that machine alone; it is never stored on the machine.
  A bare address is tried over HTTPS first; the password is not sent to a hub
  without TLS unless you allow it, and never after a certificate failed to
  verify. Connecting a machine again keeps its name and history and retires
  its old key. `[fleet] connect = false` turns it off on a hub.
- **One console for every machine.** The fleet console now lists the hub
  itself beside the machines that report to it, and a machine picker in the
  top bar of the dashboard and the console switches between this machine,
  all machines, and any one connected machine (`/fleet?node=<name>` links
  straight to one).
- **A multi-machine tutorial** in the README ("Tutorial: many machines, one
  dashboard") and on the website, where it includes an interactive
  walkthrough across a hub and three machines.
- **A password on the dashboard.** `wrench init` offers to set one (or takes
  it from `WRENCH_WEB_PASSWORD` in an unattended install), and
  `wrench password` sets, changes or removes it (`--status`, `--clear`,
  `--stdin`). With a password set, the dashboard and fleet console ask for it
  on every bind, loopback included. Only a salted scrypt hash is stored,
  owner-only; a change reaches a running server at once and signs out every
  browser; sign-in attempts are rate-limited and every change is in the audit
  chain. Access tokens keep working for scripts and read-only viewers.
- **A much larger command catalog.** The agent could run about 60 kinds of
  diagnostic and 7 kinds of fix. It can now run 243 kinds of diagnostic
  and 106 kinds of fix across Linux, macOS and Windows, in 19
  packs: services, logs (including tail / grep of log files), processes,
  performance, storage (SMART, LVM, ZFS, btrfs, RAID), files (`find`, `stat`,
  checksums), network, connectivity probes, packages, containers, Kubernetes,
  security, users and directory, hardware, time, and application config
  checks. The full list is `docs/commands.md`, generated from the code.
- **Fixes that always ask.** Stopping a service or container, package updates and installs, `kill`, enabling
  or disabling a service, growing a volume, and every Kubernetes change need
  a person's yes every time — even at `autonomous`, where they are refused if
  nobody is present.
- **`wrench commands`** — list the catalog by pack, or test one command:
  `wrench commands --check "systemctl restart nginx"`.
- **`[policy]` knobs** — `sudo` (accept a `sudo -n` prefix; default on),
  `disabled_packs`, and `allow_diag` / `allow_fix` for your own exact
  commands.
- Agent tool `list_commands`, and a refused command now comes back with the
  allowed forms of that tool, so the model corrects itself instead of
  retrying.
- The dashboard's policy-tier panel lists what the agent can run on that
  machine.

### Changed

- `wrench fleet report` now says "the hub refused this report" (and how to
  reconnect) when the hub rejects it, instead of "hub unreachable — queued".
  A hub with no dashboard password says so when a machine tries to connect.
- Stop-protection for remote access, logging and security services now also
  covers `disable`, `service … stop`, `sc config … start= disabled` and
  PowerShell `Stop-Service`, case-insensitively.
- The forbidden list gained "never switch a protection off or erase
  evidence": clearing event logs, deleting shadow copies, `setenforce 0`,
  disabling a firewall, BitLocker, FileVault, Gatekeeper or auditing.
- Stopping a service now always asks, at every tier (it used to run unattended
  at `autonomous`), and `journalctl --vacuum-size` must keep at least 500 MB.
- `systemctl cat` and a bare `systemctl show` are no longer diagnostics (they
  print `Environment=` lines); `systemctl show <unit> -p <property>` is.
- Command output is read with a 2 MB cap instead of being buffered whole.
- Diagnostics and fixes run with a per-command timeout from the catalog
  (package upgrades get an hour, not 60 seconds) and a non-interactive
  environment.

- **`wrench policy`** — show the four tiers and switch between them
  (`wrench policy repair`). Until now the tier could only be changed by editing
  the config file. Raising asks for confirmation; `autonomous` must be typed.
- **Dashboard policy-tier panel** (Trust & activity → the tier, or ⌘K).
  Lowering works at once; raising from the web needs
  `[web] allow_tier_raise = true`, otherwise the panel gives the command.
- The dashboard now shows the tier currently in the config, not the one read
  when the server started.

## 3.1.0 — memory and a heartbeat

wrench now remembers how you run each machine, and does scheduled work on its
own. **After upgrading, re-run `wrench install-service` once** — the timer now
runs the heartbeat, which runs the patrol and everything else.

### New

- **Memory** — `wrench remember "…"`, `wrench memory` (list, `search`,
  `forget`, `pin`, `review`, `approve`, `reject`, `export`, `import`). Every
  patrol, `ask`, `chat` and scheduled question starts with the memories that
  bear on the task; preferences, procedures and pinned items always come
  along. Retrieval is deterministic and offline.
- **Three sources, three levels of trust.** What you write is used at once.
  What the agent asks to keep is confirmed on the spot when you are present,
  and otherwise waits in a review queue that no model can see. What wrench
  learns — fixes you approve three times running, commands you run by hand at
  the same hour on several days — is derived by code.
- **Heartbeat and jobs** — `wrench jobs` (`add`, `run`, `pause`, `resume`,
  `approve`, `rm`, `log`) and `wrench heartbeat` (`--status`, `--loop`).
  Plain-language or cron schedules; one-off follow-ups (`in 2h`). Actions come
  from a closed list: patrol, brief, score, security, comply, backups, cve,
  certs, drift, forecast, remind, ask.
- **It proposes; you decide.** Jobs suggested by the agent unattended, or by
  wrench from a learned routine, do nothing until approved. A new install is
  offered a weekday morning brief.
- **Agent tools** `remember`, `recall`, `schedule_task`, `list_tasks`.
- **Dashboard** Memory and Schedule panels: approve or discard notes and
  proposals, add a memory, pause or remove jobs, see the heartbeat and recent
  runs. `/api/memory`, `/api/jobs` (writes need the admin role).
- `wrench` (home screen) shows what is waiting on you and whether the
  heartbeat is alive. `--help` gains a LEARN group.
- `[memory]` and `[heartbeat]` config sections.

### Changed

- `install-service` installs the heartbeat timer (same unit / agent / task
  names, so it replaces the old one). `--interval` now sets the patrol job's
  cadence.
- Scheduled `ask` jobs run at `[heartbeat] max_tier` (default `suggest`).
- Briefs, reminders and scheduled answers are always delivered to the inbox,
  desktop and webhook, regardless of `[notify] min_severity`.

## Also in 3.1.0

### Fixed — Windows

- **Blueprints work on Windows.** Every drive path was refused as "not an
  absolute, normalized path". Targets may now be `C:\…` or `C:/…`; UNC shares,
  device paths and drive-relative paths are refused; scripts, executables,
  scheduled tasks, registry hives and credential stores are never a target.
  Backups were being joined onto an absolute path — they now live under the
  backup directory.
- **CRLF files keep their line endings.** A diff against a CRLF file failed
  with "hunk context not found"; it now applies and writes CRLF back.
- **Piped output no longer crashes.** `wrench comply > report.txt` raised
  `UnicodeEncodeError` on a non-UTF-8 code page; unencodable glyphs are now
  substituted.
- `file_mode` / `file_owner` compliance checks and the world-writable scan
  report "skipped" on Windows instead of judging POSIX bits that do not exist.
- The Windows CI job is green and now gates.

### Changed

- wrench describes itself as the sysadmin's right hand rather than "your
  systems administrator".
- The sshd compliance check reads drop-ins beside the file being checked.

## 3.0.0 — the enterprise release

The theme: every machine, trusted. wrench now runs correctly on macOS as well
as Linux (verified on real hardware), patrols without a model, locks down its
own network surfaces, and manages a fleet through one command per machine.

### New

- **`wrench score` — one health number.** A deterministic 0–100 score with a
  letter grade across eight pillars (capacity, security, vulnerabilities,
  compliance, backups, certificates, forecast, patrol). Unmeasured pillars are
  shown as unmeasured and left out — never counted as healthy. Appears in
  `wrench status`, the dashboard, fleet reports, and `/metrics`
  (`wrench_health_score`, `wrench_health_pillar_score`).
- **Patrols no longer need a brain.** With no model configured (or
  `wrench patrol --no-llm`, or a provider outage mid-patrol) the patrol runs
  every code check and files a real report marked *deterministic* instead of
  failing with `error`. `wrench patrol --json` gives CI an exit code.
- **Fleet enrollment.** `wrench fleet enroll` on the hub prints a
  `wrench fleet join <url> <key>` line; running it on a machine tests the
  connection and writes the config. Keys are listable and revocable
  (`fleet keys`, `fleet revoke`), nodes retirable (`fleet forget`).
- **Fleet protocol v2.** Reports are signed over timestamp + body; the hub
  rejects replays, stale clocks, revoked keys, and node ids claimed by another
  key, and stores only a derived signing key. 2.x shared tokens still work and
  gain the same replay protection.
- **Fleet console.** Search, status/OS filters, sortable columns, health score,
  per-node drawer with report history, CSV export. Silent nodes are detected by
  the hub itself every 30 s rather than whenever the hub box next patrolled.
- **New dashboard.** Health ring and posture pillars with next steps, hover
  charts over 1h/6h/24h/7d, notification centre, audit-chain status,
  light/dark, keyboard shortcuts.
- **Dashboard access control.** Token or signed-session auth on every route for
  any non-loopback bind (a token is generated if none is set), admin and viewer
  roles, DNS-rebinding and CSRF defences, security headers, optional native TLS
  for both `wrench web` and `wrench fleet serve`.
- **Dashboard depth.** Every posture pillar opens to its evidence (volumes,
  findings, failing rules, jobs, certificates) with a shareable link; a ⌘K
  command palette; click-to-copy commands; a health trend with week-over-week
  change; a first-run guide; phone-sized layouts.
- **`wrench` with no arguments** shows where the machine stands and the single
  next command; `wrench --help` groups commands by the five arcs.
- **Provisional scores.** Until half of the score's weight is measured there is
  no grade and no "healthy" — a new install is unmeasured, not an A.
- **Docs.** A deployment guide (servers, fleets, MDM/Ansible, reverse proxy,
  air-gap, upgrading, troubleshooting), a full configuration reference, and a
  rebuilt website.
- **macOS and Windows compliance packs** (`macos-baseline`, `windows-baseline`)
  on a new closed registry of read-only OS probes. Packs declare their
  platforms; only applicable packs run by default.
- **Time Machine** is detected and verified as a backup job on macOS.
- **CI** on Linux, macOS and Windows; `python -m wrench`; `SECURITY.md`.

### Security fixes

- Read-only diagnostic allowlist allowed log deletion, file truncation and
  connection killing (`journalctl --vacuum-time`, `--rotate`, `--cursor-file`;
  `ss -D`, `ss -K`) and exposed process environments. Every pattern is now
  full-match with explicit flags.
- Repair allowlist could start `poweroff.target` / `debug-shell.service` or
  stop sshd, auditd and the firewall. Dangerous units are refused.
- The agent's `fix_action` ignored maintenance windows and reported failed
  commands as executed.
- A mistyped maintenance window silently disabled change control; it now blocks.
- Blueprint path rules were bypassable by letter case and symlinks, and allowed
  files that root executes.
- Out-of-band approvals could be claimed by a different request, claimed twice
  under a race, and self-approved from the requesting job's own log.
- Audit log: concurrent writers forked the chain; removing the tail was
  undetectable.
- Dashboard: no authentication on non-loopback binds; no Host validation.
- Fleet: captured reports could be replayed; any token could report as any node.
- Unattended apt upgrades lost `DEBIAN_FRONTEND` under sudo and could hang on a
  conffile prompt; a timeout orphaned dpkg mid-transaction.

### Fixed

- Patrols crashed (`KeyError: 'text'`) whenever a compliance finding was the
  first to page — the default on macOS.
- macOS: a dozen APFS system volumes and mounted disk images were reported as
  disks; "/" reported the sealed system volume's 0.5% instead of the
  container's real fill; listening sockets, real user accounts and
  `authorized_keys` were invisible without root; the Darwin kernel was looked
  up as a Linux kernel; `du --max-depth` failed; Ubuntu packs ran on Macs.
- Anomaly detection never fired on a metric that had been constant, and fired
  constantly on 0.1-point ticks; anomalies are now one per excursion.
- Top CPU processes were always 0%.
- Drift flapped on ephemeral UDP ports, per-app launchd labels, Windows task
  run times, crontab line numbers, and tools missing from a scheduler's PATH.
- Certificate renewal targeted every certbot lineage, validated the old
  certificate, false-failed normal ACME chains, and reported no-op renewals as
  complete.
- CVE severity: only the first 25 findings were scored, and CVSS vectors could
  never rate *critical*. Vectors are now scored with the CVSS 3.x formula.
- Retention only ran under `wrench watch`, and deleted accepted baselines after
  30 days. Scheduled patrols now prune; the newest snapshot of each kind is kept.
- `install-service` reported success when the scheduler refused the job; the
  launchd job had no PATH and no log.
- Backups: a job that failed every night read as fresh; forecast paged on
  low-confidence trends; the notification inbox could lose records.
- The setup wizard crashed listing models (undefined name).

### Changed

- The store uses WAL with a 30 s busy timeout and versioned migrations.
- `doctor` treats "no brain configured" as a supported mode, and reports
  privileges, data-dir permissions, audit integrity and patrol freshness.
- Forecast never pages on memory or swap projections.
