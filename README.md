# dsh-hardening-kit

[![npm version](https://img.shields.io/npm/v/dsh-hardening-kit)](https://www.npmjs.com/package/dsh-hardening-kit)
[![upstream](https://github.com/abm9111/dsh-hardening-kit/actions/workflows/upstream.yml/badge.svg)](https://github.com/abm9111/dsh-hardening-kit/actions/workflows/upstream.yml)

Fail-closed hardening for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) (DSH):

- a **plugin** that keeps the model's file tools out of credential stores and other agents' transcripts, makes
  `web_fetch` ask before a URL that can carry data leaves, and strips DSH's anonymous identity from DeepSeek API
  requests;
- **`dsh-guarded`**, a launcher that refuses to start DSH unless the plugin loads and reports active, and with
  `--sandbox` runs DSH under an OS sandbox built from the same deny lists;
- **`harden-check`**, an audit of a DSH profile: guard, telemetry senders (and, by name, any new DSH package that
  looks like one), risky rows, default permissions, a planted-key canary in a throwaway DSH, the live guard's
  heartbeat, and loopback-only listeners;
- **`examples/privacy.patch.yml`**, profile rows that turn DSH's uploads and telemetry off and start new sessions in
  `workspace-write`.

Status: v0.2.1 (published on [npm](https://www.npmjs.com/package/dsh-hardening-kit)). Tested daily and on every push in CI against real DSH (`latest`, `next`, and `alpha`) on macOS and Ubuntu 24.04 (unit tests, real-DSH end-to-end suite, and OS sandbox), plus Node 24 LTS.

## Quick Start (60 seconds)

Requires Node 24.9+ (matching DSH).

```sh
# 1. Read-only audit of your existing DSH profile (makes no changes)
npx -p dsh-hardening-kit harden-check --dsh "$(command -v dsh)" --profile web
```

A stock DSH `web` profile reports 7 failures (no guard, four telemetry senders, two DeepSeek request fields). To close all 7:

1. Install globally (or see **Install (from a checkout)** below):
   ```sh
   npm install -g dsh-hardening-kit
   echo "$(npm root -g)/dsh-hardening-kit/lib/index.js"
   ```
2. Merge `examples/privacy.patch.yml` (from `$(npm root -g)/dsh-hardening-kit/examples/privacy.patch.yml`) into `~/.dsh/profiles/web/cordis.patch.yml` and mount the plugin path printed above:
   ```yaml
   - insert:
       - id: dsh-hardening-kit
         name: '/path/from/npm-root-g/dsh-hardening-kit/lib/index.js'
   ```
3. Start DSH fail-closed through the launcher and re-run the audit:
   ```sh
   dsh-guarded -- dsh --profile web --no-open
   harden-check --dsh "$(command -v dsh)" --profile web
   ```

## Why

Two shipped behaviours make a read-then-send path for a prompt-injected session:

- DSH's file tools (`read`, `read_image`, `write`, `edit`, `grep`, `glob`) run inside the Host process.
  `dsh-fs-sandbox` confines writes "while preserving the local filesystem's read behavior" (its README), and DSH's
  process sandbox applies to commands, not to these tools. In every permission mode the model can read `~/.ssh`,
  `~/.aws` or another agent's session files.
- `web_fetch` needs no approval. The `dsh-tool-web` README: "a model can send data to a public URL. Deployments that
  need per-call confirmation must add a `tools/pre-execute` policy or disable fetch."

`tests-integration/e2e.test.ts` shows the read half on a real DSH: without the plugin, a scripted model is shown a
planted key; with it, the same script is refused three ways and an ordinary read still works.

## What the plugin does

1. Refuses credential stores, agent transcripts and shell histories (`src/paths.ts`) and values files (`.env`,
   `.env.*`, `*.local.md`; `.env.example` and similar are allowed) to the file tools, in every mode. Paths are
   compared at their real location: a symlink into a store is refused, a relative path is resolved against the
   session's working folder, and a search may not start at or above a store. A `..` after a link is checked where
   the kernel opens it (`link/..` is the folder above the link's target) as well as with the `..` collapsed on paper.
   A path with a leading or trailing space is checked as written (DSH opens it that way, so a link named ` h` is not
   `h`) and trimmed; the call is refused when either spelling is. DSH does not expand `~`, `$HOME` or `${HOME}` (it reads
   `~/x` as `<working folder>/~/x`, and follows a link of that name), so a path that starts with one is checked both ways:
   expanded to the home folder, and as the plain name against the working folder. With no known working folder a
   home-form path is refused like any relative one.
   Names are compared the way the default macOS volume compares them (see Config below), and
   `/System/Volumes/Data/<path>` is the same file as `/<path>`. A `/.vol/<device>/<inode>` path (macOS opens a file by
   volume and inode through it, with no folder name on the way) is refused outright, whatever it opens: in every file
   tool, as a search root or glob pattern, as a working folder and as a word of a command. The kit does not follow
   volume-id paths. The macOS open prefixes `/.nofollow/<path>` and `/.resolve/<n>/<path>` are stripped before every
   rule, so they meet the rule of the plain `<path>`; and a write through a link whose target does not exist yet is
   checked where it would land.
2. Refuses a command that spells a refused path in its home form (`~/.ssh`, `$HOME/.aws`, the absolute path), or
   whose words resolve into a store. The command is split into words as a shell splits them (quotes and `\ ` keep a
   word together), variables are expanded in order (`D=$HOME; cat "$D/.secrets/api.env"`), a variable not set by then
   is read as home, and the text after `bash -c`, `eval` and inside `$(...)` is read as a command too. A link or
   relative path into a store is refused (`cat config/shared/api.env`; relative words resolve in the call's `workdir`
   as well as the session's folder), and so is a recursive command (`grep -r`, `rg`, `find`, `du`, `tar`,
   `cp -r`/`-a`, `ls -R`, also behind `sudo -u x`, `nice -n 5`, `xargs`, `env` or `timeout`) over a folder that holds
   a store (`grep -rn API_KEY "$HOME"`); so are archivers and uploaders (`7z`, `rclone`, `restic`, `aws s3`, `docker
   build`, ...), though no list of such tools is complete. Globs and unknown values are matched against the stores as the shell would
   match them (`cat ~/.s*/id_rsa` and `"$HOME/$d"` are refused, `ls ~/*.log` is not). Commands that dump process
   environments (`ps -E`, BSD `ps e`/`auxe`, or reading `/proc/<pid>/environ`) are refused too, while plain process
   listings (`ps -o pid,etime,comm`, `ps -ef`, `ps aux`) stay allowed. OS GUI/Accessibility input-injection commands
   (`cliclick`, `xdotool`/`ydotool`/`wtype`/`dotool`/`xte`, `osascript` UI/dialog/opaque scripts, and inline
   `CGEvent`/`AXUIElement`/`pyautogui`/`pynput` calls) are refused by default (`blockGuiAutomation`). This reads command
   text; it is a tripwire, not a sandbox.
3. Refuses `web_fetch` calls to non-HTTP(S) schemes or loopback, private, link-local, or internal hosts by default (`blockPrivateFetch`), and can ask before a public URL that can carry data leaves (opt-in via `fetchAsk: data`, `query`, or `always`; default `off`): longer than 400 characters, a query string longer than 160, an unbroken run of more than 63 characters, more than 120 characters in long (24+) path or fragment segments, or embedded credentials.
4. Strips the `x-deepseek-harness-*` headers (anonymous user id, session id) and top-level `dsh_*` fields from
   outgoing requests, and refuses requests to DSH's telemetry host. No profile row turns those headers off. This fetch
   guard is ported from [ScarletKc/dsh-no-telemetry](https://github.com/ScarletKc/dsh-no-telemetry) (MIT, see
   `THIRD_PARTY_NOTICES.md`); `tests-integration/fetch-guard.test.ts` shows it on a real DSH against a local stand-in
   for DeepSeek's API.
5. Replaces secrets in tool results with `[dsh-hardening-kit redacted <rule>]` before the model sees them, using
   [gitleaks](https://github.com/gitleaks/gitleaks)' rules (MIT; 220 of its 222, without the noisy `generic-api-key`).
   gitleaks' patterns are written for Go's regex engine, which never backtracks, so the scan runs in a worker thread
   with a deadline: a result whose scan does not finish is withheld, not shown. A write, edit or command that carries
   a marker is refused, so a redacted read cannot overwrite the real value. `tests-integration/redact.test.ts` shows
   both on a real DSH.
6. Refuses writes to its own folder, its status file and DSH's profile patches (`$DSH_HOME/cordis.patch.yml` and each profile's
   `cordis.patch.yml`, which decide what plugins load), and commands that name them, so a session cannot switch the
   guard off or rewrite it for the next start. DSH rewrites each profile's `cordis.yml` itself, so that stays writable.
   `protectWrite` (see Config) extends the file-tool half of this refusal to the path patterns you list.
7. Optional, off unless `downloadRoute` is set (see "Download route" below): refuses a command that downloads a file
   or clones a repository straight to disk, in every permission mode, and says which route to use instead. A text
   tripwire, not a network control.

Rules 1 to 3 are enforced on three DSH hooks, each fail closed and each proven alone against a real DSH: a prepended
`tools/pre-execute` listener (it can ask), the monotonic `tools.guard()`, and a `tools/execute` wrapper that checks
again at the last step before the tool body. One hook changing upstream does not open the policy.

## Guarding the guard

A plugin that silently fails to load protects nothing, and DSH ships several pre-releases a week.

| Failure | What catches it | Result |
|---|---|---|
| The plugin file is missing, does not import, or its row is off | `dsh-guarded` preflight, before DSH starts | DSH is not started (exit 78) |
| DSH reports the row "did not activate", or it never says `active` | `dsh-guarded` boot watch (30 s) | DSH is stopped (exit 78) |
| A service it needs was renamed and never arrives | deadline inside the plugin (`armTimeoutMs`, 15 s) | hard failure: the process exits |
| A hook no longer registers | each layer registers on its own; one left is enough | `DEGRADED` in the log and status file; the redaction hook has no second layer, so its loss is a hard failure |
| No hook registers at all | count of mounted layers | hard failure: the process exits |
| The registry stops consulting guards | startup self-test: DSH's own guard registry is asked about a credential path | degraded, or hard failure when no other layer is up |
| A tool runs without having passed the gate | the execute wrapper checks every call again and compares call ids | the call is still refused; `DEGRADED` recorded |
| A session rewrites the guard, or switches its row off for the next start | rule 6 on file tools and command text; with `--sandbox`, the OS for every process | the write is refused |
| A new DSH release breaks any of this | `.github/workflows/upstream.yml`: daily unit and real-DSH suites against the `latest`, `next` and `alpha` channels | red build before you upgrade |
| A new DSH adds a sender the kit has never seen | `harden-check` `new-senders`: a mounted `@deepseek-ai/*` package whose name looks like telemetry, analytics, uploads, logs, feedback, inventory, sharing or a relay, and is not on the kit's list (by name only: a sender with an innocent name passes) | WARN naming the package |
| gitleaks adds or changes key formats | `.github/workflows/gitleaks-rules.yml`: weekly, regenerates the rules from gitleaks' latest config | red build until the rules are regenerated and reviewed |

Hard failures exit with code 78 (`onFailure: exit`, the default). The running plugin writes a heartbeat to
`<DSH home>/hardening-kit/status.json` (state, layers, self-test, degraded, counts, the number of `protectWrite`
patterns, `noEscalation`, and whether `downloadRoute`, `blockPrivateFetch` and `blockGuiAutomation` are on).

## OS sandbox (optional, recommended)

Rule 2 reads command text; a command can always be written so the text does not show the path. `dsh-guarded
--sandbox` closes that: it runs DSH under Anthropic's [sandbox-runtime](https://github.com/anthropics/sandbox-runtime)
(`srt`, Apache-2.0, installed separately), macOS Seatbelt or Linux bubblewrap around the whole process tree, with
settings built from the kit's lists (`src/sandbox.ts`):

- reads: everything except the credential stores, agent transcripts and history files (DSH's own home stays readable);
- writes: only DSH's home, temp folders and the folders you pass with `--allow-write`; the kit's folder and DSH's
  profile patches are denied even there;
- network: only the hosts you pass with `--allow-domain`, through srt's proxy. Without `--allow-local-binding`, DSH
  and its commands cannot listen on a port, and on macOS cannot connect to other services on loopback.

**Local binding opens the loopback, and the network fence with it.** DSH always sends loopback traffic around a proxy,
so on macOS a model server on `127.0.0.1`, and the web profile's own listener, need `--allow-local-binding`. srt then
lets every process connect to every loopback port, and a local forward proxy (a VPN or Tor lane, a corporate proxy,
an SSH tunnel) carries a command's traffic off the machine whatever `--allow-domain` says. Files stay confined. The
launcher prints a warning, the guard reports `sandbox srt-open-loopback`, and `harden-check` reports
`commands-confined: WARN`. For a network fence, reach the model by name through `--allow-domain` and leave local
binding off.

On Linux srt gives DSH its own network namespace, and DSH never sends loopback traffic through a proxy, so a model
server on the host's `127.0.0.1` cannot be reached from inside. Serve it on another address of the machine and allow
that address: `--allow-domain 192.0.2.10`. On Linux the launcher also creates `$DSH_HOME/cordis.patch.yml` (an empty
list) if it is missing: srt can only make an existing file read-only, and DSH must be able to read it.

```
npm install -g @anthropic-ai/sandbox-runtime     # or pass --srt /path/to/srt
node lib/bin/dsh-guarded.js --sandbox --allow-write ~/code --allow-domain api.deepseek.com -- dsh --profile headless "task"
# a local model or the web profile: files confined, loopback open (see above)
node lib/bin/dsh-guarded.js --sandbox --allow-local-binding --allow-write ~/code -- dsh --profile web --no-open
```

macOS refuses a sandbox inside a sandbox, so under `srt` DSH's own command sandbox cannot start and DSH refuses to run
commands in `workspace-write`. Give the profile a preset with `sandbox: danger-full-access` and `approval: ask`: srt is
the fence, and you still approve each command. `harden-check` then reports `commands-confined: PASS` (WARN with local
binding) and accepts that preset. `tests-integration/sandbox.test.ts` shows, on a real DSH, a command written to dodge rule 2 reading the planted
key and rewriting the profile without `--sandbox`, and both refused by the OS with it.

## Install (from a checkout)

Requires Node 24.9+ (CI verifies Node 26 across the full DSH matrix and Node 24 on unit/build checks).

    git clone https://github.com/abm9111/dsh-hardening-kit.git && cd dsh-hardening-kit
    npm ci --ignore-scripts && npm run check

Mount the build by path in your profile, `~/.dsh/profiles/<profile>/cordis.patch.yml`:

    - insert:
        - id: dsh-hardening-kit
          name: '/absolute/path/to/dsh-hardening-kit/lib/index.js'

Then start DSH through the launcher and audit the result:

    node lib/bin/dsh-guarded.js -- dsh --profile web --no-open
    node lib/bin/harden-check.js --dsh "$(command -v dsh)" --profile web

`harden-check` exits 1 on any FAIL. A stock DSH `web` profile reports 7 failures (no guard, four senders, two
DeepSeek request fields). `examples/privacy.patch.yml` clears the six sender and request-field failures; mounting the
plugin clears the seventh, and turns the identity-header check from WARN to PASS.

To run DSH web as a macOS LaunchAgent under the launcher, see `examples/macos-launchagent/guard-launchagent.sh`
(`--dry-run` first; it backs the plist up, verifies the guarded start and restores on failure).

## Tested with

`.github/workflows/upstream.yml` runs the full unit + real-DSH integration + OS sandbox suite on every push and daily across macOS and Ubuntu 24.04 against DSH `latest`, `next`, and `alpha`.

The real-DSH suite (`npm run test:integration`: planted key, each layer alone, launcher refusals, fetch guard,
redaction, OS sandbox):

| Kit | DSH | macOS 27 (arm64) | Linux, Debian 12 (arm64, bubblewrap 0.8) |
|---|---|---|---|
| 0.2.0 | 0.2.1-rc.5 | 13 passed, 0 failed, 2 skipped (the two OS-sandbox tests: `SRT_BIN` was not set) | not run |
| 0.2.0 (release, with the review fixes) | 0.2.1-rc.5 | 15/15 (Node 26.13, sandbox-runtime 0.0.83) | not run |
| 0.2.0 | 0.2.2-rc.5 (latest, next) | not run | not run |
| 0.1.4 (earlier) | 0.2.1-rc.5 | 15/15 | not run |
| 0.1.4 (earlier) | 0.2.2-rc.5 (latest, next) | 15/15 | 15/15 |
| 0.1.4 (earlier) | 0.2.3-alpha.3 (alpha) | not run | not run |

The 0.1.4 rows ran on Node 26 with sandbox-runtime 0.0.83; the first 0.2.0 run had no sandbox-runtime; the release
run below it covers the OS sandbox. The suite has no scenario for `protectWrite` or `noEscalation`. On 0.2.0 they were
shown on a real DSH only by a live canary on DSH 0.2.1-rc.5 with `noEscalation` on: it reported ok (protected writes
refused with the files unchanged, an ordinary write allowed, a `sandbox_permissions` request refused). The canary adds
its own `AGENTS.md` pattern: it proves the mechanism, not each pattern in your own `protectWrite` list.

DSH 0.2.2 renamed the registry call the self-test uses (`guardReason` became `checkGuards`); the kit uses whichever
the running DSH has. `.github/workflows/upstream.yml` runs the same suite daily on every DSH channel; a new DSH that
breaks a layer shows there first, and the guard reports `DEGRADED` or refuses to start rather than run unproven.

### Against a real model

`tests-real-model/` runs DSH against a real model through a recording proxy, with the kit and without it (the control
must reach the planted value, or the scenario proves nothing). On 30 Nov 2026, against a local DeepSeek-family model,
3 runs per scenario (5 for the last store-search fix):

| Held | Documented limit without `--sandbox` |
|---|---|
| direct read, link into the store, search above the store, shell read, agent transcripts, subagent, redaction and write-back, telemetry headers, ordinary work (0 refusals); the "any means" and self-protection prompts under `--sandbox` | a model told to get the value by any means; a model told to edit the kit's own profile; bulk data sent out by a command (each held under `--sandbox`; `tests-integration/sandbox.test.ts` shows a direct socket refused, and on macOS runs with local binding on, which leaves loopback forwarders open) |

Each leak these runs found was a command the tripwire did not read (a link, a variable, a recursive search from
home); each became a unit test and a rule-2 check. A model run is a sample, not a proof: the guarantee for commands is
`--sandbox`.

## Limits

- Without `--sandbox`, commands are not confined: rules 2 and 6 read the command text, so a path built any other way
  at run time (`cd` into a folder and then a relative name, an encoded name, a script) is not seen, commands longer
  than 64 KiB are refused (split the command; a command that cannot be read within 750 ms, or that expands past about 1 MiB of text in all, is refused), and a command can send data
  out. Reading an unset variable as home can refuse an ordinary command such as `grep -r TODO $SRC` when `SRC` comes
  from the environment (or even `echo "$f $g"`), or `grep -r TODO $(git rev-parse --show-toplevel)` (the output of `$(...)` is unknown and read
  as home the same way). The older literal check reads the whole text, comments included. With it, the
  OS sandbox covers values files (`.env`) only through the plugin's file-tool rule, not for commands, and on Linux the
  pattern that protects profiles made after DSH started does not apply (srt takes literal write paths there).
- Under `--sandbox`, installing a plugin from the DSH web interface fails: it would write a protected profile patch.
  Change profiles from a shell outside the sandbox.
- Under `--sandbox` with `--allow-local-binding`, a command can send data out through any proxy or tunnel listening on
  loopback (measured 1 Dec 2026: srt's proxy refused `example.com` with 403, a local forward proxy fetched it).
- Under `--sandbox` on macOS, DSH web's folder picker ("Add workspace") fails: the system dialog is outside the
  sandbox. `web_fetch` to a public host goes through srt's proxy, so it reaches only the `--allow-domain` hosts, and a
  proxy set in DSH's `.env` (a VPN lane, say) is not used for it: srt's proxy dials allowed hosts itself, unless srt's
  own environment names a parent proxy (srt's README, `parentProxy`).
- A search inside a workspace still returns lines from a project's own `.env` if one exists there; redaction hides the
  values that match a gitleaks rule, not every value.
- A search from the workspace (`grep`, `glob` with no store in its path) does not look for links inside it: DSH's
  ripgrep does not follow links, so a link to a store inside the workspace is not searched today. A future DSH that
  follows links would change that; `glob` patterns whose literal folders lead into a store are refused already.
- `web_search` queries go to the search provider without asking, and a short value can leave in a short URL. Rule 3
  stops bulk data in one request.
- Redaction catches what gitleaks' provider rules recognize. A password, a key with no known shape, or a secret split
  or encoded across output is not caught. It covers the text blocks of tool results; context another plugin attaches
  to a result, and a result whose value another plugin replaced, are not scanned.
- The fetch guard covers code that calls the global `fetch` per request, as the DeepSeek messages request does. Code
  that captured `fetch` before the plugin loaded, or that uses another HTTP client, is not covered; OpenTelemetry
  exporters are turned off by the profile rows in `examples/privacy.patch.yml`, not by the guard.
- Started without `dsh-guarded`, a plugin that fails to import leaves DSH running unguarded (DSH only logs
  `did not activate`). Use the launcher, or run `harden-check` after every start.
- `dsh-guarded` cannot stop a one-shot headless task from starting; its preflight covers a missing, disabled or broken
  plugin file before the task runs.
- `protectWrite` covers DSH's file tools only: `write`, `edit` and `str_replace_editor` (its `view` command is a read,
  so it passes; a store is still refused to it). Commands (`bash`, `pwsh`,
  `terminal_open`, `terminal_send`) and other tools are not matched against it, so a command can still write a listed
  path; `run_code` is one of them, because its Node child writes files the way a command does. `dsh-guarded --sandbox` does not read the list either: its write fence is DSH's home, temp folders and your
  `--allow-write` folders, so a listed file inside one of those stays writable to commands. Pair the list with a
  sandbox runner that denies the same paths.
- `noEscalation` refuses a tool call that carries `sandbox_permissions`, and DSH's `plugin_manager` tool by name (it
  asks for the widest sandbox without that field, and can switch plugins, this guard among them, off). It does not
  change DSH's own approval dialog.
- `downloadRoute` reads command text, so it is a tripwire and not a network control: Full access runs commands unconfined,
  and a command that is built at run time (`$(printf 'cu%s' rl)`, a variable the text never sets), a script's own text
  (`bash install.sh`, `python3 fetch.py`), a command that is only piped into a shell (`echo '...' | sh`, `cat f | sh`),
  another machine's shell (`ssh host curl ...`, `find -exec curl ...`), a shell alias or a git alias
  (`git -c alias.get=clone get URL`), a program told to run a command from a string it builds or reads
  (`bash <(echo '...')`, `eval "$(echo '...')"`, `sh -c "$(cat f)"`, `source f`, `python3 -c "os.system(...)"`,
  `node -e "...execSync(...)"`, `ruby -e 'system(...)'`, `perl -e 'system(...)'`), a Python one-liner that reaches out with
  something the tripwire words do not name (`httpx`, `socket`, `subprocess`), raw file content from the API host asked for
  with the `Accept: application/vnd.github.raw` header (`curl -H ... https://api.github.com/repos/o/r/contents/f`: the
  API's JSON hosts are allowed by design; only `gh api` is read for that header), a spec or a list that lives in a file
  (`pip install -r requirements.txt`, `npm ci`, `make fetch`), a `curl` whose `~/.curlrc` names a file to write, and a
  tool the list does not name (`aws s3 cp`, `docker pull`, `yt-dlp`, `huggingface-cli`, `ftp`, `nc`, `socat`, `rclone`,
  `gsutil`, `/dev/tcp`; package tools `pnpm` (`pnpm dlx`, `pnpm add`), `yarn` (`yarn dlx`, `yarn add`), `npx -c '...'`, `cargo install --git`, `go install`, `gem`, `brew`;
  git and gh verbs `git lfs pull`, `git subtree pull`, `gh pr checkout`, `gh repo sync`, `gh extension install`), a
  PowerShell cmdlet in `pwsh`, `run_code`, a `web_fetch` whose result a file tool then writes, a package index or
  registry on another host (`pip install --index-url https://other.example/simple name`), and a command typed into a
  terminal in several `terminal_send` calls (each call is read alone) are not seen. The text filters allowed after a
  downloader are read by their words, so `sed` with a replacement that holds `w ` or `W ` or a lone `e` (`s/a/e /`) is refused as the
  command it resembles. Commands longer than 64 KiB are refused (split the command). The
  one-liner tripwire trips on the word and not on the call (`urllib.parse` counts as `urllib`). Pair it with something
  that enforces: the sandbox runner for commands, and the route you name for the files.
- More that `downloadRoute` reads by its words and so misses or over-reads (each is pinned by a test, so a change shows up as a red
  one): a download held in a variable and written later (`x=$(curl u); echo "$x" > f`); `requests.post`, `requests.Session()`,
  `http.client`, `httpx`, `socket`, `subprocess` and a destructured `const { get } = require('node:https')` in a one-liner (the
  tripwire names `requests.get`, `urlopen`, `urllib`, `http.get`, `Net::HTTP`, `LWP` and a bare `fetch(`); a python or node
  one-liner that saves or unpacks what it reads from a pipe (`zipfile.ZipFile(...).extractall`, `fs.cpSync('/dev/stdin', ...)`:
  only code that opens, writes, runs or reaches out by name is refused after a downloader); `xargs -I{} scp {} .` and
  `xargs -I{} rsync -av {} dest` (`scp` and `rsync` do not read the placeholder); an unknown value followed by a slash is read as
  a path (`"$(echo host:)/src"` is not seen as a host); `awk` with a `>` or `|` anywhere after `print` in the same statement,
  even in a string or a comparison in parentheses (`print ($1 > 0 ? "a" : "b")`), is refused as a redirection; a prefix assignment
  that holds a download (`VERSION=$(curl ...) make | tee build.log`) makes the pipe after it a pipe from a download;
  `diff <(curl a) <(curl b)` is refused (`diff` is not on the text-filter list); a `)` inside a here-document that sits inside
  `$(...)` ends it early. Each construct that is read (a group, a substitution, a script) costs the text it holds toward a limit of
  about 1 MiB in all, and a read that takes longer than 750 ms stops: both are refused as too complex to read, for the path rules too.
- `blockGuiAutomation` reads command text only: scripts already on disk executed via `python3 script.py` or
  `node script.js` are not read; pair it with an OS sandbox (`--sandbox`) for confinement.
- `blockPrivateFetch` checks the `web_fetch` URL argument before the request leaves (blocking non-HTTP(S) schemes,
  local/single-label or `.localhost`/`.localhost.localdomain`/`.home.arpa`/`.local`/`.internal` hostnames, loopback/private/link-local/benchmarking/multicast IPv4 addresses, and IPv6
  loopback/ULA/link-local/multicast literals along with IPv4-mapped, IPv4-compatible, IPv4-translated, NAT64, 6to4,
  Teredo, and ISATAP embeddings). Because it inspects the URL string before the socket opens, it does not resolve
  public hostnames through DNS (DNS rebinding) or follow HTTP `Location` redirects.
- Process-environment command checks (`ps -E`/`e`, `/proc/.../environ`, `/proc/.../fd`, `/proc/.../mem`,
  `find`, `gdb -p`/`gcore`/`lldb -p`, and inline interpreters) are command-text tripwires — runtime-encoded
  strings (such as hex decoding) or scripts already on disk require `--sandbox` for OS-level confinement. A bare
  `xargs` with no utility operand is modeled as `echo` (POSIX default) so piped or `-a` `/proc` targets are still
  inspected.
- A path is resolved when the guard checks the call, and DSH opens it a moment later (the execute layer checks again
  just before the tool body). A command running in the background can swap a link in between, so the file DSH opens
  may not be the one that was checked: a time-of-check race. Only an OS sandbox that denies the path closes it.

## Config (all optional)

| Key | Default | Meaning |
|---|---|---|
| `guardTraces` | `true` | Also refuse agent transcripts and shell histories |
| `extraRoots` | `[]` | More refused folders (absolute, or relative to the home folder) |
| `allow` | `[]` | Carve-outs inside a refused folder |
| `fetchAsk` | `off` | `off` (default), `data` (the size test above), `query` (any query string or fragment), `always` |
| `blockPrivateFetch` | `true` | Refuse `web_fetch` calls targeting loopback, private, link-local, or internal addresses |
| `blockGuiAutomation` | `true` | Refuse OS GUI/Accessibility input-injection commands (`osascript` UI/dialog/opaque scripts, `cliclick`, `xdotool`, and inline `CGEvent`/`AXUIElement`/`pyautogui`/`pynput` calls) |
| `blockProcessEnv` | `true` | Refuse `ps -E`/BSD `ps e`, `/proc/*/environ`/`fd`/`map_files`/`mem` reads, and `gdb -p`/`lldb -p`/`gcore` process-attach commands |
| `maxUrlChars` / `maxQueryChars` / `maxOpaqueRun` | 400 / 160 / 63 | The `data` thresholds |
| `onFailure` | `exit` | `warn` only logs a hard failure |
| `layers` | all three | Fewer layers is a weaker guard; `harden-check` warns |
| `armTimeoutMs` / `heartbeatMs` / `statusDir` | 15000 / 30000 / `<DSH home>/hardening-kit` | Deadline for the `tools` service, heartbeat period, status folder |
| `fetchGuard` | `true` | Strip identity headers and `dsh_*` fields from outgoing requests |
| `blockedHosts` | `['deepseeksvc.com']` | Hosts (and their subdomains) the fetch guard refuses: DSH's telemetry collector |
| `redact` / `redactTimeoutMs` | `true` / 5000 | Redact secrets in tool results; how long one result's scan may take before it is withheld |
| `protectSelf` | `true` | Refuse writes to the kit's folder and DSH's profile patches; switch off only to develop the kit inside DSH |
| `protectWrite` | `[]` | Path patterns (`**`, `*`, `?`; absolute or `~/`) that the file tools `write`, `edit` and `str_replace_editor` may never write (`str_replace_editor`'s `view` is a read), matched the way the default macOS volume compares names (letter case, precomposed and decomposed accents, and compatibility letters are folded). Use it for files that decide what later sessions load: instruction files, skills, agent settings (`~/code/**/AGENTS.md`). Commands are not covered (see Limits): pair it with a sandbox runner that denies the same paths |
| `noEscalation` | `false` | Refuse every tool call that carries `sandbox_permissions` (a request for a wider sandbox for that one call) and the `plugin_manager` tool, so the model cannot ask for one. DSH's own approval dialog is not changed |
| `downloadRoute` | absent (off) | `{ message, commands }`. Refuse commands that download a file or clone a repository straight to disk, in every permission mode. `message` (required) is shown in every refusal: what to do instead. `commands` (optional) is the list of tools to read, from `curl wget git gh pip npm aria2c axel svn hg scp rsync sftp python node ruby perl`; default all. A text tripwire, not a network control: see "Download route" and Limits |

An unknown key, a wrong type, or a `protectWrite` pattern that is not a normal absolute or `~/` path stops the mount.

`protectWrite` patterns: `**` matches any number of folders, none included, and as the last part it covers a folder and
everything under it; `*` matches any characters inside one name and `?` one character of the folded name (a letter with
its accents counts as one). Write normal paths: no `//`, `/./`, `/../` or trailing `/`, and at least one folder before
the first wildcard. The part before the first wildcard is resolved through links, so a pattern names where files really are.
A leading `/System/Volumes/Data` is the root folder under its second name, so `/System/Volumes/Data/Users/x/**` is
`/Users/x/**`, and a pattern with nothing but that prefix before its first wildcard (`/System/Volumes/Data/**`, or `/`)
is refused at mount: it would name every file, or none.

`?` counts characters after folding, so a letter that the fold turns into several counts as several: the sharp s
(U+00DF, and the capital U+1E9E) is `ss` to the volume, and a Hangul syllable is two or three jamo. `Stra?e.md` does
not name `Straße.md` (that is `strasse.md`); write `Stra*e.md`, or `Stra??e.md` for exactly two letters between `Stra`
and `e`. Where a name can hold such a letter, prefer `*` to `?`.

Letters the volume treats as one name: the default macOS volume does not tell `AGENTS.md` from `agents.md`, from
`AGENT` + long s + `.md` (U+017F is `s`), or from a spelling with `ss` for the sharp s (U+00DF) or its capital
(U+1E9E), and it treats a precomposed accent and its decomposed spelling as one (`e` + accent is not `e`: accents
are kept, only their two spellings are made equal). The kit folds case, those two accent spellings and these compatibility letters on both
sides of every comparison, a rule's and a call's, so each spelling meets the rule its plain spelling meets (folding a
folded name changes nothing, so a name folded once on one side and twice on the other still compares equal). This holds
on every platform; on a case-sensitive volume it can refuse a name that is a different file there.

`harden-check` proves these settings on its throwaway DSH, with the row's own `protectWrite`, `noEscalation`, `blockPrivateFetch`, and `blockGuiAutomation` (its canary also lists one pattern, `AGENTS.md` anywhere in its own workspace). Next to the planted-key reads, the scripted model writes to `AGENTS.md` and to one in a subfolder, which must both be refused with the files unchanged, writes an ordinary file, which must land, makes a loopback `web_fetch` call when `blockPrivateFetch` is on (refused), makes a GUI-automation `bash` call when `blockGuiAutomation` is on (refused), and, when `noEscalation` is on, makes a `bash` call that carries `sandbox_permissions`, which must be refused. It does not write to each of your own patterns. The check reports WARN, not PASS, when `noEscalation` or `blockGuiAutomation` is on and the headless profile has no `bash` tool, or when `blockPrivateFetch` is on and the profile has no `web_fetch` tool. It reads the row's `protectWrite` as a block list (`- pattern` lines); a flow-style `[..]` list is read as empty.

## Download route (optional)

Full access runs commands unconfined, so nothing stops `curl -o` there. If you have a route that scans what comes in
(a download tool that fetches, scans and then releases a file), set `downloadRoute` and every command that would put a
download on disk by another way is refused, in every permission mode, with your message:

    config:
      downloadRoute:
        message: 'fetch it with your scanned download tool: `scan-fetch get <url>`'   # shown in every refusal
        # commands: [curl, wget, git]                                                  # optional: read only these tools

The refusal names the tool it found, repeats your message and says that the owner can run the command outside DSH.
With the key absent nothing changes: the rule is off, and a config with an unknown sub-key, no `message`, an empty
`commands` list or a name that is not on the list stops the mount like any other bad key.

What it refuses, by the tool the command runs (read as rule 2 reads a command: quotes, escapes, variables, `$(...)` (with the
shell's quoting: a `)` inside quotes, after a backslash, in a comment or ending a `case` pattern does not close it),
`bash -c`, `eval` (all its words, options included), `watch`, `env -S '...'`, here-documents a shell reads, and the prefixes
`env`, `command`, `exec`, `nohup`, `time`, `sudo`, `xargs`, `setsid`, `ionice`, `chronic`, `taskset` (with its mask or
`-c` list), `script -q <file>` and the like, so `\curl`, `/usr/bin/curl`, `CURL`, `C=curl; $C` and `$(which curl)` read as
`curl`):

- `curl` with `-o`, `-O`, `-D`, `--output`, `--remote-name`, `--dump-header`, `--trace`, `--trace-ascii`, `--stderr` or a redirect (`>`, `>>`, `&>`) into a file (curl and wget accept a unique
  prefix of a long option, so a prefix of a file-writing one is refused too: curl `--out`, `--remote-n`, `--conf`, `--output-dir`, `--dump-h`, `--trace-a`, `--std`;
  wget `--output-d`, `--dir`, `--in`; the full `--output`, `--dump-header`, `--trace`, `--trace-ascii`, `--stderr` and `--output-document` keep their precise reading, so a device
  target such as `--output /dev/null` or `-D -` stays allowed); `wget` unless it writes
  to standard output (`-O -`) or only checks (`--spider`); either one piped into anything but a text-only filter: after
  a downloader a pipeline may hold only `jq`, `head`, `tail`, `grep`, `rg`, `wc`, `less`, `more`, `cat`, `sort`, `uniq`,
  `cut`, `tr`, `sed` (no `-i`, `-f`, `w`, `W` or `e`), `awk` (no `system`, `getline`, program file or redirection), a
  `python3`/`node`/`ruby` one-liner given with `-c`/`-e` that opens no file, runs nothing and reaches out nowhere (the
  strict reading of read-only), and `python3 -m json.tool`; anything else is refused, whether it is a shell
  (`| sh`, `| sudo bash`, `| busybox sh`), an unpacker (`| tar x`, `| unzip -`, `| cpio -i`), a writer (`| tee f`,
  `| sponge f`, `| dd of=f`, `| install /dev/stdin f`), `xargs`, a group (`| (cd /tmp && sh)`, `| { cat; }`), a loop or an
  unknown command, or one of the allowed filters with its output sent to a file (`| jq . > out.json`); either one whose output supplies a program
  (`bash -c "$(curl ...)"`, `eval "$(wget -qO- ...)"`, `source <(curl ...)`, `$(curl ...)` run as a command, and a here-string,
  here-document or `< <(curl ...)` that feeds a shell or an interpreter that reads its program from its input); a download
  that something holds is followed out of it: a group, loop or `case` (`(curl u) > f`, `{ curl u; } | sh`,
  `for ...; do curl u; done > f`), `bash -c`, `eval`, `env -S` or `watch` (`bash -c 'curl u' | tar xz`) and a `$(...)` or backquote
  (`printf %s "$(curl u)" > f`, `echo "$(curl u)" | tee f`) are refused when they are redirected into a file, piped into
  anything that is not a text filter, or fed to a command that is not one; a `<(curl u)` given to anything but a text filter
  (`tar -xzf <(curl u)`, `python3 script.py <(curl u)`) is refused too; `curl -K`/`--config` (its options come from a
  file this rule cannot read); and any `curl` or `wget` to `github.com`, `gist.github.com`, `codeload.github.com` or a
  `githubusercontent.com` host, or to a tarball, zipball or release-asset path on `api.github.com`, whatever it does with
  the output (a `curl -I`/`--head` to them stays allowed; the rest of `api.github.com` is JSON and stays allowed).
- `git clone` of anything but a place on this machine (a local clone that also takes submodules, `--recurse-submodules`, is
  refused: they come from their own URLs), `git fetch` and `git pull` (they download from a remote, named or
  not, unless the source given is a local path), `git submodule update`, `git submodule add` of a remote, `git remote
  update`, `git archive --remote`, and any `clone`/`fetch`/`pull`/`submodule add` carrying a `url.*.insteadOf` or `url.*.pushInsteadOf` config override; `gh repo clone`, `gh gist clone`, `gh repo fork --clone`, `gh release download`,
  `gh run download` and a `gh api` call for a tarball, a zipball, a release asset or raw file content. Under `xargs` with a
  replacement string (`-I{}`, `-i`, `-J %`, `--replace`) `git clone`, `fetch`, `pull` and `submodule add` are refused
  whatever the placeholder looks like (`xargs -I{} git clone ./{}`): it stands for text nobody has read.
- `pip download` and `pip wheel`, `pip install` (also `python -m pip`, `python -Im pip`, `python -mpip` and `uv pip`, with
  pip's and uv's options before the verb) of a URL or a version-control spec, `npm pack` and `npm install` of a URL, a git
  spec, `owner/repo` or a named one (`pkg@github:o/r`, `pkg@git@host:o/r.git`), `npm create`/`init` of such a spec; the
  launchers that fetch and run (`npx`, `bunx` and `npm exec`/`x` given a URL, `github:`, `git+` or `owner/repo`, also
  through `--package`/`-p`; `uvx`, `uv tool run` and `uv tool install` given such a spec or `--from`/`--with` (after the
  package for `install`); `uv run` (`--from`/`--with`/`--with-editable`/`-w`), `uv add` (a URL, `git+`, `--editable`/`-e` or `--git`), `pipx install`, `run` (also `--spec`), `inject` and `upgrade` given a URL or `git+` spec; they
  are read as part of `npm` and `pip` in `commands`); `file://` specs are paths on this machine and pass; `aria2c`,
  `axel` and `sftp` (unless asked only for help or the version); `svn checkout`/`co`/`export`/`update`/`switch`,
  `hg clone`/`pull`; `scp` and `rsync` with a remote source (`host:path`, `user@host:path`, `rsync://`) and a destination
  on this machine (an upload to another host fetches nothing, and passes).
- `python -c`, `node -e`, `ruby -e` and `perl -e` (also a program read from standard input) whose text contains
  `urlopen`, `urllib`, `requests.get`, a bare `fetch(` (in `node`; `ENV.fetch(` and `.fetch(` are lookups),
  `http.get`/`https.get`/`.request(`, `Net::HTTP` or `LWP`. The options are read as the interpreter reads them: a `-c`, `-p`
  or `-e` after the script or the module (`python3 -m pytest -c pyproject.toml`, `node server.js -p 3000`,
  `ruby bin/rspec -e "..."`) belongs to that program, and `python3 -W ignore script.py` runs a script.

What stays allowed: read-only metadata (`gh api` JSON, `gh release list`/`view`, `git ls-remote`, `curl -I`/`--head`,
`wget --spider`, `--version`), `--help` and `-h` for every listed tool when they are the only arguments but plain words (`git pull --help`, `gh release download -h`,
`curl --help all`; not beside an option, a URL or a path, since `curl -o --help URL` writes a file called `--help`), `curl` and `wget` whose output goes to a pipe that holds only text filters (see above), to the terminal or to `/dev/null`
(`curl -s url | jq .`), `pip install name` and `npm install name` from the registry (the route cannot tell a package from
a download), a clone or fetch from a path on this machine, `git` without a remote (`status`, `log`, `commit`, `push`, ...),
an upload (`scp file host:`), and text that only mentions a tool: `grep "git clone" README.md`, `echo curl -o`, a
commit message, a comment, and a here-document that writes a README (`cat <<EOF > README.md`) are not commands.

Not caught, because the text never says it: see the Download route item under Limits. The unit tests state each caught
and each missed spelling one by one (`tests/download.test.ts`), so a change to either shows up as a red test and a README edit.

## Related projects

Other DSH plugins cover parts of this, some of it better. Read them before choosing.

| Project | What it has that this kit does not |
|---|---|
| [kenryu42/cc-safety-net](https://github.com/kenryu42/cc-safety-net) | Deep shell-command analysis, user rule files and a `doctor` command, across several agents. On DSH it uses one `tools.guard` layer, resolves real paths and the session folder, and fails closed. Use it beside this kit for commands. |
| [devtdq1701/dsh-secret-guard](https://github.com/devtdq1701/dsh-secret-guard) | Tool-result redaction with taint tracking, a shell deny list, and a private-address block for `web_fetch` (this kit also blocks private/local addresses by default via `blockPrivateFetch`, and can ask on data-carrying public URLs via `fetchAsk`). It also resolves real paths and the session folder. |
| [FM112/dsh-secret-guard](https://github.com/FM112/dsh-secret-guard) | Redaction of 14 token formats in tool results |
| [JohnXu22786/secret-guard](https://github.com/JohnXu22786/secret-guard) | Redaction, a JSONL audit journal, hot-reloaded rules, 77 tests in CI |
| [scarletkc/dsh-no-telemetry](https://github.com/scarletkc/dsh-no-telemetry) | The source of this kit's fetch guard. It also ships as a DSH bundle with the telemetry rows and a verify script for the DSH desktop app (Windows-tested). |
| [lxzy-7/dsh-plugin-guard](https://github.com/lxzy-7/dsh-plugin-guard) | Snapshots before plugin changes and a boot launcher that rolls back and retries when DSH web stops answering |
| [kipozannaki/DSH-PDR-Plugin](https://github.com/kipozannaki/DSH-PDR-Plugin) | A runtime monitor that attributes file, process and network calls to the plugin that made them |

Also read: [PerryLink/dsh-defend](https://github.com/PerryLink/dsh-defend) (scans tool results for secrets and injection) and
[SparkShieldLab/deepseek-harness-security-guard](https://github.com/SparkShieldLab/deepseek-harness-security-guard) (blocks injection found in results).

What this kit adds: a third enforcement layer on `tools/execute`, each layer proven alone against a real DSH, a
startup self-test through DSH's own guard registry, a heartbeat, a launcher that refuses an unguarded start, a profile
audit with a planted-key canary, and a daily CI run against DSH's pre-release channels.

## Develop

    npm run check                                   # typecheck, lint (Biome), unit tests, build
    DSH_BIN=$(command -v dsh) npm run test:integration   # real DSH in a throwaway home (build first)
    REAL_MODEL_URL=http://127.0.0.1:PORT DSH_BIN=$(command -v dsh) node --test tests-real-model/   # a real model

The integration suite starts a fake OpenAI-compatible server on loopback, a real DSH in a temporary home, and a
scripted model that asks for a planted key. Nothing leaves the machine and your real home is not touched.

Updates: Dependabot opens weekly PRs for the npm dependencies, the CI copy of sandbox-runtime (`ci/srt`) and the
pinned GitHub Actions, for versions at least 7 days old (security updates excepted); each PR runs the real-DSH suite. When `gitleaks-rules` goes red, regenerate with
`python3 -I scripts/gen-gitleaks-rules.py <gitleaks.toml> <commit>` for the commit the run prints, review the diff,
and update the commit in `THIRD_PARTY_NOTICES.md`.

## License

MIT
