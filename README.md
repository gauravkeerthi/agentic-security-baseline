# Agentic Security Baseline

A harness-agnostic security baseline for self-hosted fleets of LLM agents: the agents that read your email, browse the web, install skills, run shell commands and commit to git, often while nobody is watching.

It exists because EDR and a firewall do not see a hijacked agent. A hijacked agent is a signed, allow-listed process making HTTPS calls to reputable hosts with valid credentials. The defence has to sit between the agent and its tools, credentials and network. This repo is that layer, written down and partly automated.

It works with Claude Code, OpenAI Codex CLI, Gemini CLI, GitHub Copilot CLI, Grok Build (Cursor), OpenClaw, and custom loops (LangGraph and the like). The policy is one file; the harness adapters are thin.

**Install once, then it is yours.** The installer lays down tools, pattern files and a policy template into your fleet. After that you maintain a short list of things (allow lists, the lockfile when you update an extension, pattern files when a new technique appears). There is no service, no subscription, no cloud account, and no dependency on the people who wrote this.

## Start here

| If you want to | Read |
|---|---|
| understand what you are defending against | [docs/01-threat-model.md](docs/01-threat-model.md) |
| see the evidence (real incidents, 2024 to Dec 2026) | [docs/05-incident-log.md](docs/05-incident-log.md) |
| pick controls, with pros, cons and tradeoffs | [docs/02-controls-catalog.md](docs/02-controls-catalog.md) |
| know what to do first, second, third | [docs/03-recommended-baseline.md](docs/03-recommended-baseline.md) |
| map it onto your harness | [docs/04-harness-matrix.md](docs/04-harness-matrix.md) and [adapters/](adapters/) |
| audit a fleet | [checklists/baseline-checklist.md](checklists/baseline-checklist.md) |
| review a skill, plugin or rules file | [checklists/skill-review-checklist.md](checklists/skill-review-checklist.md) |
| review an MCP server | [checklists/mcp-server-review-checklist.md](checklists/mcp-server-review-checklist.md) |
| add an agent | [checklists/new-agent-checklist.md](checklists/new-agent-checklist.md) |
| see the sources | [docs/06-references.md](docs/06-references.md) |

## The short version

1. **Partition.** No agent session holds all three of: untrusted input, sensitive access, external actions. Readers hand off; actors act only on approved artifacts; the scheduler gets the fewest tools.
2. **Gate deterministically.** No permission-bypass flags on hosts with credentials. Every unattended agent runs behind a fail-closed pre-tool hook that encodes its profile. Irreversible actions always route to a human, invoked by the hook, not the model.
3. **Read freely, guard sends.** Any agent may read any host. Data leaving (request bodies, uploads, data in URLs, secrets, raw channels) goes only to hosts in the agent's `send_to`; anything else asks a human, or is denied when nobody is there. A proxy covers what self-written programs send.
4. **Pin and review every extension.** Vendored, hash-locked, scanned, read by a human, no auto-update. Repo-supplied agent config is untrusted. The agent cannot write its own config.
5. **Keep secrets out of reach.** Per-agent identity, read-deny on credential paths, separate OS user or VM for anything unattended, broker for the credentials that matter.
6. **Sanitise, mark and stage.** Strip hidden text, wrap every tool result with its source, and never sync external content straight into trusted knowledge.
7. **Log where the agent cannot write, plant canaries, and test it quarterly.**

## Install

```bash
git clone <this repo> ~/agentic-security-baseline
cd ~/agentic-security-baseline
./install.sh --target ~/your-fleet --harness claude-code     # or codex | gemini-cli | copilot-cli | openclaw | none
                                                             # add --with-proxy for the optional read-only-web proxy
```

The installer:

- copies `tools/`, `patterns/`, `checklists/` and the chosen adapter into `<target>/security/`;
- creates `<target>/security/agent-policy.yaml` from the example if it does not exist, and never overwrites it afterwards;
- records a manifest of what it installed, so a later `install.sh` upgrades only files you have not edited and reports the ones you have;
- prints the harness-specific wiring steps (where to point the hook, which managed settings to set) rather than editing your harness config behind your back.

To take a kit update, pull and re-run the installer. It upgrades only the files you have not modified, lists the ones you have as "locally modified, skipped" so you can merge them by hand, and never touches `agent-policy.yaml`:

```bash
cd ~/agentic-security-baseline && git pull && ./install.sh --target ~/your-fleet --harness claude-code
```

Then:

```bash
cd ~/your-fleet
$EDITOR security/agent-policy.yaml          # profiles, write roots, tools, egress, caps
python3 security/tools/lockfile.py generate # pin every shared extension and MCP server
security/audit.sh                           # Tier 0 and Tier 1 automated checks
```

Private or per-user extensions (any `private/` directory under a skills dir, plus anything you pass with `--exclude GLOB`) are typically left unlocked; shared extensions that every agent loads are locked.

Requirements: bash, Python 3.9 or later with the standard library only (PyYAML is used if present, otherwise a bundled subset parser handles the policy file), `shasum` or `sha256sum`. No network access is needed by any tool in this repo. Stdlib-only is a soft rule: if a dependency is ever added, it is pinned, hashed and scanned.

**Windows:** the hook runs a Unix shell command and `python3`. If anyone runs the fleet on Windows, check that their sessions have a POSIX shell (Git Bash or WSL) and `python3` on `PATH` before enabling the hook. Otherwise every tool call fails closed.

## Read freely, guard sends

Reading is free for every agent and mode: WebFetch, WebSearch, shell `GET`/`HEAD` (curl, wget, httpie without data) and browser navigation, to any host. What the policy hook guards is data leaving:

- **send_guard**: HTTP with a body or a non-read method (curl `-d/--data*/-F/-T/--json/-X POST`, wget `--post-*/--method`, httpie items); data smuggled in a read URL (command output in the URL, a query over 512 characters, a long encoded query value); any query or body to an exfil-service host (a plain `GET` there is a read); scp, sftp, remote rsync, nc/ncat/socat, ssh forwarding or remote commands, ftp, telnet; browser scripts that send (fetch, XMLHttpRequest, sendBeacon, WebSocket, form submits). Allowed only to hosts in `network.send_to` (exact, `*.domain`, or `["*"]`); otherwise "ask" when a person is present and deny when unattended.
- **secret_scan**: about 20 high-confidence secret formats (`patterns/secret-patterns.txt`) in outbound payloads only: URLs, request bodies and headers, the text of MCP send/create/update tools, browser scripts. A hit denies in every mode; an `Authorization` header or `-u` credential going to a `send_to` host is normal API auth and exempt.
- **downloads**: a download whose file name or URL path has a dangerous extension (`patterns/dangerous-extensions.txt`: exe, dll, dmg, pkg, msi, sh and similar) needs a human, unless the URL starts with a prefix in the human-maintained `security/approved-downloads.txt`.

## Feature switchboard

Every control belongs to one feature, and each feature can be turned `on`, `off` or `monitor`, fleet-wide under `defaults: features:` or per agent (key by key):

`send_guard`, `secret_scan`, `downloads`, `credential_reads`, `self_protection`, `write_scope`, `run_safety`, `recipients`, `browser_scripts`, `caps`, `kill_switch`; and the ops features read by fleet scripts, `lockfile`, `scanner_gate`, `commit_guard`, `egress_proxy` (off by default).

`monitor` makes the decision, lets the call through, and writes the audit line with `"would": "deny"` and the `"feature"`, so a new control can run for a week before it blocks anything. `tools/report.py` summarises denies, asks and would-denies by feature and reason; `tools/feature.py NAME` prints a state for scripts (exit 0 on, 1 off, 3 monitor). The agent's own tool lists, malformed input and policy errors are not switchable.

## Upgrading from earlier versions

Re-run `install.sh` (above); then review these changes in your `agent-policy.yaml`:

- **`network.allowed_domains` is now `network.send_to`** and means "hosts that may receive data", not "hosts that may be read". The old name still loads with a warning. `allowed_domains: ["*"]` therefore now means "may send anywhere": set `send_to: []` (or named hosts) unless that is what you want.
- **Reads are no longer host-gated**: WebFetch and WebSearch work for every agent that has them, and a plain `GET` to an exfil-service host is allowed (a query or body there is a send).
- **`browser.first_use` and `origins_file` are ignored** (with a warning): navigation is always allowed, and the `--approve-origin` flag is gone. Scripts that send need the tab origin in `send_to`.
- **`inspect.downloads` is a no-op**: the `downloads` feature and `patterns/dangerous-extensions.txt` replace it.
- Pattern files gained `# @feature` tags and two new files (`secret-patterns.txt`, `dangerous-extensions.txt`); unmodified pattern files upgrade with `install.sh`.

## What is in the box

```
docs/            threat model, controls catalog, baseline, harness matrix, incident log, references
checklists/      auditable yes/no lists: baseline, skill review, MCP review, new agent
policy/          agent-policy.example.yaml: the one file that describes your fleet
patterns/        plain-text regex lists the tools read at runtime; extend them (credential, config and
                 exfil lists, dangerous commands, injection phrases, plus network-to-shell,
                 hidden-css, bypass-flags, secret-patterns and dangerous-extensions)
tools/
  policy-hook.py        fail-closed pre-tool hook: profiles, allow-list or deny-list mode per agent,
                        feature switchboard, send guard, secret scan, download approval, compound
                        commands screened segment by segment, inspect-then-allow for unknown scripts,
                        config-path and credential deny, MCP tool lists, stop file, daily caps,
                        JSONL audit log. Reads agent-policy.yaml.
  feature.py            print a switchboard feature's state for scripts (exit 0 on, 1 off, 3 monitor)
  report.py             summarise the audit log: denies, asks and would-denies by feature and reason
  scan-extension.py     scanner for skills, plugins, rules files, MCP configs and agent config dirs:
                        hidden Unicode, HTML comments, CSS-hidden text, encoded blobs, hooks,
                        binaries, network-to-shell, credential paths, instruction-shaped phrases
  sanitize-content.py   normaliser + taint wrapper for fetched content; reports what it stripped
  lockfile.py           generate/verify content hashes for extensions and MCP configs
  mcp-defs-hash.py      hash an MCP server's tool definitions; verify to detect rug pulls
  strip-links.py        remove images and unknown-host links from text before posting it externally
  fim-check.sh          integrity manifest over agent-config paths for every user on the host
  _*.py                 private helpers: _policy _miniyaml _shell _screening _send _inspect _gates _selftest _content _audit_checks
adapters/
  claude-code/    settings fragments, hook wiring, sandbox config, generator from the policy file
  openai-codex/   config.toml and requirements.toml fragments, hook wrapper
  gemini-cli/     policy-engine TOML generator
  copilot-cli/    hook JSON and managed settings fragments
  openclaw/       exec-policy and install-policy notes
  generic/        how to call the hook from your own loop (Python example)
  proxy/          optional (features.egress_proxy): mitmproxy addon that reads freely and guards
                  sends with the hook's rules; the only control that sees what a self-written
                  program sends, recommended for unattended hosts
tests/           stdlib unittest suite with malicious and benign fixtures
install.sh       install or upgrade into a target fleet
audit.sh         automated checks from the baseline checklist, by control ID
```

## Design rules for this repo

- **Scripts over rules.** If a control can be a check, it is a check. Prompt text is documented as the weakest layer and never the only one.
- **Fail closed.** Unknown tools, unparseable commands, missing policy, hook errors: all deny.
- **Inspect before you deny.** Scripts, downloads and installs are checked and allowed when clean; a prompt is for when the check found something, not a substitute for checking.
- **Exact, not prefix.** Command and tool rules match whole strings. Prefix rules were bypassed in multiple 2025 and 2026 incidents.
- **Data, not code, for what changes.** Patterns live in text files you extend. Tool updates do not overwrite your additions.
- **No dependencies.** Standard library only. Nothing phones home.
- **Harness-neutral core.** The hook, scanner, sanitiser and lockfile know nothing about any harness. Adapters translate.

## Contributing and updating

Pull this repo to get new patterns, adapters and incident entries. Re-run `install.sh`; it upgrades files you have not touched and lists the ones you have so you can merge by hand. Pattern files you edited are never overwritten.

If you find an incident, a bypass of one of the tools, or a harness feature that changed, open an issue or a PR with a source link. Entries in the incident log must cite a primary source.

## Licence

MIT. See [LICENSE](LICENSE).
