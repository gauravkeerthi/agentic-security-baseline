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
3. **Deny egress by default.** A proxy with per-agent allow lists; the harness allow list mirrors it. The open-web researcher holds no secrets.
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

## What is in the box

```
docs/            threat model, controls catalog, baseline, harness matrix, incident log, references
checklists/      auditable yes/no lists: baseline, skill review, MCP review, new agent
policy/          agent-policy.example.yaml: the one file that describes your fleet
patterns/        plain-text regex lists the tools read at runtime; extend them (credential, config and
                 exfil lists, dangerous commands, injection phrases, plus network-to-shell,
                 hidden-css and bypass-flags for the scanner, sanitiser, hook and audit)
tools/
  policy-hook.py        fail-closed pre-tool hook: profiles, allow-list or deny-list mode per agent,
                        compound commands screened segment by segment, inspect-then-allow for unknown
                        scripts, config-path deny, credential deny, MCP tool lists, browser origin
                        approval, stop file, daily caps, JSONL audit log. Reads agent-policy.yaml.
  scan-extension.py     scanner for skills, plugins, rules files, MCP configs and agent config dirs:
                        hidden Unicode, HTML comments, CSS-hidden text, encoded blobs, hooks,
                        binaries, network-to-shell, credential paths, instruction-shaped phrases
  sanitize-content.py   normaliser + taint wrapper for fetched content; reports what it stripped
  lockfile.py           generate/verify content hashes for extensions and MCP configs
  mcp-defs-hash.py      hash an MCP server's tool definitions; verify to detect rug pulls
  strip-links.py        remove images and unknown-host links from text before posting it externally
  fim-check.sh          integrity manifest over agent-config paths for every user on the host
  _*.py                 private helpers: _policy _miniyaml _shell _screening _inspect _gates _selftest _content _audit_checks
adapters/
  claude-code/    settings fragments, hook wiring, sandbox config, generator from the policy file
  openai-codex/   config.toml and requirements.toml fragments, hook wrapper
  gemini-cli/     policy-engine TOML generator
  copilot-cli/    hook JSON and managed settings fragments
  openclaw/       exec-policy and install-policy notes
  generic/        how to call the hook from your own loop (Python example)
  proxy/          optional: mitmproxy addon for a read-only web (GET/HEAD to unlisted hosts,
                  uploads blocked, URL length capped); only needed when the harness has no
                  network allow list or you want upload blocking for interactive agents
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
