# Recommended baseline

This is the opinionated part. It says which controls from the [catalog](02-controls-catalog.md) to implement, in what order, and which tradeoffs you are accepting. It is written for a small self-hosted fleet: one to a few machines, under twenty agents, at least one running unattended, operated by one or two people who have other jobs.

The baseline is designed to be **installed once and then owned by you**. The installer in this repo lays down the tools, the policy template and the checks; after that, the things you maintain are a short list at the end of this page. Nothing here depends on the authors of this repo.

---

## 1. The decision rule

Every control was judged against three questions:

1. Would it have stopped a real 2025 or 2026 incident in the [log](05-incident-log.md)?
2. Does it work when nobody is watching? Controls that only work in interactive sessions do not count for an unattended fleet.
3. Can one person keep it running? Controls that need daily tuning were demoted.

Controls that live only in the prompt were excluded from the baseline. They are still worth having (C-K1) but they are not controls; the incident log shows them failing under compaction, delay and hand-off every time.

---

## 2. Tier 0: no-regret, do this week

These need no architecture change, no new infrastructure, and no judgement calls. Each is a config edit or a script. Together they close the paths used by the majority of the 2026 worm and stealer campaigns.

| # | Control | What you actually do |
|---|---|---|
| 0.1 | **C-F1** No bypass flags | Grep your launchers for `--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools`, `autoApprove`. Replace each with a policy hook (0.2) or a deny-instead-of-prompt mode. |
| 0.2 | **C-F2** Fail-closed policy hook | Install the reference hook from this repo for every unattended agent. Pick a mode per agent: allow-list (exact commands, unknown denied) for the agents with the most capability, deny-list (dangerous tier blocked, everything else runs and is logged) where friction matters more. Compound commands are screened segment by segment either way. Unknown scripts are scanned before first run; prompts only when the scan finds something. |
| 0.3 | **C-F4** Agent cannot touch its controls | Add the config-path deny list to the hook. Make the settings and hook files owned by a different user or read-only where the harness honours it. |
| 0.4 | **C-G4** (partial) Read-deny on credential paths | Deny every file tool, not just shell, on `~/.ssh`, `~/.aws`, `~/.config/<fleet>`, harness credential files, `.env`, `.mcp.json`. Move any secret out of command-line arguments and config files into environment variables that the subprocess scrubber removes, or better, a keychain. |
| 0.5 | **C-D2** Pin and lock | Run the lockfile tool over every skill, plugin and MCP server. Commit the lockfile. Add the verify step to session start or your validator. Turn off every auto-update. Replace unpinned `git+https://` and `@latest` with a commit or version plus hash. |
| 0.6 | **C-D3** Scan extensions | Run the scanner over the extension directory once now, then in pre-commit. Triage what it flags. |
| 0.7 | **C-A2** (partial) Tool scoping | For each connector, list the tools each agent actually uses in a week of logs and remove the rest, starting with every send, delete, transition and upload tool on unattended agents. |
| 0.8 | **C-F5** Kill switch that works | Make the hook check a local, non-repo stop file before every call. Confirm `launchctl bootout` (or your equivalent) stops the process. Make the watchdog respect the stop file. |
| 0.9 | **C-I3** Canaries | Place three canary credentials outside the working directory. Register them. Test one. |
| 0.10 | **C-C2** Protective DNS | If you do not already run a DNS firewall, point agent hosts at a filtering resolver with logging. If you do, keep it and do not duplicate its feeds; its block log feeds the weekly review. |
| 0.11 | **C-B4** Nothing listens | `lsof -i -P` on each host. Rebind or stop anything on `0.0.0.0`. Add the `--host` deny to the hook. |
| 0.12 | **C-J3** Runbook | Write the incident page. Include "revoke from a clean host". |

Expected cost: two to three working days for one person. Expected friction afterwards: the hook will deny things in week one; each deny is a one-line allow-list addition.

## Tier 1: structural, next month

These change how the fleet is shaped. They are where the real reduction in blast radius comes from.

| # | Control | What you actually do |
|---|---|---|
| 1.1 | **C-A1** Role partitioning | Fill in the profile table for every agent. Split any agent that holds all three legs. The common split: a reader that writes to staging, an actor that reads only approved artifacts. The scheduler or orchestrator gets the *fewest* tools in the fleet. |
| 1.2 | **C-C1** Default-deny egress | Use the harness's own per-agent network allow list first (Claude Code sandbox, Codex `network_proxy`, Gemini proxied profile): no new infrastructure, keyed to the agent, blocks IP literals. Strict list for every unattended agent that holds credentials or write tools; wide list only for a no-secrets researcher. A standalone intercepting proxy (mitmproxy addon in `adapters/proxy/`) is the later option if you want a read-only web for interactive agents or your harness has no network control. Review denies weekly for a month. |
| 1.2b | **C-B5** Browser profile and origin approval | Agents that drive a browser use a dedicated profile logged in only to what they need. First navigation to a new origin asks once; scripts run only on approved origins; identity, password-manager and mail origins always deny scripts. |
| 1.3 | **C-B1** Harness sandbox | Turn it on, required, with the credential deny list and `.git` write-deny. Accept it is a seatbelt, not a wall. |
| 1.4 | **C-B2** OS user per unattended agent | Create a user per 24/7 agent. Move its checkout, tokens and launchd entry. The operator's keychain and browser are now unreachable by construction. |
| 1.5 | **C-E1 + C-E2** Sanitise and mark | Route every sync and fetch pipeline you control through the sanitiser and the taint wrapper. Include peer-agent hand-offs and inbox files. |
| 1.6 | **C-H2** Staged external content | No sync script writes directly into the trusted knowledge zone. Staging plus promotion with a provenance sidecar. |
| 1.7 | **C-D1 + C-D5** Vendored extensions; ops-owned config | Delete anything you cannot say where it came from. Review the rest with the checklist. Move harness settings to the managed or admin tier where one exists; ignore repo-local config. |
| 1.8 | **C-D4** MCP allow list and definition hash | Ops-owned MCP config; per-agent tool lists; hash the tool definitions and verify on start. |
| 1.9 | **C-C3** Git push control | Branch protection on the server. Token scoped to your repos. Hook `ask` on `git remote add` and on any push to a protected branch. |
| 1.10 | **C-I1** Append-only tool-call log | The hook already logs; ship the log to a place the agent cannot write (another user, another host). |
| 1.11 | **C-F3 + C-J1** Deterministic approvals with a real signal | Fixed list of irreversible actions routed to a human by the hook. Approval proven by something an agent cannot forge. |
| 1.12 | **C-I4** Config integrity | Hash check over every agent-config path on every host, daily. Repo rule alerting on commits that touch those paths. |

Expected cost: one to two weeks of effort spread over a month. The hard part is 1.1; everything else follows from it.

## Tier 2: when the fleet matters enough

| # | Control | When |
|---|---|---|
| 2.1 | **C-B3** VM per autonomous agent | When an unattended agent holds write access to shared business systems, or when you have more than one host. |
| 2.2 | **C-G1 + C-G2** Per-agent identities, short-lived tokens | When more than one person's data flows through agents, or when revoking a human's token would hurt. |
| 2.3 | **C-G4** (full) Credential broker | When a leaked token would be a reportable incident. Start with the two APIs that matter most. |
| 2.4 | **C-E3** Quarantined reader | For the agents with the most capability; keep raw reads for the no-secrets researcher. |
| 2.5 | **C-I2 + C-I5** OTLP export and EDR rules | When you have a place to send telemetry and someone to read alerts. |
| 2.6 | **C-E5** Classifier flag | Only as a flag; only if you want the audit signal. |
| 2.7 | **C-J2** Red-team drills | Quarterly from the moment Tier 1 lands; before that there is nothing to test. |

## Not recommended for a small fleet

- **Commercial agent-security platforms.** Enterprise sales, five-figure entry, mostly aimed at SaaS copilots rather than self-hosted CLIs. Revisit if you grow.
- **Hosted injection classifiers as a gate.** False positives on exactly the text coding agents read, and your content leaves the building.
- **Archived or stalled tooling.** Several well-known 2025 projects (an MCP context protector, an LLM guard library, a guardrails service, an MCP gateway) were archived or went quiet in 2026. Check the commit log before adopting anything in this space.
- **Harnesses without a sandbox** for any agent that reads untrusted input.
- **A second LLM as the only approval gate.** Useful as a reviewer; not a control.

---

## 3. The significant tradeoffs, stated plainly

You asked for these to be flagged. Here they are.

**Blocking versus inspecting.** The instinct to deny is cheap for the operator and expensive for the person doing the work. This baseline prefers inspect-then-allow for scripts, downloads and installs, and reserves prompts for the case where inspection found something. The honest limit is that scanners miss obfuscated malice, so the sandbox underneath is what makes an unknown script survivable, and the inspection is what keeps the obvious cases from reaching it.

**Research breadth versus egress control.** A strict egress allow list and open-web research cannot coexist in one agent. Every fleet operator who has tried has ended up with an allow list full of wildcards, which is no allow list. The resolution is structural: the agent that browses the open web holds no secrets and no write tools (its hijack is harmless), and the agents that hold secrets get strict lists. If you refuse the split, accept that your researcher is also your most exposed exfil path and give it the sandbox, the sanitiser, the canaries and nothing else of value.

**Unattended operation versus permission prompts.** The reason bypass flags exist is that nobody is there to answer. The replacement is a policy hook that answers deterministically, which means writing down what "yes" means. It takes a few days and it will deny legitimate things at first. The alternative is the s1ngularity attack: a postinstall script that goes looking for exactly those flags.

**Isolation versus desktop convenience.** A separate OS user or a VM per agent breaks 1Password desktop integration, keychain sharing, GUI prompts, and attaching to the agent's tmux from your own session. Everything still works; it works through `sudo -u`, service accounts and files instead of the desktop. For the agents that run while you sleep, this is the trade to take.

**Marketplace speed versus supply-chain control.** Vendoring every skill means a human reads every skill. You lose the ability to try the new thing in five minutes. In 2026 the marketplaces were the delivery channel for most of the malware that targeted agents, several of it carrying "Safe" badges. For a business fleet the long tail is mostly risk.

**Fidelity versus quarantine.** A quarantined reader returns a structured summary, not the page. Exact quotes, tables and nuance are lost. Use it where the consuming agent has power; let the powerless researcher read raw.

**Review load versus memory integrity.** Treating memory and shared-knowledge writes as privileged means someone reads diffs. Prioritise the files other agents read; let private scratch be free.

**Detection noise versus coverage.** Hook denies, proxy denies, config-integrity alerts and classifier flags all generate noise in the first weeks. Budget the weekly review. It falls off quickly, and the review is also where you notice drift.

**Costs that are not tradeoffs.** Per-agent SaaS identities cost licences. VMs cost RAM. Logs cost storage and need their own access control because they contain the data you were protecting. None of these are reasons to skip the control, but they belong in the budget.

---

## 4. What you maintain after installation

Honest list. If this is more than you can own, drop Tier 2 items, not Tier 0.

- **Allow lists** (egress, commands, tools): additions when the hook or proxy denies something legitimate. Heavy in week one, rare after.
- **The lockfile**: re-pin and re-review when you deliberately update an extension or MCP server. Never automatic.
- **The pattern files** (injection phrases, credential paths, dangerous commands, hidden-text rules): extend when a new technique appears. They are plain text; the scanner and hook read them at runtime.
- **The agent profile table**: edit when you add an agent or a tool.
- **The weekly review** for a month, then monthly.
- **The quarterly drill.**
- **This repo's updates**: pull when you want new patterns or adapters. Your config and your pattern additions live outside the files the installer overwrites.

Nothing else. No service to run, no subscription, no cloud account, no dependency on the people who wrote this.
