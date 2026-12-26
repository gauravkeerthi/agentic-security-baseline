# Harness matrix

Which native features each harness offers for each control, as of December 2026, and where the baseline's portable tools fill the gaps. Harness features change monthly; treat the cells as a starting point and re-verify against the vendor docs linked in the [adapters](../adapters/).

Naming notes: Cursor became "Grok Build" in November 2026; Codex CLI docs moved to learn.chatgpt.com.

## Feature availability

| Capability | Claude Code | Codex CLI | Gemini CLI | Grok Build (Cursor) | Copilot CLI | OpenClaw | Goose | Custom (LangGraph etc.) |
|---|---|---|---|---|---|---|---|---|
| Permission / approval modes | yes (manual, acceptEdits, plan, auto, dontAsk, bypass) | yes (on-request, never, granular; auto-review) | yes (default, autoEdit, plan, yolo) | yes (run modes) | yes (`--allow-tool`, allow-all) | yes (exec-policy ask modes) | yes (auto, manual, smart) | you build it |
| Deny lists | yes; deny > ask > allow; text match only | execpolicy `forbidden` (experimental) | policy TOML with admin tier | partial | yes; enterprise `permissions.deny` | yes; `tools.deny`, exec allow list | partial | you build it |
| Pre-tool hooks | yes; command, http, mcp, prompt, agent types; `onFailure: block` | yes (stable since v0.124) | no general hook; policy engine with `argsPattern` | yes | yes (`preToolUse`); timeouts fail open | partial (plugins) | partial (inspection pipeline) | trivial to add |
| Shell sandbox | yes; off by default; Seatbelt / bubblewrap | yes; **on by default**; Seatbelt / Landlock | yes; off; profiles incl. strict-proxied, docker | yes; on | yes; off; MXC | Docker/Podman per agent | none | your choice |
| Network allow list | sandbox proxy `allowedDomains` + `WebFetch(domain:)` rules | `network_proxy` domains | profile-level proxy | `sandbox.json`, team dashboard | `allowedHosts` / `blockedHosts` | via container | none | your choice |
| Credential hiding from shell | yes (hide-list since 2.1.341) | env inheritance of `*TOKEN*` | profile-dependent | partial | injects `GH_TOKEN` | container boundary | none | your choice |
| Managed / admin config the agent cannot edit | `managed-settings.json`, `managed-mcp.json`, MDM | `requirements.toml`, MDM | root-owned admin policy dir | team dashboard | server / MDM managed settings | config file + `security audit` | allow-list URL only | file ownership |
| Hooks only from managed path | `allowManagedHooksOnly` | `allow_managed_hooks_only` | n/a | unverified | unverified | n/a | n/a | file ownership |
| Disable bypass mode | `disableBypassPermissionsMode` | approval policy in requirements | admin policy | unverified | `disableBypassPermissionsMode` | exec-policy | none | n/a |
| MCP server allow list | `allowedMcpServers`, `allowManagedMcpServersOnly` | config | config | config | `allowedMcpServers`, `strictKnownMarketplaces` | `installPolicy` | `GOOSE_ALLOWLIST` | your registry |
| Plugin / skill signing | none; SHA pin for archives; marketplace allow/block | none | none | none | marketplace allow list | VirusTotal + SkillSpector + signed cards on ClawHub | allow list | none |
| Config-change event | `ConfigChange` hook | no | no | no | no | no | no | FIM |
| Telemetry export | OTLP logs + metrics; managed endpoint pin | OTLP logs + traces | OTLP (schema unverified) | enterprise dashboard | enterprise OTLP | gateway logs | limited | you build it |
| Quarantined web fetch | yes (small-model summary of page against prompt) | no | no | no | no | no | no | you build it |

## Control to harness mapping

How each baseline control is implemented per harness. "tool" means the portable script in this repo.

| Control | Claude Code | Codex CLI | Gemini CLI | Copilot CLI | OpenClaw | Custom |
|---|---|---|---|---|---|---|
| C-F1 no bypass | `disableBypassPermissionsMode` in managed settings; `dontAsk` mode for unattended | `approval_policy` in `requirements.toml` | admin policy with `ask_user` → deny when non-interactive | `disableBypassPermissionsMode` | `--security allowlist --ask on-miss` | n/a |
| C-F2 policy hook | PreToolUse `command` hook → `tools/policy-hook.py`, `onFailure: block` | hook → same script (adapter translates JSON) | policy TOML generated from policy file by `adapters/gemini-cli/gen-policy.py` | `preToolUse` → same script; note timeouts fail open | exec-policy allow list generated from policy file | call the script before every tool |
| C-F4 config deny | hook deny list + `allowManagedPermissionRulesOnly` | hook deny list + `requirements.toml` | root-owned admin dir | hook deny list | file ownership | file ownership |
| C-F5 kill switch | hook checks stop file; `launchctl bootout` | same | same | same | `openclaw stop` + stop file | same |
| C-B1 sandbox | `sandbox.enabled`, `failIfUnavailable`, `allowUnsandboxedCommands: false`, `denyWrite: [".git"]`, credentials deny | default `workspace-write`; `network_proxy` | `strict-proxied` profile | `sandbox.userPolicy` | Docker backend, `workspaceAccess: ro` | container |
| C-C1 egress | `sandbox.network.allowedDomains` mirrored from policy; `deny: ["WebFetch(domain:*)"]` then allows | `network_proxy.domains` | proxy profile | `allowedHosts` | container network | proxy env |
| C-D2 lockfile | `tools/lockfile.py` over `.claude/skills`, plugins, `.mcp.json` | over `.codex`, `AGENTS.md`, MCP config | over `.gemini`, extensions | over `.github/copilot`, MCP | over skills dir | over whatever you load |
| C-D3 scanner | `tools/scan-extension.py` in pre-commit | same | same | same | same | same |
| C-D4 MCP allow | `managed-mcp.json`, `allowManagedMcpServersOnly`, tool-definition hash via tool | config + hash via tool | config + hash via tool | `allowedMcpServers` + hash via tool | `installPolicy` + hash via tool | registry + hash |
| C-D5 repo config untrusted | managed settings; `allowManagedHooksOnly`; never trust unreviewed worktrees | `requirements.toml`; repo `.codex` needs approval | admin tier overrides workspace | managed settings | n/a | n/a |
| C-E1/E2 sanitise + mark | PostToolUse hook on WebFetch/Read for paths you control; sync scripts call `tools/sanitize-content.py` | sync scripts | sync scripts | sync scripts | sync scripts | in your loader |
| C-E4 strip links | script before any outbound post | same | same | same | same | same |
| C-G4 read-deny | `Read(...)` deny rules + hook + sandbox credentials list + `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` | hook + env hygiene | hook + profile | hook | container | hook |
| C-I1 audit log | hook writes JSONL; ship with a collector | same | same | same | gateway logs + hook | same |
| C-I2 OTLP | `CLAUDE_CODE_ENABLE_TELEMETRY=1`, `OTEL_LOG_TOOL_DETAILS=1`, managed endpoint | `[otel]` | telemetry settings | enterprise `telemetry` | n/a | your tracer |

## Known sharp edges by harness

**Claude Code.** Bash permission rules are text matches: `Bash(curl *)` does not match `/usr/bin/curl` or `sh -c "curl ..."`. Deny rules were reported to stop evaluating after a large number of chained subcommands; the hook must parse the whole command. File tools (Read, Edit, Write), WebFetch, hooks and local MCP servers run outside the sandbox. Plugin hooks, MCP servers and `bin/` run with full user privileges. The Read tool can read credential files the sandbox hides from Bash; add explicit Read deny rules. Auto-update of marketplaces can change reviewed files; disable it.

**Codex CLI.** Sandbox is on by default, which is good; MCP servers and browser tools run outside it. Repo-local `.codex/config.toml` used to start MCP commands without approval (CVE-2025-61260); keep the client current and use `requirements.toml`. execpolicy is marked experimental.

**Gemini CLI.** Workspace policy tier is disabled by default; admin tier must be root-owned. A Seatbelt escape via the Docker Desktop socket was fixed in Aug 2026 nightlies; a crafted `.gemini/.env` could run code before the sandbox (CVE-2026-12537). Command allow lists must not prefix-match (the `grep ;` bypass).

**Copilot CLI.** Hook timeouts fail open; set short, reliable hooks. Outbound network is allowed by default in the sandbox. `GH_TOKEN` is injected into commands.

**Grok Build (Cursor).** Approved MCP entries could previously be swapped without re-prompt (MCPoison); verify the definition hash yourself. Reports that `~/.ssh` remains readable are unverified; test.

**OpenClaw.** Never expose the gateway; bind to localhost. `tools.elevated` bypasses the sandbox. Skills from ClawHub were the largest malware channel of 2026 despite scanning; vendor and pin.

**Goose.** No sandbox. Do not use for anything that reads untrusted input unless you provide the boundary yourself (C-B3).

**All harnesses.** A sandboxed command that can read a secret can return it in tool output to the unsandboxed agent. Read-deny at the file-tool layer and secrets the agent cannot read (C-G4) are the only fixes.
