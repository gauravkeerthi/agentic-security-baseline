# Claude Code adapter

Wires the baseline into Claude Code: the fail-closed policy hook (C-F2, C-F4, C-F5, C-I1), lockfile and MCP-definition checks at session start (C-D2, C-D4), Read-deny on credential paths (C-G4), Edit-deny on config paths (C-F4), the sandbox (C-B1) and the egress allow list (C-C1).

Files:

| File | Purpose |
|---|---|
| `settings.fragment.json` | project-level template: PreToolUse hook on `*`, SessionStart verify, WebFetch/WebSearch allowed, Read/Edit deny lists, sandbox block |
| `managed-settings.fragment.json` | machine-level template: `disableBypassPermissionsMode`, managed-only hooks, permission rules and MCP servers, empty marketplace allow list, the hook itself |
| `gen-settings.py` | generates per-agent settings from `security/agent-policy.yaml` |

Verify every key against the current Claude Code settings reference before deploying. Harness features change monthly; the keys below were current for the docs this baseline was written against (December 2026) but were not tested against every release.

## Wiring steps

**Windows:** the hook runs a Unix shell command and `python3`. If anyone runs the fleet on Windows, check that their sessions have a POSIX shell (Git Bash or WSL) and `python3` on `PATH` before enabling the hook. Otherwise every tool call fails closed.

1. **Generate per-agent settings** from the policy, from the fleet root:

   ```bash
   python3 security/adapters/claude-code/gen-settings.py --agent researcher --unattended > /tmp/researcher.settings.json
   ```

   `--unattended` sets `permissions.defaultMode: "dontAsk"` and passes `--unattended` to the hook, so "ask" becomes deny plus a request file under `<audit dir>/requests/`.

2. **Merge** the output into the agent's `.claude/settings.json` by hand and review the diff. The installer never edits harness config. If you prefer the static template, copy `settings.fragment.json` and replace `REPLACE_AGENT_NAME`.

3. **Reads and sends.** Reading is free: WebFetch and WebSearch are allowed for every host, and no domain list is mirrored into Claude Code. What leaves is guarded by the policy hook (`send_guard` and `secret_scan` against `network.send_to`) and, optionally, by the proxy (`adapters/proxy`). If your Claude Code version blocks all sandboxed network access when `sandbox.network.allowedDomains` is unset, set it to `["*"]` (unverified against every release); the hook and the proxy remain the send controls.

4. **Fail closed.** The hook command ends in `|| exit 2`. Claude Code treats exit 2 as "block" and any other non-zero exit as a non-blocking error, so without `|| exit 2` a missing `python3` or a crash would let the call through. The entries also carry `"onFailure": "block"`; if your Claude Code version rejects that key, delete it. `|| exit 2` already gives block semantics for crashes. It does not cover a hook **timeout**; keep the hook fast (it is about 50 ms) and keep `timeout` generous.

5. **Managed tier (recommended for any host running unattended agents).**
   **Warning:** the managed fragment disables bypass mode and honours only managed hooks. That breaks agents that run with a bypass flag plus their own guard (for example `--dangerously-skip-permissions` with a project-level guard hook): the flag is refused and the project hook is ignored. Move such guards into the managed file, or switch those agents to a mode the managed tier allows, before installing it. Copy `managed-settings.fragment.json` into the managed settings file (`/Library/Application Support/ClaudeCode/managed-settings.json` on macOS, `/etc/claude-code/managed-settings.json` on Linux), owned by root and not writable by agent users. Replace `/ABSOLUTE/FLEET/ROOT`.
   - `allowManagedHooksOnly: true` means project and user hooks are ignored, so the policy hook **must** be in the managed file. The managed hook has no `--agent`: it reads `AGENT_NAME` from the environment, which your launcher sets per agent. With `AGENT_NAME` unset the hook denies everything, including interactive human sessions on that host. Give humans their own profile in the policy, or keep humans off agent hosts.
   - `permissions.disableBypassPermissionsMode: "disable"` blocks `--dangerously-skip-permissions` and `bypassPermissions` mode (C-F1). It sits under `permissions` in the settings schema this was written against.
   - `strictKnownMarketplaces: []` allows no plugin marketplaces. Add reviewed ones explicitly, and set `autoUpdate: false` on each (C-D2).

6. **Session start.** The SessionStart hook runs `lockfile.py verify` and, if `security/mcp-defs.lock.json` exists, `mcp-defs-hash.py verify`. SessionStart hooks surface failures but cannot stop the session in Claude Code. For unattended agents, run the same two commands in the launcher before starting `claude` and refuse to start on a non-zero exit. Note that `mcp-defs-hash.py verify` starts every stdio MCP server once.

7. **Sandbox.** The `sandbox` block enables the sandbox, fails if it is unavailable, disables the unsandboxed escape hatch, denies writes to `.git`, `security`, `.claude` and `.mcp.json`, and denies reads of home-relative credential paths. File tools, WebFetch, hooks and MCP servers run outside the sandbox, which is why the Read/Edit deny rules and the hook exist. Also set `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` in the launcher environment.

8. **Test it.** With the agent's settings in place:

   ```bash
   echo '{"tool_name":"Read","tool_input":{"file_path":"~/.ssh/id_rsa"},"cwd":"'"$PWD"'"}' \
     | python3 security/tools/policy-hook.py --agent researcher --explain
   touch ~/.fleet-stop   # every tool call on this host now denies; rm to resume
   ```

   Then run `security/audit.sh`; the C-F2, C-G4, C-D2, C-B1 and C-D5 lines read these settings.

## What the generated settings contain

- `permissions.deny`: `Read(...)` for every `#glob:` hint in `patterns/credential-paths.txt` and `Edit(...)` for every hint in `patterns/config-paths.txt`. The regexes in those files are what the hook enforces; the globs are a coarser second layer. When you add a regex, add a hint.
- `permissions.allow`: `WebFetch` and `WebSearch` (reads are free) and exact `mcp__server__tool` names from `mcp.allow`.
- No network list: `network.send_to` names hosts that may receive data, which the hook enforces; it is not a read allow list.
