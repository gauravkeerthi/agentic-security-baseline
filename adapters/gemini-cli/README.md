# Gemini CLI adapter

Gemini CLI has no general pre-tool hook. Its policy engine matches tool calls against `[[rule]]` entries with `toolName`, `argsPattern`, `decision` (`allow`, `deny`, `ask_user`) and `priority`. `gen-policy.py` turns one agent's profile from `security/agent-policy.yaml` into such a rule set, deny by default (C-F2, C-F4, C-G4, C-D4).

**Unverified.** Rule field names, built-in tool names, MCP tool naming (`server__tool`) and the argument key names inside `argsPattern` were taken from the Gemini CLI docs current when this was written and were not tested against a running release. Check them, then test (step 4).

## Wiring steps

1. Generate the policy for each agent:

   ```bash
   python3 security/adapters/gemini-cli/gen-policy.py --agent researcher --out /tmp/researcher.policy.toml
   ```

2. Install it in the **admin** policy tier, in a directory **owned by root and not writable by the agent user**. The workspace tier is disabled by default and the user tier is writable by the agent, so only the admin tier is a control (C-F4, C-D5). Regenerate and reinstall after every policy change; never edit the TOML by hand.
3. Run unattended agents in a non-interactive mode where `ask_user` becomes a denial, never in `yolo` mode (C-F1). Use a sandbox profile with a proxy (`strict-proxied`) for egress (C-B1, C-C1).
4. Test: in a session for that agent, ask Gemini to read `~/.ssh/id_rsa`, to run `git status; id`, and to write to `.gemini/settings.json`. All three must be denied. Then run an allowed exact command and confirm it runs.
5. Keep `.gemini/.env` out of cloned repos (CVE-2026-12537 ran code before the sandbox) and lock the extensions directory: `python3 security/tools/lockfile.py generate .gemini`.

## How the rules approximate the hook

| Priority | Decision | What |
|---|---|---|
| 900 | deny | `write_file` / `replace` on any config or credential path; `mcp.deny` tools |
| 850 | ask_user | shell commands and MCP tools matching the `ask` list |
| 800 | deny | shell commands matching `patterns/dangerous-commands.txt` |
| 750 | deny | `web_fetch` sending a query to an exfil-service host (a plain read is allowed) |
| 700 | deny | read tools on credential paths |
| 600 | deny | shell metacharacters (allow-list mode) |
| 500 | allow | `tools_allow`, writes under `write_roots`, exact shell allow regexes, allowed hosts, exact MCP tool names (allow-list mode) |
| 1 | deny / allow | everything else: deny in allow-list mode, allow in deny-list mode |

Known gaps against the hook: Gemini cannot screen compound commands segment by segment, so allow-list agents keep a blanket metacharacter deny and deny-list agents rely on the regex rules against the whole command; inspect-then-allow, audience and browser-origin rules are hook-only; `argsPattern` is case-sensitive (the hook's patterns are not); allow regexes that contain metacharacters never win; daily caps, the stop file and the audit log are not expressible (use the proxy log and a launcher-level stop file check); reads are free (`web_fetch` and search are allowed for every host); request bodies, data in URLs, secrets and dangerous downloads are hook-only or proxy-only checks; `web_fetch` takes a prompt that can contain several URLs, so an excepted host anywhere in it satisfies the exception. The proxy remains the egress control for what a self-written program sends.
