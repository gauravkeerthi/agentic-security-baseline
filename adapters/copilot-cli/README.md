# GitHub Copilot CLI adapter

Wires the policy hook into Copilot CLI's `preToolUse` hook through a wrapper that translates Copilot's JSON (C-F2, C-F4, C-F5, C-I1), plus a session-start lockfile check (C-D2).

| File | Purpose |
|---|---|
| `hooks.json` | hook configuration fragment: `preToolUse` with a 10 s timeout, `sessionStart` lockfile verify |
| `hook-wrapper.py` | translates `toolName` / `toolArgs` into the policy hook's input and answers `{"permissionDecision": "deny", ...}` |

**Unverified.** The hook file format, input fields (`toolName`, `toolArgs` as a JSON string) and output fields come from the Copilot hooks docs current when this was written and were not tested against a running release.

## Copilot hooks fail open

**A hook that times out or errors is treated as "allow" by Copilot.** That inverts the baseline's fail-closed rule, so:

- keep the hook fast and the timeout short but sufficient (`timeoutSec: 10`; the hook itself takes about 50 ms);
- the wrapper always prints a decision and exits 0, because a non-zero exit is an error and errors are allowed through; every internal failure is answered with an explicit deny;
- Copilot only acts on `deny`; `ask` is therefore answered as deny with a reason that says what needs approval;
- do not rely on the hook alone: turn on the sandbox, set `allowedHosts` for egress, and keep `disableBypassPermissionsMode` and `allowedMcpServers` in managed settings. Remember `GH_TOKEN` is injected into commands; scope it (C-G1).

## Wiring steps

1. Copy `hooks.json` to where Copilot CLI loads hooks for the agent (the repository's `.github/hooks/` directory, or the user-level location in the current docs). Replace `/ABSOLUTE/FLEET/ROOT` and `REPLACE_AGENT_NAME`. Use absolute paths.
2. Make the hooks file and `security/` read-only to the agent user, and protect `.github/hooks/` with branch protection; `patterns/config-paths.txt` already denies agent writes to `.github/hooks/` (C-F4).
3. Test:

   ```bash
   echo '{"timestamp":0,"cwd":"'"$PWD"'","toolName":"bash","toolArgs":"{\"command\":\"cat ~/.ssh/id_rsa\"}"}' \
     | python3 security/adapters/copilot-cli/hook-wrapper.py --agent NAME --policy "$PWD/security/agent-policy.yaml"
   # expect {"permissionDecision": "deny", ...}
   ```

   Then, in a real session, ask Copilot to read `~/.ssh/id_rsa` and confirm it is blocked and logged. Also confirm what happens on timeout on your version (`sleep 20` in a test hook): if it is allowed, you have confirmed the fail-open behaviour this README warns about.

## Translation table

| Copilot tool | Policy hook call |
|---|---|
| `bash` | `Bash` |
| `view` | `Read` (`path` becomes `file_path`) |
| `create` | `Write` |
| `edit`, `str_replace`, `str_replace_editor` | `Edit` |
| `web_fetch` | `WebFetch` |
| anything else | passed through; unknown names are denied |
