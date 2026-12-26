# OpenClaw adapter

OpenClaw has no general pre-tool hook comparable to Claude Code's. Its controls are the exec policy (`--security allowlist --ask on-miss`), the tool deny list, the install policy for skills, and container isolation per agent. This adapter generates the exec allow list from the policy file and lists the settings that map onto the baseline.

| File | Purpose |
|---|---|
| `gen-exec-allowlist.py` | derives approved executables from each agent's `shell.allow` regexes |

**Unverified.** The exec approvals file layout and the setting names below come from the OpenClaw docs current when this was written; check them against your version.

## Wiring steps

1. Generate the exec allow list per agent and merge it into the agent's exec approvals file:

   ```bash
   python3 security/adapters/openclaw/gen-exec-allowlist.py --agent researcher
   ```

   The allow list is **binary-level**: approving `/usr/bin/git` approves every `git` subcommand, including `git push --force` and `git config core.hooksPath`. The policy's regexes are exact-match. Close the gap in one of two ways:
   - approve narrow wrapper scripts instead of general binaries (a `fleet-git-status` script that runs exactly `git status`), and list the wrappers in `shell.allow`; or
   - call the policy hook from an OpenClaw plugin before exec (see `adapters/generic/example_loop.py` for the in-process `decide()` call) and deny on anything but "allow".

   Anything under `"unmapped"` in the output is a regex whose executable could not be determined; approve it by hand or rewrite the regex to start with a literal command.

2. Run with `--security allowlist --ask on-miss` (C-F1, C-F2). In unattended mode "ask" must become deny.
3. Never enable `tools.elevated`; it bypasses the sandbox. `patterns/bypass-flags.txt` flags it in `audit.sh`.
4. Bind the gateway to localhost only; never expose it (C-B4). Use the Docker or Podman backend per agent with `workspaceAccess: ro` where the agent does not need to write (C-B1, C-B3).
5. Skills: vendor and pin. ClawHub scanning did not stop the 2026 skill malware wave. Run `python3 security/tools/scan-extension.py <skills dir>` and `python3 security/tools/lockfile.py generate <skills dir>`, set the install policy to your reviewed list, and turn off auto-update (C-D1, C-D2, C-D3).
6. Kill switch: `openclaw stop` plus the stop file. If you do not run the policy hook, make your launcher and watchdog check the stop file before starting or restarting any agent (C-F5).
7. Keep `~/.openclaw/` out of the agent's write reach; `patterns/config-paths.txt` covers it for the hook, and `tools/fim-check.sh` watches it (C-F4, C-I4).
