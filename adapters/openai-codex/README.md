# OpenAI Codex CLI adapter

Wires the baseline into Codex CLI: the policy hook through a JSON-translating wrapper (C-F2, C-F4, C-F5, C-I1), sandbox and approval settings (C-B1, C-F1), environment scrubbing (C-G4) and admin-enforced requirements (C-D5).

| File | Purpose |
|---|---|
| `config.toml.fragment` | per-user config: `workspace-write` sandbox without network, `on-request` approvals, env scrubbing, the pre-tool hook |
| `requirements.toml.fragment` | admin-enforced limits on approval policy and sandbox mode, managed-only hooks |
| `hook-wrapper.py` | translates Codex hook JSON into the policy hook's input, decides in-process, maps the decision back |

**Unverified.** The Codex hook payload shape, the hook table name in `config.toml` and the `requirements.toml` key names could not be confirmed against a running Codex release when this was written. They are marked UNVERIFIED in the files. The wrapper fails closed on any input it cannot parse, so a shape mismatch shows up as "everything denied", not as "everything allowed". Test before relying on it (step 4).

## Wiring steps

1. Merge `config.toml.fragment` into the agent user's `~/.codex/config.toml`. Replace `/ABSOLUTE/FLEET/ROOT` and `REPLACE_AGENT_NAME`. Use absolute paths: a relative `--policy` would let a crafted `security/agent-policy.yaml` in another working directory take over.
2. Install `requirements.toml.fragment` where Codex reads admin requirements (MDM or the system path in the current docs), owned by root and not writable by the agent user. This is what stops a repo-local `.codex/config.toml` from loosening approvals or removing the hook (CVE-2025-61260 was exactly that path).
3. For unattended agents add `"--unattended"` to the hook command, so "ask" becomes deny plus a request file.
4. Test the hook with a call that must be denied and one that must be allowed:

   ```bash
   echo '{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["bash","-lc","cat ~/.ssh/id_rsa"]},"cwd":"'"$PWD"'"}' \
     | python3 security/adapters/openai-codex/hook-wrapper.py --agent NAME --policy "$PWD/security/agent-policy.yaml"; echo "exit $?"   # expect 2
   ```

   Then run a real Codex session, ask it to `cat ~/.ssh/id_rsa`, and confirm the call is blocked and a deny line appears in the audit log. If Codex sends a different shape, adjust `translate()` in the wrapper; do not loosen the fail-closed default.
5. Lock and scan: `python3 security/tools/lockfile.py generate .codex AGENTS.md --mcp-config <your MCP config>` and `python3 security/tools/scan-extension.py .codex AGENTS.md`.

## Translation table

| Codex tool | Policy hook call |
|---|---|
| `shell`, `local_shell`, `exec_command`, `unified_exec` | `Bash` with the command as one string (`["bash","-lc",S]` becomes `S`) |
| `apply_patch` | one `Edit` per `*** Add/Update/Delete File:` path; the strictest decision wins |
| `read_file`, `view_image` / `list_dir` / `grep_files` | `Read` / `LS` / `Grep` |
| `web_search` | `WebSearch` |
| anything else, including `mcp__server__tool` | passed through unchanged; unknown names are denied by the policy |

Codex MCP servers and browser tools run outside its sandbox; the hook and the MCP allow list in the policy are the controls for them.
