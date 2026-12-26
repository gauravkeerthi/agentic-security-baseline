# Generic adapter (custom agent loops)

For LangGraph, the OpenAI Agents SDK, your own `while True:` loop, or any harness without hooks: call the policy hook before executing every tool, and treat anything other than "allow" as "do not execute" (C-F2, C-F4, C-F5, C-I1).

## In-process (Python)

`example_loop.py` shows the pattern:

```python
policy_hook = load_policy_hook()            # imports tools/policy-hook.py
d = policy_hook.decide(tool_name, tool_input, "researcher", "/abs/fleet/security/agent-policy.yaml",
                       cwd=os.getcwd(), session_id=run_id, unattended=True)
if d.decision == "allow":
    result = run_tool(tool_name, tool_input)
else:
    result = f"denied by policy: {d.reason}"   # return to the model as the tool result
```

`decide()` never raises; errors come back as deny. It writes the audit log line and counts caps, like the CLI.

Name your tools the way the policy does (`Read`, `Write`, `Edit`, `Bash` with `{"command": str}`, `WebFetch` with `{"url": str}`, `mcp__server__tool`), or translate in one function, as the Codex and Copilot wrappers do. Unknown tool names are denied.

## Out of process (any language)

Pipe the call as JSON and read the exit code:

```bash
printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git status"},"cwd":"/abs/fleet","session_id":"run-42"}' \
  | python3 security/tools/policy-hook.py --agent researcher --policy /abs/fleet/security/agent-policy.yaml --unattended
# exit 0 = allow (or ask, interactive only), exit 2 = deny; reason on stderr; JSON decision on stdout
```

Treat any exit code other than 0, and any timeout, as deny.

## Rules for the loop itself

- Call the hook for every tool, including tools you consider read-only. The credential-path checks live there.
- Never let the model choose the agent name or the policy path. Pass absolute paths from your launcher.
- Wrap every tool result with `tools/sanitize-content.py` (or its `sanitize()` and `wrap()` functions) before it goes back into the context (C-E1, C-E2).
- Run `tools/strip-links.py` on anything the agent posts to a channel that renders links (C-E4).
- Check the stop file in your scheduler too, so a stopped agent is not restarted (C-F5).
