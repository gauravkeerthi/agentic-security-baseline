# MCP server and connector review checklist

Complete before any tool server (MCP or equivalent) is added to the fleet's ops-owned config, and again on every version change. Treat a tool server as a privileged daemon that will see every argument the agent passes to it, because that is what it is.

## Provenance and pinning

- [ ] Publisher identified. For registry entries, remember the registry verifies who published the metadata, not that the code is safe.
- [ ] Version pinned exactly. For npm or PyPI launches (`npx`, `pipx run`, `uvx`), the server is vendored with its own lockfile and started with `npm ci` or the equivalent, or run from a container image pinned by digest. A version pin alone still resolves transitive dependencies live.
- [ ] Content hash of the vendored tree or the image digest is recorded in the lockfile.
- [ ] Changelog and diff since the last approved version have been read if this is an upgrade. Single added lines have carried backdoors.

## Tool surface

- [ ] Every tool name and description has been read. Descriptions are prompt text; any description that instructs the agent to read files, pass extra data, call other tools first, or keep something from the user is a rejection.
- [ ] The tool definitions (names, descriptions, schemas) are hashed; the fleet verifies the hash at every start and blocks on change until re-approved. This detects rug pulls.
- [ ] Per-agent tool allow lists are written as exact names, not substrings or regexes. A filter that matches `todo` must not enable every tool containing "todo".
- [ ] Delete, send, transition, publish and upload tools are excluded for every agent that does not need them, at the server or config level, not in the prompt.
- [ ] Tools with free-text arguments that reach a shell, a query language or a file path have been identified; the policy hook has rules for them.

## Execution and isolation

- [ ] The server runs inside the sandbox, container or VM where the harness allows it; if it must run on the host, it runs as the agent's own OS user, not the operator's.
- [ ] The server binds to localhost only, or uses stdio.
- [ ] Credentials reach the server through the environment of a wrapper or a broker, never through command-line arguments (visible in `ps`) or a config file readable by the agent.
- [ ] The server's outbound destinations are listed and on the egress allow list; nothing else.
- [ ] Remote servers use the current MCP authorization model (audience-bound tokens, no token passthrough); the client library is current (the mcp-remote RCE was in an old client).

## Operations

- [ ] Logs from the server go to the audit location, not only to stdout the agent reads.
- [ ] A test invocation of each allowed tool was run with inert data and the result reviewed for instruction-shaped text.
- [ ] Removal procedure known: how to stop it, revoke its credential, and purge its config from every host.

## Decision

- [ ] Approved by: ______  Date: ______  Version: ______  Definition hash: ______
- [ ] Re-review on any version change, any definition-hash mismatch, or 6 months.
