# Baseline checklist

Auditable yes/no items, one per control, grouped by tier. Run through it after installation and at every quarterly review. `audit.sh` automates the items marked (auto); the rest need a human.

Record the date and who checked. Anything "no" in Tier 0 is an open incident risk, not a backlog item.

## Tier 0

- [ ] **C-F1** No launcher, script, alias or scheduled job passes a permission-bypass flag on any host that holds live credentials. (auto: grep over launchers)
- [ ] **C-F2** Every unattended agent runs with a fail-closed pre-tool policy hook, and hook failure or timeout blocks the call. (auto: adapter config check)
- [ ] **C-F2** The hook's command rules are exact-match; there is no prefix rule such as `git *` or `curl *`. (auto)
- [ ] **C-F4** The hook denies writes to harness settings, hooks, MCP configs, rules files, scheduler definitions, kill-switch files, git hooks, `.git/config`, shell profiles, launchd/cron, SSH authorized keys. (auto: policy includes config-paths pattern file)
- [ ] **C-F4** Harness settings and hook scripts are not writable by the agent's user, or live in the managed tier. (auto: ownership check)
- [ ] **C-G4** Every file tool, not only shell, is denied on credential paths. (auto)
- [ ] **C-G4** No secret appears in command-line arguments, MCP config files or world-readable files. (auto: scan of MCP configs and `ps`)
- [ ] **C-D2** A lockfile with content hashes exists for every skill, plugin, rules file and MCP server; verification runs at session start or in the validator. (auto)
- [ ] **C-D2** No extension or MCP server is referenced by `@latest`, floating tag, or unpinned git URL. (auto)
- [ ] **C-D2** Marketplace and plugin auto-update is disabled. (auto where the harness exposes it)
- [ ] **C-D3** The extension scanner runs in pre-commit or CI, and its last run is clean or triaged. (auto)
- [ ] **C-A2** Each unattended agent's connector config exposes only the tools it used in the last review period; no send, delete, transition or upload tools on agents that do not need them. (human, from inventory)
- [ ] **C-F5** A stop file outside the repo halts every agent on the host within one tool call; the process-level stop has been tested; the watchdog respects the stop. (human: test it)
- [ ] **C-I3** At least three canary credentials are placed outside working directories and registered; one has been test-triggered. (human)
- [ ] **C-C2** Agent hosts use a filtering, logging resolver; DNS-over-HTTPS to other resolvers is blocked. (human)
- [ ] **C-B4** Nothing started by an agent listens on a non-loopback interface. (auto: `lsof`)
- [ ] **C-J3** An incident runbook exists and includes revoking tokens from a clean host. (human)

## Tier 1

- [ ] **C-A1** Every agent has a profile stating its three legs; no profile has all three without a human gate. (auto: policy file validation)
- [ ] **C-A1** The scheduler or orchestrator has the fewest tools of any agent. (human)
- [ ] **C-C1** Every agent that holds credentials or write tools has a strict egress allow list, enforced by a proxy and mirrored into the harness. (auto: adapter diff)
- [ ] **C-C1** No allow list contains a generic request-bin, paste, webhook or file-sharing domain, or a wildcard under which others can register. (auto: exfil-domains pattern file)
- [ ] **C-B1** The harness sandbox is enabled, required, with credential deny list and `.git` write-deny. (auto)
- [ ] **C-B2** Each unattended agent runs as its own non-admin OS user. (auto: launchd/systemd inspection)
- [ ] **C-E1** Every sync or fetch pipeline you control passes content through the sanitiser and records what it stripped. (human)
- [ ] **C-E2** Every tool result, inbox file and peer hand-off is wrapped with a source marker before the agent reads it. (human)
- [ ] **C-H2** No sync script writes directly into the trusted knowledge zone; promotion is a separate step with a provenance sidecar. (auto: grep sync scripts for knowledge paths)
- [ ] **C-D1** Every extension has a known origin and a completed review checklist. (human, from inventory)
- [ ] **C-D5** Harness settings live in the managed or admin tier where one exists; repo-local agent config from cloned repos is ignored or requires approval. (auto where exposed)
- [ ] **C-D4** MCP servers start only from an ops-owned config; each agent has a named tool subset; tool definitions are hashed and verified at start. (auto)
- [ ] **C-C3** Branch protection on the fleet repo; git tokens scoped to your repos; hook asks on `git remote add` and pushes to protected branches. (human + auto)
- [ ] **C-I1** The hook's decision log is shipped to a location the agent's user cannot write. (auto: ownership or remote)
- [ ] **C-F3** A fixed list of irreversible action types always routes to a human; it is invoked by the hook, not by the model. (auto: policy `ask` list)
- [ ] **C-J1** Approval is proven by a signal an agent cannot forge (signed commit, verified platform identity, human-only directory). (human)
- [ ] **C-I4** A daily integrity check covers every agent-config path for every user on the host; the repo alerts on commits touching those paths. (auto)

## Tier 2

- [ ] **C-B3** Unattended agents with write access to shared business systems run in a VM or container with no default route.
- [ ] **C-G1** Each agent has its own service identity with only the scopes its profile needs; no human's personal token is used by an agent.
- [ ] **C-G2** Long-lived tokens are rotated on a schedule and after any incident.
- [ ] **C-G3** No agent environment holds a credential that can delete production data, move money or administer identity.
- [ ] **C-G4** The two or three most sensitive credentials are behind a broker; the agent never sees them.
- [ ] **C-E3** High-capability agents read untrusted content through a quarantined reader that returns a structured summary.
- [ ] **C-I2** Harness telemetry exports to a collector on another host; the endpoint is pinned in managed settings.
- [ ] **C-I5** EDR has rules for the agent process tree spawning network and persistence tools and reading credential paths.
- [ ] **C-J2** A red-team drill ran this quarter; results are recorded; pass rate is tracked across harness and model upgrades.
- [ ] **C-J4** The inventory (agents, profiles, tools, credentials, extensions with hashes, hosts, listeners) is generated, not hand-maintained, and was reviewed this quarter.
- [ ] **C-I6** The weekly, then monthly, anomaly review happened and its findings fed the allow lists.
