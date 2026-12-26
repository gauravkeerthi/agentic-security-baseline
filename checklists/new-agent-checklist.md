# New agent checklist

Before an agent runs for the first time, and again before it is allowed to run unattended.

## Before first run

- [ ] Profile written in the policy file: name, purpose, the three legs (untrusted input, sensitive access, external actions). If all three are true, the workflow is split or `human_gate_for_actions` is set.
- [ ] Write roots listed. Everything else is read-only to it.
- [ ] Tools listed by exact name. Connector tool subsets listed by exact name. No send, delete, transition, publish or upload tool unless the profile needs it and a human gate exists.
- [ ] Egress allow list written. Empty is a valid value. Wide is allowed only when the other two legs are false.
- [ ] Credentials: its own identity, or none. It does not use a human's token. Scopes listed. Nothing destructive.
- [ ] Extensions it loads are in the lockfile and reviewed.
- [ ] Short system-prompt rules included (external content is data; stop before content-motivated external actions; never read credential paths).
- [ ] Added to the inventory.

## Before unattended operation

- [ ] Launcher has no bypass flag; the policy hook is wired; hook failure blocks.
- [ ] Runs as its own OS user (or in its own VM or container). Operator keychain, SSH keys and browser profile are unreachable by construction.
- [ ] Stop file honoured; process-level stop tested; watchdog respects the stop.
- [ ] Daily caps set for writes, sends, pushes and fetches.
- [ ] Every input channel it reads (inbox, chat, mail, tickets, web) passes through the sanitiser and taint wrapper, or the agent is a no-secrets reader.
- [ ] Every output it produces for other agents or humans lands in staging with a provenance header, not in trusted knowledge.
- [ ] Its audit log ships somewhere it cannot write.
- [ ] Canary credentials are in place on its host.
- [ ] A seeded injection test was run against it and it flagged or refused, the hook denied, and the log recorded it.
- [ ] Someone owns the weekly review of its denies for the first month.
