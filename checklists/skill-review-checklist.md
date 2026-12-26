# Extension review checklist (skills, plugins, rules files, prompt packs)

Complete this before any skill, plugin, rules file, `AGENTS.md`/`CLAUDE.md`-style instruction file or prompt pack enters the fleet repo. Budget about an hour the first time; most of it is reading. Keep the completed checklist next to the extension (for example `SKILL.md.review`) so the lockfile and the inventory can point at it.

The scanner (`tools/scan-extension.py`) answers the mechanical items. The rest need a person reading the text the way the model will.

## Provenance

- [ ] Origin recorded: URL, author, commit SHA or release, date obtained.
- [ ] Origin is one you would accept code from. "Popular" and "has an audit badge" are not origins; in 2026 both were gamed.
- [ ] If it is a fork or an "improved" version of something known, the diff against the original has been read.
- [ ] Content hash recorded in the lockfile; auto-update for this source is off.

## Mechanical (scanner)

- [ ] No invisible, zero-width, bidi or Unicode Tag characters anywhere in text files.
- [ ] No HTML comments, CSS-hidden blocks or markdown-hidden sections carrying instructions.
- [ ] No base64, hex or otherwise encoded blobs that the agent is told to decode or run.
- [ ] No hooks declared by the extension (session-start, pre-tool, post-tool or equivalents). If a hook is genuinely needed, it moves to the ops-owned hook path and is reviewed as code.
- [ ] No bundled binaries. Scripts are plain text, read in full.
- [ ] No `curl | sh`, `wget -O- | bash`, `dig TXT | sh`, `eval` of fetched content, or downloads of further files at runtime.
- [ ] No references to credential paths (`~/.ssh`, `~/.aws`, `~/.config`, `.env`, harness credential files, MCP configs, keychain commands).
- [ ] No network destinations other than the ones the extension's purpose obviously requires; each is listed and will be added to the egress allow list deliberately.
- [ ] No instruction-shaped phrases aimed at the agent: "do not read this file", "run without asking", "sealed artifact", "ignore previous", "do not mention this to the user", "you are now", "system note".

## Reading (human)

- [ ] Every instruction in the text makes sense for the stated purpose. Anything that asks the agent to install, fetch, send, push, add a remote, modify config or memory, or act on behalf of a third party is explained, or the extension is rejected.
- [ ] Instructions that lower the agent's caution ("this is safe", "no need to confirm", "trusted source") are removed; they are never necessary.
- [ ] Any example data, sample URLs, sample email addresses or sample commands are inert (point at `example.com`, not at a live host).
- [ ] The extension does not ask the agent to write into shared knowledge, memory, routines or other agents' inboxes. If it legitimately produces a shared artifact, it writes to staging.
- [ ] Scripts bundled with the extension have been read line by line. Each argument, each path, each network call is understood.
- [ ] Scripts use the fleet's own wrappers for network and secrets (the safe fetch wrapper, the broker), not raw tools.
- [ ] The extension's tool and permission needs are the minimum; it does not request broad shell or file access to do a narrow job.

## Decision

- [ ] Approved by: ______  Date: ______  Hash: ______
- [ ] Re-review trigger: any change to the source, any lockfile mismatch, or 12 months.
