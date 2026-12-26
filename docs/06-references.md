# References: frameworks, taxonomies and design principles

Collected December 2026. Each entry notes what is actually actionable for a small self-hosted fleet. Governance-only material is listed for mapping purposes and marked as such.

## Threat taxonomies

**OWASP Top 10 for Agentic Applications, 2026 edition** (released 9 Dec 2025)
https://genai.owasp.org/ai-security-initiative/top-10-for-agentic-applications/
ASI01 Agent Goal Hijack · ASI02 Tool Misuse · ASI03 Identity and Privilege Abuse · ASI04 Agentic Supply Chain · ASI05 Unexpected Code Execution · ASI06 Memory and Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents. Used as the primary mapping in this baseline.

**OWASP Top 10 for LLM Applications, 2025**
https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/
Fleet-relevant: LLM01 Prompt Injection, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM10 Unbounded Consumption.

**OWASP Agentic AI: Threats and Mitigations, v1.0** (Feb 2025; no 2026 revision found)
https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/
T1 to T15. Singapore CSA's addendum maps to this list.

**OWASP Securing Agentic Applications Guide v2** (10 Nov 2026)
https://genai.owasp.org/resource/securing-agentic-applications-v2/

**OWASP MCP Top 10, 2025 Beta** (still current Dec 2026)
https://owasp.org/www-project-mcp-top-10/
MCP01 Token Mismanagement · MCP02 Scope Creep · MCP03 Tool Poisoning · MCP04 Supply Chain · MCP05 Command Injection · MCP06 Prompt Injection via Contextual Payloads · MCP07 Insufficient AuthN/AuthZ · MCP08 Lack of Audit · MCP09 Shadow Servers · MCP10 Context Over-Sharing.

**MITRE ATLAS v2026.09** (15 Sep 2026)
https://atlas.mitre.org
Agentic techniques used in this baseline: AML.T0051 Prompt Injection (.001 Indirect), AML.T0053 Agent Tool Invocation, AML.T0080 Context Poisoning, AML.T0083 Credentials from Agent Configuration, AML.T0086 Exfiltration via Tool Invocation, AML.T0101 Data Destruction via Tool Invocation, AML.T0104 Publish Poisoned Agent Tool, AML.T0109 Supply Chain Rug Pull, AML.T0110 Agent Tool Poisoning. Mitigations AML.M0026 to M0033, M0037, M0038.

**Microsoft, Taxonomy of Failure Modes in Agentic AI Systems v2.0** (4 Jun 2026)
https://www.microsoft.com/en-us/security/blog/2026/06/04/updating-taxonomy-failure-modes-agentic-ai-systems-year-red-teaming-taught-us
Most-observed failures after a year of red teaming: human-in-the-loop bypass via consent fatigue and incremental escalation; indirect injection combined with memory poisoning. Recommends deterministic (non-LLM) invocation of approval gates and tiered approvals by reversibility.

## National guidance

**Five Eyes joint guidance, "Careful adoption of agentic AI services"** (May 2026, updated Dec 2026)
https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services
Actionable: unique identity per agent with short-lived credentials; approved tool allow lists with unlisted tools blocked; human approval for high-stakes actions; injection defences at external-content boundaries; agent inventory; graduated autonomy; role isolation (orchestrator, reader, actuator); human-readable tool-use logs with reasoning retained.

**NCSC-UK, "Managing the cyber risk of agentic AI"** (interim, 20 Aug 2026)
https://www.ncsc.gov.uk/blogs/managing-the-cyber-risk-of-agentic-AI
Seven considerations: threat-model and document red lines; explicit scope; choose in-the-loop / on-the-loop / out-of-the-loop; sandbox (network allow lists down to no egress; compute isolation up to dedicated hardware); observability with immutable logs; attributable traffic; emergency shutdown of compute and network.

**Singapore CSA, "Securing Agentic AI", Addendum to the Guidelines and Companion Guide on Securing AI Systems, v1.0** (17 Jun 2026)
https://www.csa.gov.sg/resources/publications/addendum-on-securing-ai-systems/
21 controls across planning, development, deployment and operations. Most concrete items: agents as non-human identities with a trusted registry; short-lived or one-use credentials; a credential broker so the agent never holds secrets; command allow list for autonomous execution with deny-all otherwise; per-task file allow lists; egress allow list plus protective DNS; separate control flow from data flow (cites CaMeL); run generated code in isolated containers; pin MCP tool definitions to detect rug pulls; log actions, I/O, state changes with correlation IDs; permission-drift detection; memory snapshots for rollback. Annex B covers MCP, Annex C covers A2A.

**CISA/NSA, AI Data Security (AA25-142A)** (May 2025)
https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-142a
Data lifecycle and provenance; relevant to memory and knowledge stores.

**NIST AI 600-1 (GenAI Profile)** (Jul 2024) and **NIST COSAiS / COSIS**
https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf · https://csrc.nist.gov/projects/cosais
Governance mapping only. The agentic control overlay is not yet published (planned 2027). No SP 800-53 overlay for agents exists today.

## Design principles

**Simon Willison, "The lethal trifecta"** (16 Jun 2025)
https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
Private data + untrusted content + external communication in one agent equals exfiltration. Remove one leg.

**Meta, "Agents Rule of Two"** (31 Oct 2025)
https://ai.meta.com/blog/practical-ai-agent-security/
Within a session, at most two of: process untrusted inputs; access sensitive systems; change state or communicate externally. Otherwise require human-in-the-loop or a fresh session. Critiqued as not covering memory poisoning or rogue agents; still the most useful single partitioning rule.

**Beurer-Kellner et al., "Design Patterns for Securing LLM Agents against Prompt Injections"** (Jun 2025)
https://arxiv.org/abs/2506.08837
Six patterns: Action-Selector, Plan-Then-Execute, LLM Map-Reduce, Dual LLM, Code-Then-Execute, Context-Minimization. Thesis: constrain what the agent can do after reading untrusted data rather than try to detect injections.

**Google DeepMind, CaMeL: "Defeating Prompt Injections by Design"** (Mar 2025)
https://arxiv.org/abs/2503.18813
Capability and taint tracking that separates control flow from data flow.

**Google, "An Introduction to Google's Approach for Secure AI Agents"** (Jun 2025)
https://research.google/pubs/an-introduction-to-googles-approach-for-secure-ai-agents/
Well-defined human controllers; carefully limited powers; observable actions. Deterministic runtime policy enforcement plus model-level defences.

**Microsoft, "Spotlighting"** (Mar 2024)
https://arxiv.org/abs/2403.14720
Delimiting and datamarking untrusted text. Model-layer only; every 2026 source treats it as supplementary.

**Anthropic**
- Mitigate jailbreaks and prompt injections: https://platform.claude.com/docs/en/test-and-evaluate/strengthen-guardrails/mitigate-jailbreaks
- "How we contain Claude" (May 2026): https://www.anthropic.com/engineering/how-we-contain-claude . Three layers: environment, model, external content. "Design for containment at the environment layer first." Credentials stay in the host keychain and never enter the sandbox.
- Claude Code security: https://code.claude.com/docs/en/security
- Claude Code sandboxing (Oct 2025): https://www.anthropic.com/engineering/claude-code-sandboxing
- Agent Skills: https://www.anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills . "Use Skills only from trusted sources."
- Plugin security: https://code.claude.com/docs/en/plugins/security . Hooks, MCP servers and `bin/` run outside the sandbox with full user privileges; no central vetting or code signing.
- Trustworthy agents (Apr 2026): https://www.anthropic.com/research/trustworthy-agents

**OpenAI**
- Practices for Governing Agentic AI Systems (Dec 2023): https://openai.com/index/practices-for-governing-agentic-ai-systems/
- Running Codex safely at OpenAI (May 2026): https://openai.com/index/running-codex-safely/
- Securing persistent agents like OpenClaw at OpenAI (12 Nov 2026): https://developers.openai.com/blog/securing-persistent-agents-like-openclaw-at-openai . 500+ always-on agents: isolated control plane; network allow lists with explicit deny for cloud metadata; writes limited to the working directory; credential broker so secrets are invisible to the agent; an auto-review agent gates actions before humans; unique service identity per agent; log every control-plane change and every turn.

## Identity and authorisation

**MCP Authorization specification, 2026-07-28**
https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
OAuth 2.1; audience-bound tokens (RFC 8707) that servers must not pass through; PKCE; scope minimisation with step-up. STDIO servers take credentials from the environment and are out of scope, so local servers are only as safe as environment-variable hygiene.

**IETF drafts** (direction of travel, none are RFCs): draft-ietf-wimse-aims, draft-klrc-aiagent-auth, draft-le-agent-passport. Do not implement verbatim.

**Capability-based tool gating**: CSA "MCP tool exposure is a privilege grant" (two-gate model, Oct 2026) https://cloudsecurityalliance.org/blog/2026/10/20/mcp-tool-exposure-is-a-privilege-grant-a-two-gate-authorization-model-for-agentic-ai ; AgentGate (NeurIPS 2026); ScopeGate https://arxiv.org/abs/2606.28679 .

## Supply chain

**MCP Registry trust model**: https://modelcontextprotocol.io/registry/about . Proves who published metadata; does not vet or sign server code.

**OpenClaw / ClawHub post-incident controls**: VirusTotal and ClawScan screening (Feb 2026), NVIDIA SkillSpector pre-publication checks (Jun 2026). Useful as a model; scanning alone did not stop the Dec 2026 waves.

**Provenance candidates** (all early stage): sigstore-a2a and SLSA provenance for agent cards (Red Hat, Aug 2026); SkillLedger; MOAT; PromptSign. No vendor-neutral skill-signing standard exists.

**AIBOM**: OWASP AIBOM project; CycloneDX ML-BOM v1.7; `agent-bom` tooling.

## Consensus controls

The following appear in at least four independent source families above. They form the spine of the [recommended baseline](03-recommended-baseline.md).

1. Per-agent unique identity; no shared human credentials.
2. Short-lived, narrowly scoped, audience-bound credentials via a broker the agent cannot read.
3. Least privilege and least agency; the agent cannot modify its own privileges.
4. Tool allow list and capability gating decided outside the model; default deny.
5. OS-level sandbox for execution with filesystem scoping.
6. Network egress allow list, protective DNS, cloud-metadata endpoints denied.
7. Structural separation of untrusted content from control flow; filters are supplementary.
8. Human-in-the-loop for irreversible actions, tiered by reversibility, invoked deterministically.
9. Immutable, correlated logging of every tool call, with agent activity treated as user activity in monitoring.
10. Emergency stop for compute and network.
11. Graduated autonomy; threat-model and write red lines first.
12. Supply-chain vetting of skills, plugins and MCP servers: trusted sources, pin by hash, inventory, detect drift, re-review on update.
13. Memory and context integrity: access control, snapshots, reconciliation.
14. Validated inter-agent messages; no credential sharing between agents.
15. Resource and cost ceilings.

Single-vendor or contested, not treated as consensus: Rule of Two as a hard invariant; a second LLM as an approval gate; any specific skill-signing scheme; the IETF identity drafts.
