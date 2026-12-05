# KSC AI Agent: First Ideas (Draft)

> The first ideas for the system, where each one came from, and the planned approach.

## Goal

An AI layer on top of Kaspersky Security Center 14.2 that watches employee laptops, flags suspicious events with clear explanations, and lets the SOC act (starting with a one-click full scan) through a much better experience than the KSC console.

## Ideas and where they came from

| # | Idea | Inspired by |
|---|------|-------------|
| 1 | Save every KSC event in our own database (device ID, user ID, UTC time, raw + parsed) | Common practice across AI SOC vendors |
| 2 | AI triage: real or noise, how urgent, with a plain-language reason | [Microsoft Security Copilot](https://www.prophetsecurity.ai/blog/top-5-ai-soc-analyst-platforms) |
| 3 | Evidence trail: show every query the AI ran and what came back | [Prophet Security](https://www.prophetsecurity.ai/blog/top-5-ai-soc-analyst-platforms) |
| 4 | Incident summary and timeline per laptop | [Kaspersky KIRA](https://www.kaspersky.com/about/press-releases/kaspersky-next-updates-its-all-in-one-soc-management-console-and-enhances-ai-functionality) |
| 5 | Ask questions in plain language ("which laptops have old databases?") | [Kaspersky KIRA](https://www.kaspersky.com/about/press-releases/kaspersky-next-updates-its-all-in-one-soc-management-console-and-enhances-ai-functionality) |
| 6 | Investigate each alert dynamically instead of fixed playbooks | [Radiant Security / Cribl](https://cribl.io/news/cribl-advances-ai-powered-security-operations-with-new-ai-soc-acquisition/) |
| 7 | Hard rules the AI can never downgrade (guardrails) | [Hugging Face incident](https://www.wespeakiot.com/ai-agents-in-the-soc-teams-that-only-limit-actions-underestimate-triage/) |
| 8 | Analyst marks verdicts right/wrong; saved as labels and reused as examples | [Prophet Security](https://www.prophetsecurity.ai/blog/top-5-ai-soc-analyst-platforms), [Conifers](https://www.conifers.ai/blog/top-ai-soc-agents/) |
| 9 | One-click full scan; AI-suggested scans need human approval; everything logged | SOC team request, [SentinelOne](https://www.sentinelone.com/press/sentinelone-opens-purple-ai-agentic-investigation-to-all-customers-bringing-frontier-ai-directly-into-the-soc/) |
| 10 | Adjustable autonomy per action: recommend → approve → auto (low-risk only) | [SentinelOne](https://www.sentinelone.com/press/sentinelone-opens-purple-ai-agentic-investigation-to-all-customers-bringing-frontier-ai-directly-into-the-soc/) |
| 11 | Laptop health score from data KSC already reports: old antivirus databases, protection parts turned off (e.g. Behavior Detection, Firewall), last connected to KSC, no recent full scan, uncured threats; dashboard shows e.g. "Behavior Detection off on 12 laptops" | Our idea, [KSC host attributes](https://support.kaspersky.com/help/KSC/14.2/KSCAPI/a00011.html) |
| 12 | Behaviour baseline per user and laptop (later, for analytics and DL) | [Kaspersky account-theft detection](https://www.kaspersky.com/about/press-releases/kaspersky-next-updates-its-all-in-one-soc-management-console-and-enhances-ai-functionality) |
| 13 | Self-maintenance: daily KSC API tests, unknown event-type detection, regression test set for the AI | [Survey: 46% of home-built tools fail on maintenance](https://www.helpnetsecurity.com/2026/09/09/prophet-security-evaluating-ai-soc-agents/) |
| 14 | Expose our KSC connector as an MCP tool for other agents | [Google, Palo Alto](https://www.prophetsecurity.ai/blog/top-5-ai-soc-analyst-platforms) |
| 15 | AI runs in-Kingdom: Groq GPT-OSS 120B (Dammam) | Our requirement |
| 16 | More log sources later: T2 logs, WAF, Cribl | SOC team request |
| 17 | Safe grouping of repeated events: one line with count, first and last seen, expandable; nothing hidden or deleted. Errors stay open until recovery is confirmed, and recovery closes them without lowering their severity. Escalate when an error spreads, a healthy laptop loses contact, it combines with other signals, or it lasts too long (which checks are rules vs. AI: decided later) | Our idea, from this laptop's 2,495 unnoticed connection errors |
| 18 | Settings page for rules and thresholds: role-restricted, every change logged (who, when, old → new value), fixed minimum levels that can't be lowered, and a preview of how a change would have affected past alerts | Our idea |
| 19 | Filter devices by site (e.g. Riyadh, Qassim, Amman, Irbid), mapped from KSC groups, IP ranges or AD OUs; flag a laptop that connects from an unusual network | SOC team request, [KSC device moving rules](https://support.kaspersky.com/ksc/14.2/en-US/238503.htm) |
| 20 | One-click update of vulnerable third-party software (e.g. Chrome) on all affected devices, with approval, staged rollout (e.g. 10% first, on/off in settings) and EULA acceptance logged; needs the Kaspersky Vulnerability and patch management licence | SOC team request, [KSC third-party updates](https://support.kaspersky.com/KSC/14.2/en-US/183968.htm) |
| 21 | Version check: notify (e.g. by email) when a device runs an antivirus or Network Agent version that isn't on the approved list, older or newer | Our idea, from finding versions 12.5 and 14.0 on two company laptops |

## Approach

```mermaid
flowchart LR
    KSC["Kaspersky Security Center<br/>(laptops report here)"]
    CON["Connector<br/>Python + KSC Open API"]
    DB[("Our event database")]
    INGUARD["Input guardrails<br/>clean log text + fixed rules"]
    AI["AI triage<br/>Groq GPT-OSS 120B"]
    OUTGUARD["Output guardrails<br/>no downgrades + valid answer"]
    UI["Dashboard + chat<br/>for the SOC"]
    ANALYST(["SOC analyst"])
    ACT["Approved action<br/>e.g. full scan"]
    FUTURE["Future sources<br/>T2 logs, WAF, Cribl"]

    KSC --> CON --> DB --> INGUARD --> AI --> OUTGUARD --> UI --> ANALYST
    ANALYST -- "right / wrong" --> DB
    ANALYST -- "approve" --> ACT --> KSC
    FUTURE -.-> DB
```

## Testing & benchmarks

### 1. Our own benchmark (main judge)

Built in the lab, on real Kaspersky events:

- **Attack events:** EICAR test file + [Atomic Red Team](https://www.redcanary.com/blog/how-to-test-your-defenses-atomic-red-team) tests on the test laptop VM (isolated lab only, with IT approval)
- **Normal activity** mixed in, so the AI must separate noise from threats
- **Labels:** we know which events are attacks, so we have the right answers
- **Prompt-injection cases:** e.g. file names written as instructions to the AI ([GPT-OSS-120B is much weaker against multi-turn attacks](https://blogs.cisco.com/ai/how-safe-are-gpt-oss-safeguard-models))

What we measure:

| Metric | Why |
|--------|-----|
| Missed attacks | Most important ([every approach in Alert-Bench missed 40%+](https://arxiv.org/abs/2610.10608v1)) |
| False alarms | Analyst time |
| Correct severity | Prioritization |
| Explanation quality (analyst rating) | Trust |
| Time and cost per alert | Running cost |

This set is re-run after every prompt or model change (regression test).

### 2. One known benchmark (secondary check)

- **[ExCyTIn-Bench](https://arxiv.org/abs/2507.14201)** (Microsoft, [open source](https://github.com/microsoft/SecRL)): tests how well an AI agent investigates security logs (57 log tables, 7,542 questions). Runs once our investigation logic is built, through an adapter to its database. Does not test severity, guardrails or the Kaspersky connector; our own benchmark covers those.

Our own benchmark's design and scoring follow the approach of [Alert-Bench](https://arxiv.org/abs/2610.10608v1).

## Phases

1. **Lab:** test everything possible on the lab KSC and test laptop.
2. **Connect to the real KSC (read-only):** see which events, device fields, sites and licence features we actually get.
3. **Actions on a test wave:** run actions (scan, updates) on about 10% of devices first.
4. **Full use:** everything, on all devices.
