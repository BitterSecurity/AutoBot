# AutoBot

**Autonomous Defense Agent for Blue Team**

> **Project Status: Pre-release prototypes**

AutoBot is an open-source defensive security project by [BitterSecurity](https://github.com/BitterSecurity).

Designed as the defensive counterpart to [Decepticon](https://github.com/BitterSecurity/Decepticon), AutoBot aims to become a personal AI assistant for cybersecurity professionals, supporting threat detection, security investigation, incident response, and defensive automation.

## Vision

**Detect. Defend. Respond. Evolve.**

We envision a future where defensive security is intelligent, accessible, and autonomous.

AutoBot aims to go beyond traditional conversational AI assistants by enabling AI agents to reason about security threats, interact with security tools, and assist with real-world defensive operations.

Our goal is to make advanced defensive security capabilities accessible to individual researchers, security engineers, and organizations.

## Planned Capabilities

- **Personal AI Security Assistant** — A conversational AI companion for defensive cybersecurity tasks.
- **Threat Intelligence** — Research vulnerabilities, indicators of compromise (IOCs), and emerging threats.
- **Threat Hunting** — Investigate suspicious activity and identify potential attack patterns.
- **Security Investigation** — Analyze security events, logs, alerts, and evidence.
- **Detection Engineering** — Assist with developing and improving detection rules.
- **Incident Response** — Support incident triage, investigation, and response workflows.
- **Security Automation** — Integrate with security tools and automate repetitive security operations.
- **Persistent Security Context** — Explore contextual memory for ongoing investigations and security workflows.

These capabilities are planned and subject to change.

## BitterSecurity Ecosystem

**Three Projects. One Vision.**

| Project | Domain | Description |
|---|---|---|
| [Decepticon](https://github.com/BitterSecurity/Decepticon) | Red Team | Autonomous Hacking Agent for Red Team |
| **AutoBot** | Blue Team | Autonomous Defense Agent for Blue Team |
| [Cybertron](https://github.com/BitterSecurity/Cybertron) | Unified Security Intelligence | Autonomous Security Intelligence for Humanity |

AutoBot is envisioned as an independent defensive security agent.

In the long term, it may integrate with Cybertron to enable collaborative offensive and defensive security operations alongside Decepticon.

## Project Status

AutoBot is pre-release. This repository contains Python sensor and investigation prototypes and independent Rust rule-matching and triage units. They are not a supported installed product, and no release timeline is announced.

### Rust Blue sensor foundation

The independent `rust/autobot-blue` crate is a read-only rule matcher under development. It loads a JSONL rule document, compiles literal and `re:` field patterns, and evaluates structured local events with `and`, `or`, `not` and parentheses. A matched rule is an observation, not an incident or verified finding. The crate does not run a monitor, agent, containment action or Decepticon process.

The Rust loader rejects malformed rules instead of silently skipping them as the current Python loader can. Validate a rule file before using it in a local sensor. This crate is not yet an AutoBot release or a Manul integration.

### Rust Blue triage projection

The [Rust triage crate](docs/design/2026-12-12-rust-blue-triage.md) carries only read-only observation verdicts. It does not run a sensor or agent, verify an issue, or execute a response. Its parity gate must pass before a desktop client can use it.

## License

The repository is licensed under [Apache-2.0](LICENSE). No supported AutoBot package release is claimed by the source tree.

---

**BitterSecurity — Autonomous Security Intelligence for Humanity.**
