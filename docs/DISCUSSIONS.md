# Discussions

This file records public discussion of SENTINEL: who engaged with the project, what they said, and
what the project did about it. Criticism is recorded as carefully as praise. Quotes are short
excerpts with a link to the original; the full text stays on the platform.

## 2026-12-29 — SyedMahmood AliRoomi, Enterprise AI consultant and Agentic AI trainer, LinkedIn
- Where: [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7543142811790143488/)
- Said: An audit loses credibility when the agent controls its own audit evidence, so recording and verification have to be independent. "Auditability loses credibility when agents control their own audit evidence."
- Type: agreement
- Our response: none, noted
- Effect: none yet; it confirms the limitation the project already publishes.

## 2026-12-29 — Phil Barker, CISO and CIO, LinkedIn
- Where: [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7536730139703984129/)
- Said: The ACS baseline proves integrity rather than identity, because the envelopes are signed with a shared secret, and he could not see a requirement for a recorder independent of both sides, so a fabricated run is not detectable. "the wire proves integrity, not identity"
- Type: agreement, with context
- Our response: none, noted
- Effect: recorded as the outside reading that supports the disclosed limit on recorder independence, [Current Limitations and Research Roadmap](LIMITATIONS_AND_ROADMAP.md).

## 2026-12-29 — Godwin Josh, founder of Ripeflow LLC, LinkedIn
- Where: [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7543522298998210560/)
- Said: Replaying a hash-chained log is useful, but what happens when the only evidence is a page the agent read that may itself have been altered? "How do you handle steps where the only evidence is a page the agent read, which could itself have been tampered with?"
- Type: question
- Our response: a published post answering the question ([LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7543697359063638017/)) and a two-part reply in the original thread ([thread](https://www.linkedin.com/feed/update/urn:li:activity:7543522298998210560/)). Both separate tampering after the read, which the bundle detects, from a source that was already wrong when it was read, which the bundle cannot detect, with three partial mitigations.
- Effect: the distinction is now stated in public and should be reflected in the project's limits documentation.

## 2026-12-29 — Rajan Sharma, founder of VedAGI, LinkedIn
- Where: [LinkedIn post](https://www.linkedin.com/feed/update/urn:li:activity:7543273157839839232/)
- Said: How long should banks retain the evidence needed to reconstruct an agent decision? "How long should banks keep that evidence?"
- Type: related question, not addressed to SENTINEL
- Our response: none yet
- Effect: none yet

## Open questions from outside

- Independent recorder: whether a recorder can be required that is independent of both the agent and the supervisor.
- Source trust at read time: how a step is treated when its only evidence is a page the agent read that may have been wrong when it was read.
- Retention periods: how long the evidence needed to reconstruct an agent decision should be kept.
