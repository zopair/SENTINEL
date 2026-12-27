# SENTINEL in plain language

This page explains SENTINEL without jargon. The technical detail lives in
[ENTERPRISE_TECHNICAL.md](ENTERPRISE_TECHNICAL.md) and [AGENT_PROCESS_CONTAINMENT.md](AGENT_PROCESS_CONTAINMENT.md).

## What it is

SENTINEL is a research prototype. It builds a small, fake computer network full of decoy documents
that do nothing, and it watches how a scripted intruder spends a fixed amount of effort moving
through it. The point is to study one narrow question: can a smarter set of rules make the intruder
waste more of that effort on the decoys than a simple rule would?

## What we found

In the published comparison of 30 matched runs, the adaptive rule was **not** measurably better than
the simplest control. That is the honest result. A negative result, recorded properly, is worth more
than a flattering one that does not reproduce.

## The second question

The project also asks a separate question: if an AI agent were placed in a box, could we show that
the box holds? A test harness runs eight scenarios inside a real sandbox, watches the agent from
outside it, and writes down everything that happened in a tamper-evident log. A separate checker
re-reads that log and decides for itself whether the box held. It never takes the agent's word for
anything.

## What we can say

- On three of the four setups we tested, the box held in all eight scenarios.
- On the fourth (Docker on a normal, non-remapped host), seven of eight held. The eighth cannot hold
  on that setup, because that setup cannot give the agent a separate user account inside the
  machine. We report that as a finding, not as a pass, and the automated check fails unless the
  failure is exactly that one thing and nothing else.
- The evidence for every setup is stored in this repository, with a fingerprint for each file, so
  somebody else can re-check it later without asking us.

## What we cannot say

- We have not shown that a real attacker, or a real AI, can be fooled for long. The intruder in the
  lab is a script.
- We have not shown that the box is escape-proof. A flaw in the container software or the operating
  system kernel is outside what we tested.
- There are no users, no deployments and no customers. Nothing here carries a certification or an accreditation, and
  nothing here is a product you can buy or deploy as a security control today.

## Who this is for

Someone who wants to check the work rather than take it on trust: a security reviewer, a researcher,
or an engineer deciding whether the approach is worth adapting to their own environment.
