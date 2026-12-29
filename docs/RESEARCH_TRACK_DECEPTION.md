# Research track: synthetic cyber deception (Track A)

**Status:** research record, retained in full.

SENTINEL's primary surface is post-execution evidence verification. This document holds the
cyber-deception research track that the same repository carries, moved out of the landing flow and
kept unchanged: the environment, the six policies, the published comparison, and the null result.
Nothing in this track was deleted, rewritten or dropped in the move. Every figure, claim and
reference below is the text the README carried before the move.

## What the track investigates

A bounded fictional graph is populated with inert decoy assets. A scripted explorer follows a fixed interaction budget while SENTINEL records behavior. The six policies are Static Decoy, Random Walk, Greedy, Breadth-First Search (BFS), Depth-First Search (DFS), and an Adaptive heuristic.

The same deterministic graph and seed are used for matched comparisons. The research engine does not connect to real systems, and its fictional decoys contain no real credentials or production data.

## Published research figures

| Area | Repository evidence |
|---|---|
| Research policies | 6 deterministic policies compared on matched seeds |
| Published research comparison | 30 paired seeds; Adaptive produced a null result against Static Decoy on the reported metrics |

## Research result — including the null finding

The published 30-seed comparison did **not** find a measurable difference between the Adaptive heuristic and the Static Decoy control on the reported metrics. The raw and Holm-adjusted p-values were 1.0 for that comparison.

This is a null result for the current hypothesis and configuration. It is not evidence that the method deceives real attackers, that Adaptive is superior, or that the result generalizes beyond the scripted environment.

- [Full reproducible results](RESULTS.md)
- [What the evidence proves and does not prove](WHAT_IT_PROVES.md)

## Where the track lives in the code

| Path | Contents |
|---|---|
| `sentinel/` | The deterministic engine, the six policies and the scripted explorer |
| `results/` | Published machine-readable experiment output |
| `lab/` | Container fixtures and bounded execution scripts |
| [RESEARCH_GUIDE.md](RESEARCH_GUIDE.md) | Methods, seeds and how to reproduce a comparison |
| [RESEARCH_SOURCES.md](RESEARCH_SOURCES.md) | The sources the methods are drawn from |

The track is a bounded synthetic laboratory. It is not a deployable honeypot, and it makes no claim
about real attackers. What the repository does and does not prove is stated once, in the README
section "Limits and the four properties", and in [WHAT_EVIDENCE_CAN_PROVE.md](WHAT_EVIDENCE_CAN_PROVE.md).
