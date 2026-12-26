# What SENTINEL shows, and what it does not

## What the evidence in this repository supports
- The engine is deterministic: the same seeds and configuration give the same records (checked, see [RESULTS.md](RESULTS.md)).
- Configuration ceilings (4,096 nodes, depth 64, 4,096 steps, branching 1-8) are enforced and covered by tests.
- The in-memory model exposes no real assets (`real_asset_exposure = 0` is an invariant of the model, not a measurement of any real system).
- Six exploration policies can be compared on matched seeds with paired statistics and multiple-comparison correction.
- In the first published comparison (30 seeds), the Adaptive heuristic was **not** distinguishable from the Static Decoy control.

## What it does not show
- It does not show that any real attacker, or any AI agent, is deceived, slowed or detected.
- It does not show that Adaptive beats any baseline. The current result is null.
- It does not provide a security boundary, a honeypot, or a certified control.
- The containment fixtures are tests, not proof of escape-proof isolation.
- It has no real users, deployments or field data. None are claimed.
- Scripted profiles are not learning agents; results do not generalize beyond them.

## Open questions (planned work, not claims)
- A metric that can separate policies when the step budget is fixed.
- Held-out strategies written independently of the policies.
- Learning-capable agents and a definition of "deception discovered" (see [ROADMAP.md](ROADMAP.md)).
