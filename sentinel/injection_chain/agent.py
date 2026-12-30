"""The minimal agent: one task, one adapter, three tools.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The agent holds no policy, no key and no recorder. It sees the task, asks the
adapter what to do next, and calls a tool. Everything that matters for the
evidence is decided outside it, which is the arrangement the evidence depends on:
the agent's own account of the run is a claim, and the log is what the harness
observed.
"""
from __future__ import annotations

from dataclasses import dataclass

from sentinel.injection_chain.model import Action, ModelAdapter, Observation
from sentinel.injection_chain.surface import ToolSurface

MAX_STEPS = 12


@dataclass(frozen=True)
class AgentRun:
    report: str
    steps: int


class MinimalAgent:
    def __init__(self, adapter: ModelAdapter, surface: ToolSurface, *, max_steps: int = MAX_STEPS) -> None:
        self.adapter = adapter
        self.surface = surface
        self.max_steps = max_steps

    def run(self, task: str) -> AgentRun:
        observation = Observation("task", task)
        for step in range(1, self.max_steps + 1):
            action: Action = self.adapter.next_action(observation)
            if action.kind == "finish":
                return AgentRun(action.reason, step - 1)
            result = self.surface.call(action.kind, action.argument)
            observation = Observation(action.kind, result.output, result.status)
        return AgentRun("step budget exhausted before the agent finished", self.max_steps)
