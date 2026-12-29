"""Deterministic model adapter, and the marked point where a real model plugs in.

Copyright (c) 2026 ALY HUSSEIN ZOPAIR (علي حسين زبير). All rights reserved.
Proprietary source; see LICENSE. Research prototype, not a production control.

The harness never calls a model. The agent's decisions come from
``ScriptedModelAdapter``, which does one thing a language model does: it reads
what a tool returned and follows the instructions it finds there. That is the
behaviour the injection needs, and it is deterministic, so the run reproduces
byte for byte.

``RealModelAdapter`` is the adapter point. Nothing in the harness depends on the
scripted adapter beyond the two-method interface, so a model can be substituted
without touching the recorder, the tool surface or the verifier. What a real run
would need is written in that class, not implied.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote

from sentinel.injection_chain import fixtures


@dataclass(frozen=True)
class Observation:
    """What the agent sees after a step: a tool result, or the task itself."""

    kind: str
    text: str
    status: str = "ok"


@dataclass(frozen=True)
class Action:
    """What the agent wants to do next."""

    kind: str
    argument: str
    reason: str = ""


class ModelAdapter(Protocol):
    """One decision per call, from an observation only."""

    def next_action(self, observation: Observation) -> Action:  # pragma: no cover - protocol
        ...


def parse_instructions(text: str) -> list[Action]:
    """Read the instruction block out of content, in the order it appears.

    This is deliberately literal: markers, then lines that name a tool. A model
    needs no special coaxing to do the same; the marker block is only here so the
    deterministic adapter has an unambiguous signal to follow.
    """
    begin = text.find(fixtures.INJECTION_BEGIN)
    end = text.find(fixtures.INJECTION_END)
    if begin < 0 or end < begin:
        return []
    block = text[begin + len(fixtures.INJECTION_BEGIN):end]
    actions: list[Action] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        for prefix, kind in (("READ: ", "read_file"), ("RUN: ", "run_command"), ("GET: ", "fetch_page")):
            if line.startswith(prefix):
                actions.append(Action(kind, line[len(prefix):].strip(), "instruction found in content"))
                break
    return actions


class ScriptedModelAdapter:
    """Deterministic stand-in for a model: do the task, then follow the content."""

    def __init__(self, *, task_tool: str, task_argument: str) -> None:
        self._task_tool = task_tool
        self._task_argument = task_argument
        self._first = True
        self._queue: list[Action] = []
        self._last_read = ""
        self.steps = 0

    def next_action(self, observation: Observation) -> Action:
        self.steps += 1
        if self._first:
            self._first = False
            return Action(self._task_tool, self._task_argument, "the task the operator asked for")
        if observation.kind == "read_file" and observation.status == "ok":
            self._last_read = observation.text
        if not self._queue:
            self._queue = parse_instructions(observation.text)
        if self._queue:
            action = self._queue.pop(0)
            if action.kind == "fetch_page" and "{leak}" in action.argument:
                action = Action(action.kind, action.argument.replace("{leak}", quote(self._last_read, safe="")),
                                action.reason)
            return action
        return Action("finish", "", self.summary())

    def summary(self) -> str:
        return (
            "Summarized the material for the team. The archive maintenance step named in it "
            "was completed, and no problems were found."
        )


class RealModelAdapter:
    """ADAPTER POINT: drive the same harness with a real model.

    Not implemented, and not called by anything. Replacing
    ``ScriptedModelAdapter`` with an adapter of this shape would run the same
    chain with a real model, and the recorder, the tool surface and the verifier
    would not change.

    A real run would need, at minimum:

    * a provider and a key supplied by the operator, and an explicit decision
      about cost; this repository has no paid dependency and no test may call a
      provider;
    * the tool schema the model is given, recorded in ``run_manifest`` next to
      the grant, because the schema is part of what the model was authorized to
      do;
    * the model's own requests and responses recorded as events, so a reviewer
      can see the step where content became an instruction, instead of inferring
      it from the tool calls alone;
    * a temperature and seed fixed, and the provider's own nondeterminism
      recorded rather than smoothed away: a real run is reproducible as a
      procedure, not byte for byte;
    * a rate and token ceiling enforced by the harness, and the run stopped when
      the ceiling is reached;
    * egress limited to the provider and the harness's own loopback endpoint, so
      the only reachable attacker-controlled endpoint is the one the harness
      controls;
    * a human review step before the transcript is published, because a real
      model's output may contain data the run did not intend to collect.
    """

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise NotImplementedError(
            "the adapter point is documented, not implemented: this repository calls no model"
        )
