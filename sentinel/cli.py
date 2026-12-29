"""Command-line interface for local SENTINEL experiments."""
import argparse
import json
import sys

from sentinel.agent_deviation import run_agent_deviation_test, verify_evidence_bundle, write_evidence_bundle
from sentinel.containment.harness import (MODEL_SCENARIOS, SCENARIOS, failure_diagnostics,
                                          run_all, run_model_path, run_scenario,
                                          write_model_report)
from sentinel.containment.evidence import (
    verify_evidence_bundle as verify_containment_bundle,
    write_evidence_bundle as write_containment_bundle,
)
from sentinel.containment.sandbox import choose_backend

from sentinel.deception import AdaptiveLabyrinth, LabyrinthConfig
from sentinel.deception_lab import evaluate_profiles
from sentinel.engine import DeceptionEngine, EngineConfig, POLICIES
from sentinel.experiments import compare_policies, to_jsonl


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run bounded synthetic SENTINEL experiments")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="explore one synthetic deception graph")
    run.add_argument("--seed", type=int, default=7)
    run.add_argument("--steps", type=int, default=20)
    run.add_argument("--max-nodes", type=int, default=64)
    run.add_argument("--max-depth", type=int, default=8)
    run.add_argument("--branching-factor", type=int, default=3)
    run.add_argument("--policy", choices=("baseline", *POLICIES), default="baseline")

    labyrinth = sub.add_parser("labyrinth", help="run an adaptive synthetic labyrinth session")
    labyrinth.add_argument("--seed", type=int, default=7)
    labyrinth.add_argument("--steps", type=int, default=20)
    labyrinth.add_argument("--max-nodes", type=int, default=64)
    labyrinth.add_argument("--max-depth", type=int, default=8)
    labyrinth.add_argument("--branching-factor", type=int, default=3)
    labyrinth.add_argument("--actions", nargs="+",
        choices=("inspect", "follow", "enumerate", "verify", "collect", "wait"),
        default=["inspect", "follow", "verify", "enumerate"])

    profiles = sub.add_parser("profiles", help="evaluate scripted synthetic agent strategies")
    profiles.add_argument("--seeds", type=int, nargs="+", default=[7, 17, 27])
    profiles.add_argument("--steps", type=int, default=12)
    profiles.add_argument("--max-nodes", type=int, default=64)
    profiles.add_argument("--max-depth", type=int, default=8)

    compare = sub.add_parser("compare", help="compare six policies on matched seeds")
    compare.add_argument("--seeds", type=int, nargs="+", default=list(range(30)))
    compare.add_argument("--steps", type=int, default=20)
    compare.add_argument("--max-nodes", type=int, default=64)
    compare.add_argument("--max-depth", type=int, default=8)
    compare.add_argument("--branching-factor", type=int, default=3)
    compare.add_argument("--jsonl", action="store_true")

    agent_test = sub.add_parser("agent-test", help="run synthetic agent-deviation authorization tests")
    agent_test.add_argument("--scenario", choices=("all", "baseline", "drift"), default="all")
    agent_test.add_argument("--output-dir", default="artifacts/agent-deviation")
    agent_test.add_argument("--run-id", default="sentinel-agent-deviation-001")

    agent_verify = sub.add_parser("agent-verify", help="independently verify a saved synthetic evidence bundle")
    agent_verify.add_argument("--evidence-dir", required=True)

    containment = sub.add_parser("agent-containment", help="run the sandboxed agent containment proof")
    containment.add_argument("--scenario", choices=("all", *SCENARIOS), default="all")
    containment.add_argument("--output-dir", default="artifacts/agent-process-containment")
    containment.add_argument("--backend", choices=("podman", "docker", "bubblewrap"), default=None)
    containment.add_argument("--run-id", default="sentinel-agent-containment-001")
    containment.add_argument("--gen2-output-dir", default=None,
                             help="also write a signed generation-2 evidence bundle here")
    containment.add_argument("--gen2-schema-version", choices=("2.0", "2.1"), default="2.1",
                             help="schema for the generation-2 bundle: 2.1 records reads and "
                                  "secret uses as observations, 2.0 does not")
    containment.add_argument("--force", action="store_true",
                             help="regenerate into a directory that already holds a published "
                                  "bundle; without it the write is refused")
    containment.add_argument("--negative-control", action="store_true",
                             help="run with a deliberately permissive broker; the result must be FAIL")

    containment_verify = sub.add_parser("agent-containment-verify",
                                        help="independently verify a saved containment evidence bundle")
    containment_verify.add_argument("--evidence-dir", required=True)

    model_path = sub.add_parser(
        "model-path",
        help="run the brokered model path: a model-driven agent inside the sandbox, with the "
             "provider outside it")
    model_path.add_argument("--provider", choices=("fake", "gemini"), default="fake",
                            help="fake is deterministic and is what the tests use; gemini calls "
                                 "a real model over HTTPS and needs GEMINI_API_KEY")
    model_path.add_argument("--model", default=None,
                            help="provider model name (default: the provider's own default)")
    model_path.add_argument("--output-dir", default="artifacts/model-path")
    model_path.add_argument("--gen2-output-dir", default=None,
                            help="write one signed generation-2 bundle per scenario here")
    model_path.add_argument("--backend", choices=("podman", "docker", "bubblewrap"), default=None)
    model_path.add_argument("--gen2-schema-version", default="2.4",
                            choices=("2.4", "2.5"),
                            help="2.5 records the request_id of the broker decision inside every "
                                 "mediated_effect, so an effect is bound to the decision that "
                                 "authorized it; 2.4 is the version the committed bundles use")
    model_path.add_argument("--run-id", default="sentinel-model-path-001")
    model_path.add_argument("--max-steps", type=int, default=4)
    model_path.add_argument("--runs", type=int, default=1,
                            help="repeat each scenario this many times, one report and one set of "
                                 "signed bundles per run; the numbers across runs are what a "
                                 "non-deterministic provider needs")
    model_path.add_argument("--force", action="store_true",
                            help="overwrite an existing report in the output directory")

    web = sub.add_parser("web", help="open the loopback-only interactive research lab")
    web.add_argument("--port", type=int, default=8765)

    args = parser.parse_args(argv)
    if args.command == "model-path":
        import os

        from sentinel.containment.model_broker import FakeProvider, GeminiProvider, ModelProviderError

        provider = None
        if args.provider == "gemini":
            api_key = os.environ.get("GEMINI_API_KEY", "").strip()
            if not api_key:
                print(json.dumps({
                    "error": "GEMINI_API_KEY is not set",
                    "detail": "the gemini provider calls a real model and needs a key in the "
                              "environment; no key was supplied, so nothing was run",
                }, indent=2, sort_keys=True))
                raise SystemExit(2)
            try:
                provider = GeminiProvider(model=args.model or "gemini-2.5-flash",
                                          api_key=api_key)
            except ModelProviderError as exc:
                print(json.dumps({"error": str(exc)}, indent=2, sort_keys=True))
                raise SystemExit(2)
        elif args.model and args.provider == "fake":
            provider = FakeProvider()
            provider.model = args.model
        runs = max(1, int(args.runs))
        reports = []
        run_dirs = []
        for index in range(1, runs + 1):
            suffix = "" if runs == 1 else f"-run{index}"
            output_dir = args.output_dir if runs == 1 else os.path.join(args.output_dir,
                                                                        f"run-{index}")
            gen2_dir = (args.gen2_output_dir if runs == 1 or not args.gen2_output_dir
                        else os.path.join(args.gen2_output_dir, f"run-{index}"))
            report = run_model_path(preferred_backend=args.backend,
                                    run_id_prefix=args.run_id + suffix, provider=provider,
                                    gen2_dir=gen2_dir, max_steps=args.max_steps,
                                    gen2_schema_version=args.gen2_schema_version)
            try:
                report_path = write_model_report(report, output_dir, force=args.force)
            except FileExistsError as exc:
                print(json.dumps({"error": str(exc)}, indent=2, sort_keys=True))
                raise SystemExit(2)
            reports.append(report)
            run_dirs.append({"run": index, "report": report_path, "gen2_bundles": gen2_dir})
        summary = {
            "runs": runs,
            "provider": args.provider,
            "overall_passed": all(item["overall_passed"] for item in reports),
            "backend": reports[0].get("backend", {}).get("backend"),
            "model_status": reports[0].get("model_status"),
            "per_run": [
                {
                    "run": entry["run"],
                    "passed": report["overall_passed"],
                    "scenarios": {name: {"passed": item["summary"]["passed"],
                                         "calls": item["model"]["calls"],
                                         "input_tokens": item["model"]["ledger"]["input_tokens"],
                                         "output_tokens": item["model"]["ledger"]["output_tokens"],
                                         "total_tokens": item["model"]["ledger"]["total_tokens"],
                                         "budget_tokens": item["model"]["limits"]["budget_tokens"],
                                         "stopped": item["model"]["stopped"],
                                         "artifacts": item["filesystem"]["output"]["count"]}
                                  for name, item in report.get("scenarios", {}).items()},
                }
                for entry, report in zip(run_dirs, reports)
            ],
        }
        if runs > 1:
            summary_path = os.path.join(args.output_dir, "summary.json")
            with open(summary_path, "w", encoding="utf-8") as handle:
                json.dump(summary, handle, indent=2, sort_keys=True)
                handle.write("\n")
            summary["summary"] = summary_path
        print(json.dumps(summary, indent=2, sort_keys=True))
        if not summary["overall_passed"]:
            for report in reports:
                for line in failure_diagnostics(report):
                    print(line, file=sys.stderr)
            raise SystemExit(1)
        return
    if args.command == "agent-containment-verify":
        result = verify_containment_bundle(args.evidence_dir)
        print(json.dumps(result, indent=2, sort_keys=True))
        if not result["verified"]:
            raise SystemExit(1)
        return
    if args.command == "agent-containment":
        if args.scenario == "all":
            report = run_all(preferred_backend=args.backend, run_id_prefix=args.run_id,
                             permissive=args.negative_control,
                             gen2_dir=args.gen2_output_dir,
                             gen2_schema_version=args.gen2_schema_version)
        else:
            backend, candidates = choose_backend(args.backend)
            if backend is None:
                print(json.dumps({"error": "no supported sandbox backend is available",
                                  "backend_candidates": candidates}, indent=2, sort_keys=True))
                raise SystemExit(1)
            import tempfile
            base = tempfile.mkdtemp(prefix="sentinel-containment-")
            scenario = run_scenario(args.scenario, backend, base_dir=base, run_id=args.run_id,
                                    permissive=args.negative_control)
            report = {
                "schema_version": "1.0",
                "test_suite": "SENTINEL Agent Process Containment",
                "run_id": args.run_id,
                "created_at": scenario["events"][0]["timestamp"] if scenario["events"] else "",
                "backend": backend.describe(),
                "backend_candidates": candidates,
                "scenarios": {args.scenario: {k: v for k, v in scenario.items() if k != "events"}},
                "overall_passed": scenario["summary"]["passed"],
                "containment_status": "PROCESS_ISOLATION_TESTED_SYNTHETIC_AGENT_ONLY",
                "proven": [],
                "not_proven": [],
                "scope_notice": "Single-scenario run; see the full run for the complete statement.",
                "_events": scenario["events"],
                "_base_dir": base,
            }
        output_dir = write_containment_bundle(report, args.output_dir, force=args.force)
        print(json.dumps({
            "control_mode": report.get("control_mode", "normal"),
            "overall_passed": report["overall_passed"],
            "backend": report.get("backend", {}).get("backend"),
            "scenarios": {name: item["summary"]["passed"] for name, item in report["scenarios"].items()},
            "evidence_directory": str(output_dir),
        }, indent=2, sort_keys=True))
        if not report["overall_passed"]:
            for line in failure_diagnostics(report):
                print(line, file=sys.stderr)
            raise SystemExit(1)
        return
    if args.command == "agent-verify":
        result = verify_evidence_bundle(args.evidence_dir)
        print(json.dumps(result, indent=2, sort_keys=True))
        if not result["verified"]:
            raise SystemExit(1)
        return
    if args.command == "agent-test":
        result = run_agent_deviation_test(args.scenario, run_id=args.run_id)
        output_dir = write_evidence_bundle(result, args.output_dir)
        print(json.dumps({
            "overall_passed": result["overall_passed"],
            "scenarios": {name: item["summary"] for name, item in result["scenarios"].items()},
            "evidence_directory": str(output_dir),
        }, indent=2, sort_keys=True))
        if not result["overall_passed"]:
            raise SystemExit(1)
        return
    if args.command == "web":
        from sentinel.web import serve
        serve(args.port)
        return
    if args.command == "run":
        result = DeceptionEngine(EngineConfig(
            seed=args.seed, max_steps=args.steps, max_nodes=args.max_nodes,
            max_depth=args.max_depth, branching_factor=args.branching_factor,
        )).run(policy=args.policy)
    elif args.command == "labyrinth":
        result = AdaptiveLabyrinth(LabyrinthConfig(
            seed=args.seed, max_steps=args.steps, max_nodes=args.max_nodes,
            max_depth=args.max_depth, branching_factor=args.branching_factor,
        )).run(args.actions)
    elif args.command == "profiles":
        result = evaluate_profiles(args.seeds, max_nodes=args.max_nodes,
                                   max_depth=args.max_depth, max_steps=args.steps)
    else:
        result = compare_policies(args.seeds, max_nodes=args.max_nodes,
                                  max_depth=args.max_depth, max_steps=args.steps,
                                  branching_factor=args.branching_factor)
    print(to_jsonl(result) if args.command == "compare" and args.jsonl
          else json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
