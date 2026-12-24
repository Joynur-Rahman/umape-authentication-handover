import sys
import csv
import json
import math
import statistics
import platform
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ns3_integration" / "python"))

from umape_reauthentication import create_environment, authenticate
from umape_corrected import ProtocolOrchestrator

RUNS = 100

OUTPUT = ROOT / "ns3_integration" / "results"
OUTPUT.mkdir(parents=True, exist_ok=True)


def percentile(values, p):
    ordered = sorted(values)
    index = max(0, math.ceil(p * len(ordered)) - 1)
    return ordered[index]


def summarize(values):
    return {
        "mean_ms": statistics.mean(values),
        "median_ms": statistics.median(values),
        "std_dev_ms": statistics.stdev(values),
        "min_ms": min(values),
        "max_ms": max(values),
        "p95_ms": percentile(values, 0.95),
    }


def get_commit():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            text=True
        ).strip()
    except Exception:
        return "unknown"


def main():
    records = []

    initial_times = []
    reauth_times = []

    print(f"Starting {RUNS} independent UMAPE handover experiments")

    for run_id in range(1, RUNS + 1):

        # Fresh TA, RSUs, UAVs and vehicle for every independent run.
        # Setup and registration occur outside the authentication timers.
        vehicle, uavs, rsus = create_environment()
        orchestrator = ProtocolOrchestrator()

        initial = authenticate(
            vehicle,
            uavs["uav_001"],
            rsus["rsu_001"],
            "rsu_001",
            orchestrator
        )

        sk1 = initial["session_key"]

        handover = authenticate(
            vehicle,
            uavs["uav_002"],
            rsus["rsu_002"],
            "rsu_002",
            orchestrator
        )

        sk2 = handover["session_key"]

        if sk1 == sk2:
            raise RuntimeError(
                f"Run {run_id}: session key was reused"
            )

        if initial["total_bytes"] != 455:
            raise RuntimeError(
                f"Run {run_id}: unexpected initial message size"
            )

        if handover["total_bytes"] != 455:
            raise RuntimeError(
                f"Run {run_id}: unexpected handover message size"
            )

        initial_times.append(initial["total_ms"])
        reauth_times.append(handover["total_ms"])

        row = {
            "run_id": run_id,
            "initial_auth_ms": initial["total_ms"],
            "reauthentication_ms": handover["total_ms"],
            "initial_bytes": initial["total_bytes"],
            "reauthentication_bytes": handover["total_bytes"],
            "session_keys_different": True,
        }

        for name, value in initial["timings"].items():
            row[f"initial_{name}_ms"] = value

        for name, value in handover["timings"].items():
            row[f"reauth_{name}_ms"] = value

        records.append(row)

        if run_id % 10 == 0:
            print(
                f"Completed {run_id}/{RUNS} | "
                f"Re-authentication: {handover['total_ms']:.4f} ms"
            )

    # Statistics
    initial_summary = summarize(initial_times)
    reauth_summary = summarize(reauth_times)

    improvement = (
        (initial_summary["mean_ms"] - reauth_summary["mean_ms"])
        / initial_summary["mean_ms"]
    ) * 100

    summary = {
        "experiment": "UMAPE full UAV-to-UAV re-authentication",
        "runs": RUNS,
        "python_version": platform.python_version(),
        "git_commit": get_commit(),
        "timing_definition": (
            "Local Python protocol execution from M1 generation "
            "through successful M4 verification. Excludes network "
            "transmission, setup and registration."
        ),
        "initial_authentication": initial_summary,
        "full_reauthentication": reauth_summary,
        "relative_time_reduction_percent": improvement,
        "initial_communication_bytes": 455,
        "reauthentication_communication_bytes": 455,
        "successful_runs": len(records),
        "session_key_freshness_checks_passed": len(records),
    }

    csv_path = OUTPUT / "umape_reauthentication_100runs.csv"
    json_path = OUTPUT / "umape_reauthentication_summary.json"

    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(records[0].keys())
        )
        writer.writeheader()
        writer.writerows(records)

    with open(json_path, "w") as f:
        json.dump(summary, f, indent=4)

    print("\n========== FINAL RESULTS ==========")

    for label, result in [
        ("Initial UMAPE", initial_summary),
        ("Full re-authentication", reauth_summary),
    ]:
        print(f"\n{label}")

        for metric, value in result.items():
            print(f"{metric}: {value:.5f}")

    print(f"\nRelative time reduction: {improvement:.3f}%")
    print(f"Successful experiments: {len(records)}/{RUNS}")
    print(f"CSV: {csv_path}")
    print(f"JSON: {json_path}")


if __name__ == "__main__":
    main()
