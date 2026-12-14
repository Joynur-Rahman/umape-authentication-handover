import csv
import json
import statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

RUNS_DIR = ROOT / "ns3_integration/results/primitive_runs_corrected"
OUTPUT = ROOT / "ns3_integration/results"

all_runs = {}

for run in range(1, 6):
    path = (
        RUNS_DIR / f"run_{run}" /
        "crypto_primitive_benchmark.json"
    )

    if not path.exists():
        raise FileNotFoundError(path)

    data = json.loads(path.read_text())

    assert data["iterations"] == 1000
    assert data["warmup_iterations"] == 50

    for result in data["results"]:
        all_runs.setdefault(result["operation"], []).append({
            "run": run,
            "mean_ms": result["mean_ms"],
            "median_ms": result["median_ms"],
            "std_dev_ms": result["std_dev_ms"],
            "min_ms": result["min_ms"],
            "max_ms": result["max_ms"],
        })

if len(all_runs) != 4:
    raise RuntimeError("Expected four benchmark operations.")

summary = []

for operation, runs in all_runs.items():
    means = [r["mean_ms"] for r in runs]
    medians = [r["median_ms"] for r in runs]

    summary.append({
        "operation": operation,
        "number_of_runs": len(runs),
        "iterations_per_run": 1000,
        "average_mean_ms": statistics.mean(means),
        "std_dev_across_runs_ms": statistics.stdev(means),
        "average_median_ms": statistics.mean(medians),
        "minimum_run_mean_ms": min(means),
        "maximum_run_mean_ms": max(means),
    })

    assert len(runs) == 5

csv_path = OUTPUT / "primitive_benchmark_summary_corrected.csv"
json_path = OUTPUT / "primitive_benchmark_summary_corrected.json"

with csv_path.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=summary[0].keys())
    writer.writeheader()
    writer.writerows(summary)

json_path.write_text(json.dumps({
    "benchmark": "Corrected UMAPE ECC primitive benchmark",
    "iterations_per_run": 1000,
    "warmup_iterations": 50,
    "number_of_runs": 5,
    "results": summary,
    "individual_runs": all_runs,
}, indent=4))

print("\n========== CORRECTED ECC BENCHMARK ==========")

for row in summary:
    print(f"\n{row['operation']}")
    print(f"  Average mean: {row['average_mean_ms']:.6f} ms")
    print(f"  Across-run SD: {row['std_dev_across_runs_ms']:.6f} ms")
    print(f"  Average median: {row['average_median_ms']:.6f} ms")
    print(f"  Min run mean: {row['minimum_run_mean_ms']:.6f} ms")
    print(f"  Max run mean: {row['maximum_run_mean_ms']:.6f} ms")

print("\nCSV:", csv_path)
print("JSON:", json_path)
