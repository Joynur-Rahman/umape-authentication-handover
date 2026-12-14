import os
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

SCRIPT = (
    ROOT / "ns3_integration/python/"
    "crypto_primitive_benchmark_corrected.py"
)

OUTPUT = ROOT / "ns3_integration/results/primitive_runs_corrected"

OUTPUT.mkdir(parents=True, exist_ok=True)

print("Corrected ECC primitive benchmark")
print("Iterations per operation: 1000")
print("Warm-up iterations: 50")
print("Independent runs: 5")

for run in range(1, 6):

    run_dir = OUTPUT / f"run_{run}"

    if run_dir.exists() and any(run_dir.iterdir()):
        raise RuntimeError(
            f"{run_dir} already contains data. "
            "Refusing to overwrite existing results."
        )

    run_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["UMAPE_BENCHMARK_RESULTS_DIR"] = str(run_dir)

    print(f"\n========== BENCHMARK RUN {run}/5 ==========")

    subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=ROOT,
        env=env,
        check=True,
    )

print("\nAll five benchmark runs completed.")
print("Results:", OUTPUT)
