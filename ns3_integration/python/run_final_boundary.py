import csv
import re
import sys
import subprocess
from pathlib import Path

PROJECT = Path.home() / "umape_implementation"
NS3 = Path.home() / "ns-3"
WORKER = PROJECT / "ns3_integration/python/umape_ns3_worker.py"
OUTPUT = PROJECT / "ns3_integration/results/distance_experiments"

sys.path.insert(0, str(PROJECT / "ns3_integration/python"))
from run_distance_experiments import wait_for_worker

OUTPUT.mkdir(parents=True, exist_ok=True)

DISTANCES = (68, 69, 70)
RUNS = (101, 102, 103, 104, 105)

def extract(pattern, text, default="N/A"):
    match = re.search(pattern, text)
    return match.group(1) if match else default

def run_experiment(distance, rng_run):
    prefix = f"final_boundary_{distance}m_run{rng_run}"

    result_file = OUTPUT / f"{prefix}.csv"
    log_file = OUTPUT / f"{prefix}.log"
    worker_log = OUTPUT / f"{prefix}_worker.log"

    print(f"\n{'=' * 60}")
    print(f"Distance: {distance} m | RngRun: {rng_run}")
    print("=" * 60)

    with open(worker_log, "w") as worker_output:
        worker = subprocess.Popen(
            ["python", str(WORKER)],
            cwd=PROJECT,
            stdout=worker_output,
            stderr=subprocess.STDOUT,
        )

        try:
            wait_for_worker(worker)

            command = (
                f"scratch/umape-network-coupled "
                f"--distance={distance} "
                f"--resultFile={result_file} "
                f"--RngRun={rng_run}"
            )

            run = subprocess.run(
                ["./ns3", "run", command],
                cwd=NS3,
                capture_output=True,
                text=True,
                timeout=120,
            )

            output = run.stdout + "\n" + run.stderr
            log_file.write_text(output)

            rssis = [
                float(x) for x in re.findall(
                    r"RSSI=(-?\d+(?:\.\d+)?) dBm", output
                )
            ]

            result = {
                "distance_m": distance,
                "rng_run": rng_run,
                "exit_code": run.returncode,
                "messages_tx": extract(
                    r"Messages transmitted:\s*(\d+)", output
                ),
                "messages_rx": extract(
                    r"Messages received:\s*(\d+)", output
                ),
                "pdr_percent": extract(
                    r"PDR:\s*([\d.]+)%", output
                ),
                "authentication": extract(
                    r"Authentication status:\s*(\w+)", output
                ),
                "key_agreement": extract(
                    r"Session key agreement:\s*(\w+)", output
                ),
                "auth_latency_ms": extract(
                    r"End-to-end authentication latency:\s*([\d.]+)",
                    output,
                ),
                "phy_drops": output.count("[PHY RX DROP]"),
                "preamble_failures": output.count(
                    "PREAMBLE_DETECT_FAILURE"
                ),
                "min_observed_rssi_dbm": (
                    min(rssis) if rssis else "N/A"
                ),
                "socket_errno": extract(
                    r"Socket errno:\s*(\d+)", output
                ),
                "log_file": str(log_file),
            }

            for key, value in result.items():
                print(f"{key}: {value}")

            return result

        except Exception as error:
            print("Experiment exception:", repr(error))
            return {
                "distance_m": distance,
                "rng_run": rng_run,
                "error": repr(error),
            }

        finally:
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()

results = []

for distance in DISTANCES:
    for rng_run in RUNS:
        results.append(run_experiment(distance, rng_run))

summary = OUTPUT / "final_boundary_summary.csv"

with summary.open("w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=list(results[0].keys())
    )
    writer.writeheader()
    writer.writerows(results)

print("\n========== FINAL BOUNDARY SUMMARY ==========")
for distance in DISTANCES:
    group = [
        r for r in results
        if r["distance_m"] == distance
    ]
    successes = sum(
        r.get("authentication") == "SUCCESS"
        and r.get("key_agreement") == "YES"
        for r in group
    )
    print(
        f"{distance} m: {successes}/{len(group)} "
        "successful authentication runs"
    )

print("\nSaved:", summary)
