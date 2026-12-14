import sys
import csv
import re
import shutil
import subprocess
from pathlib import Path
from datetime import datetime

PROJECT = Path.home() / "umape_implementation"
NS3 = Path.home() / "ns-3"

SOURCE = NS3 / "scratch/umape-network-coupled.cc"
WORKER_SCRIPT = PROJECT / "ns3_integration/python/umape_ns3_worker.py"
OUTPUT = PROJECT / "ns3_integration/results/distance_experiments"

sys.path.insert(0, str(PROJECT / "ns3_integration/python"))
from run_distance_experiments import wait_for_worker

OUTPUT.mkdir(parents=True, exist_ok=True)

RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")
RUNS = (101, 102, 103, 104, 105)

OLD = '"MinimumRssi", DoubleValue(-86.0)'
NEW = '"MinimumRssi", DoubleValue(-87.0)'

original = SOURCE.read_text()

if original.count(OLD) != 1:
    raise RuntimeError("Expected exactly one baseline -86 dBm setting.")

backup = SOURCE.with_name(
    f"umape-network-coupled-rssi-backup-{RUN_ID}.cc"
)
shutil.copy2(SOURCE, backup)

results = []
worker = None

try:
    # Change only MinimumRssi.
    SOURCE.write_text(original.replace(OLD, NEW))

    print("Testing 70 m with MinimumRssi = -87 dBm")
    print("Backup:", backup)

    # Compile the experimental configuration once.
    build = subprocess.run(
        ["./ns3", "build"],
        cwd=NS3,
        capture_output=True,
        text=True,
        timeout=180,
    )

    if build.returncode != 0:
        raise RuntimeError(
            "Experimental build failed:\n" + build.stderr[-3000:]
        )

    for rng_run in RUNS:
        prefix = f"rssi87_70m_run{rng_run}_{RUN_ID}"

        result_file = OUTPUT / f"{prefix}.csv"
        log_file = OUTPUT / f"{prefix}.log"
        worker_log = OUTPUT / f"{prefix}_worker.log"

        print(f"\n========== RngRun {rng_run} ==========")

        with open(worker_log, "w") as worker_output:
            worker = subprocess.Popen(
                ["python", str(WORKER_SCRIPT)],
                cwd=PROJECT,
                stdout=worker_output,
                stderr=subprocess.STDOUT,
            )

            try:
                wait_for_worker(worker)

                command = (
                    "scratch/umape-network-coupled "
                    "--distance=70 "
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

                def extract(pattern, default="N/A"):
                    match = re.search(pattern, output)
                    return match.group(1) if match else default

                row = {
                    "distance_m": 70,
                    "minimum_rssi_dbm": -87,
                    "rng_run": rng_run,
                    "exit_code": run.returncode,
                    "messages_tx": extract(
                        r"Messages transmitted:\s*(\d+)"
                    ),
                    "messages_rx": extract(
                        r"Messages received:\s*(\d+)"
                    ),
                    "pdr_percent": extract(
                        r"PDR:\s*([\d.]+)%"
                    ),
                    "authentication": extract(
                        r"Authentication status:\s*(\w+)"
                    ),
                    "key_agreement": extract(
                        r"Session key agreement:\s*(\w+)"
                    ),
                    "auth_latency_ms": extract(
                        r"End-to-end authentication latency:\s*([\d.]+)"
                    ),
                    "phy_drops": output.count("[PHY RX DROP]"),
                    "preamble_failures": output.count(
                        "PREAMBLE_DETECT_FAILURE"
                    ),
                    "socket_errno": extract(
                        r"Socket errno:\s*(\d+)"
                    ),
                    "log_file": str(log_file),
                }

                results.append(row)

                for key, value in row.items():
                    print(f"{key}: {value}")

            finally:
                worker.terminate()
                try:
                    worker.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    worker.kill()
                    worker.wait()

                worker = None

finally:
    if worker is not None:
        worker.terminate()
        worker.wait()

    SOURCE.write_text(original)
    print("\nOriginal -86 dBm source restored.")

    restore_build = subprocess.run(
        ["./ns3", "build"],
        cwd=NS3,
        capture_output=True,
        text=True,
        timeout=180,
    )

    print("Restoration build exit code:", restore_build.returncode)

    if restore_build.returncode != 0:
        print(restore_build.stderr[-3000:])

# Save results.
summary = OUTPUT / f"rssi87_70m_replicates_{RUN_ID}.csv"

if results:
    with summary.open("w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(results[0].keys())
        )
        writer.writeheader()
        writer.writerows(results)

    successes = sum(
        r["authentication"] == "SUCCESS"
        and r["key_agreement"] == "YES"
        for r in results
    )

    print("\n========== REPLICATION SUMMARY ==========")
    print(f"Successful authentication: {successes}/{len(results)}")
    print("Summary:", summary)
