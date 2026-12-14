import re
import sys
import subprocess
from pathlib import Path
from datetime import datetime

PROJECT = Path.home() / "umape_implementation"
NS3 = Path.home() / "ns-3"
WORKER = PROJECT / "ns3_integration/python/umape_ns3_worker.py"
OUTPUT = PROJECT / "ns3_integration/results/distance_experiments"

sys.path.insert(0, str(PROJECT / "ns3_integration/python"))
from run_distance_experiments import wait_for_worker

OUTPUT.mkdir(parents=True, exist_ok=True)
RUN_ID = datetime.now().strftime("%Y%m%d_%H%M%S")

def extract(pattern, text, default="N/A"):
    match = re.search(pattern, text)
    return match.group(1) if match else default

def run_probe(distance):
    print(f"\n{'=' * 60}")
    print(f"BOUNDARY TEST: {distance} m")
    print("=" * 60)

    result_file = OUTPUT / f"boundary_{distance}m_{RUN_ID}.csv"
    log_file = OUTPUT / f"boundary_{distance}m_{RUN_ID}.log"
    worker_log = OUTPUT / f"boundary_worker_{distance}m_{RUN_ID}.log"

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
                f"--resultFile={result_file}"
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

            result = {
                "distance_m": distance,
                "exit_code": run.returncode,
                "messages_tx": extract(
                    r"Messages transmitted:\s*(\d+)", output
                ),
                "messages_rx": extract(
                    r"Messages received:\s*(\d+)", output
                ),
                "pdr": extract(r"PDR:\s*([\d.]+)%", output),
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
                "socket_error": extract(
                    r"Socket errno:\s*(\d+)", output
                ),
                "log": str(log_file),
            }

            for key, value in result.items():
                print(f"{key}: {value}")

            return result

        except Exception as error:
            print("Experiment error:", repr(error))
            return {
                "distance_m": distance,
                "error": repr(error),
                "log": str(log_file),
            }

        finally:
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()

results = []

for distance in (55, 65, 68):
    results.append(run_probe(distance))

print("\n========== BOUNDARY PROBE SUMMARY ==========")
for row in results:
    print(row)

import json
summary_file = OUTPUT / f"boundary_probe_summary_{RUN_ID}.json"
summary_file.write_text(json.dumps(results, indent=2))
print("\nSummary saved:", summary_file)
