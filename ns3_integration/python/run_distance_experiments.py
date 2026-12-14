import csv
import re
import socket
import subprocess
import time
from pathlib import Path

PROJECT = Path.home() / "umape_implementation"
NS3 = Path.home() / "ns-3"

WORKER = PROJECT / "ns3_integration/python/umape_ns3_worker.py"
OUTPUT = PROJECT / "ns3_integration/results/distance_experiments"

HOST = "127.0.0.1"
PORT = 8765

DISTANCES = [10, 20, 30, 40, 50, 60, 70]


def port_is_open():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((HOST, PORT)) == 0


def wait_for_worker(process, timeout=15):
    start = time.time()

    while time.time() - start < timeout:
        if process.poll() is not None:
            raise RuntimeError("Python worker exited unexpectedly.")

        if port_is_open():
            return

        time.sleep(0.2)

    raise TimeoutError("Python worker did not start listening.")


def extract(pattern, output, default=""):
    matches = re.findall(pattern, output, re.MULTILINE)
    return matches[-1] if matches else default


def run_experiment(distance):
    print(f"\n{'=' * 55}")
    print(f"Starting experiment: {distance} metres")
    print(f"{'=' * 55}")

    if port_is_open():
        raise RuntimeError(
            "Port 8765 is already occupied. Stop the existing worker first."
        )

    result_file = OUTPUT / f"distance_{distance}m.csv"
    log_file = OUTPUT / f"distance_{distance}m.log"
    worker_log = OUTPUT / f"worker_{distance}m.log"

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

            if run.returncode != 0:
                print(f"NS-3 returned exit code {run.returncode}.")
                print(f"Inspect: {log_file}")

            print(output[-2500:])

            return {
                "distance_m": distance,
                "messages_tx": extract(
                    r"Messages transmitted:\s*(\d+)", output
                ),
                "messages_rx": extract(
                    r"Messages received:\s*(\d+)", output
                ),
                "pdr_percent": extract(
                    r"PDR:\s*([\d.]+)%", output
                ),
                "avg_network_delay_ms": extract(
                    r"Average network delay:\s*([\d.]+)\s*ms",
                    output,
                ),
                "authentication_status": extract(
                    r"Authentication status:\s*(\w+)", output,
                    "NO_RESULT",
                ),
                "authentication_success": extract(
                    r"Authentication success:\s*(\w+)", output
                ),
                "session_key_agreement": extract(
                    r"Session key agreement:\s*(\w+)", output
                ),
                "throughput_mbps": extract(
                    r"Application payload throughput:\s*([\d.]+)",
                    output,
                ),
                "crypto_processing_ms": extract(
                    r"Total cryptographic processing:\s*([\d.]+)\s*ms",
                    output,
                ),
                "worker_round_trip_ms": extract(
                    r"Total TCP worker round-trip:\s*([\d.]+)\s*ms",
                    output,
                ),
                "auth_latency_ms": extract(
                    r"End-to-end authentication latency:\s*([\d.]+)\s*ms",
                    output,
                ),
                "ns3_exit_code": run.returncode,
                "result_csv": str(result_file),
                "log_file": str(log_file),
            }

        except Exception as error:
            print(f"Experiment failed: {error}")
            raise

        finally:
            worker.terminate()

            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)

    summary_file = OUTPUT / "distance_experiment_summary.csv"
    results = []

    for distance in DISTANCES:
        results.append(run_experiment(distance))

    if results:
        with open(summary_file, "w", newline="") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=results[0].keys(),
            )
            writer.writeheader()
            writer.writerows(results)

    print("\nAll experiments completed.")
    print(f"Summary: {summary_file}")


if __name__ == "__main__":
    main()
