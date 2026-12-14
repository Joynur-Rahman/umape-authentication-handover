import sys
import subprocess
from pathlib import Path

PROJECT = Path.home() / "umape_implementation"
NS3 = Path.home() / "ns-3"
SOURCE = NS3 / "scratch/umape-network-coupled.cc"
WORKER = PROJECT / "ns3_integration/python/umape_ns3_worker.py"
OUTPUT = PROJECT / "ns3_integration/results/distance_experiments"

sys.path.insert(0, str(PROJECT / "ns3_integration/python"))
from run_distance_experiments import wait_for_worker

source = SOURCE.read_text()

assert '"MinimumRssi", DoubleValue(-86.0)' in source, \
    "Baseline must be -86 dBm before this experiment."

assert '"MinimumRssi", DoubleValue(-87.0)' not in source, \
    "Unexpected experimental threshold in source."

result_file = OUTPUT / "rssi86_70m_run106.csv"
log_file = OUTPUT / "rssi86_70m_run106.log"
worker_log = OUTPUT / "rssi86_worker_run106.log"

worker = None

try:
    with open(worker_log, "w") as output:
        worker = subprocess.Popen(
            ["python", str(WORKER)],
            cwd=PROJECT,
            stdout=output,
            stderr=subprocess.STDOUT,
        )

        wait_for_worker(worker)

        command = (
            "scratch/umape-network-coupled "
            f"--distance=70 --resultFile={result_file} "
            "--RngRun=106"
        )

        run = subprocess.run(
            ["./ns3", "run", command],
            cwd=NS3,
            capture_output=True,
            text=True,
            timeout=120,
        )

        combined = run.stdout + "\n" + run.stderr
        log_file.write_text(combined)

        print("MinimumRssi: -86 dBm")
        print("RngRun: 106")
        print("Exit code:", run.returncode)
        print("\nSimulation output:")
        print(combined[-5000:])
        print("\nLog:", log_file)

finally:
    if worker is not None:
        worker.terminate()
        try:
            worker.wait(timeout=5)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()
