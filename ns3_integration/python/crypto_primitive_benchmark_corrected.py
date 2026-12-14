import os
import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

import csv
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version, PackageNotFoundError

from src.crypto_ecc import UMAPEECCCrypto
from src.crypto_hash import UMAPEHash


# Benchmark configuration
ITERATIONS = 1000
WARMUP = 50

RESULTS_DIR = os.environ.get(
    "UMAPE_BENCHMARK_RESULTS_DIR",
    "ns3_integration/results"
)
CSV_PATH = os.path.join(RESULTS_DIR, "crypto_primitive_benchmark.csv")
JSON_PATH = os.path.join(RESULTS_DIR, "crypto_primitive_benchmark.json")


def package_version(name):
    try:
        return version(name)
    except PackageNotFoundError:
        return "not found"


def benchmark(name, operation):
    # Warm-up
    for _ in range(WARMUP):
        operation()

    # Individual operation timings
    samples = []

    for _ in range(ITERATIONS):
        start = time.perf_counter_ns()
        operation()
        end = time.perf_counter_ns()
        samples.append((end - start) / 1_000_000)

    return {
        "operation": name,
        "iterations": ITERATIONS,
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "std_dev_ms": statistics.stdev(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)

    ecc = UMAPEECCCrypto()
    hasher = UMAPEHash()

    print("Preparing benchmark inputs...")

    # Generate valid P-256 scalars and points
    k1 = ecc.generate_scalar()
    k2 = ecc.generate_scalar()
    k3 = ecc.generate_scalar()

    G1 = ecc.scalar_mult_base_point(k1)
    G2 = ecc.scalar_mult_base_point(k2)

    # Independent point for arbitrary-point multiplication
    P = ecc.scalar_mult_base_point(k3)

    # Representative UMAPE hash inputs
    hash_input_1 = b"\x01" * 32
    hash_input_2 = b"\x02" * 32
    hash_timestamp = b"\x03" * 8

    # Correctness checks before benchmarking
    assert ecc.scalar_mult_base_point(k1).public_key is not None

    arbitrary_result = ecc.scalar_mult_point(k2, P)
    assert arbitrary_result.public_key is not None

    addition_result = ecc.point_add(G1, G2)
    assert addition_result.public_key is not None

    hash_result = hasher.hash(
        hash_input_1,
        hash_input_2,
        hash_timestamp
    )
    assert len(hash_result) == 32

    print("Correctness checks passed.")
    print(f"\nRunning {ITERATIONS} iterations per operation...")
    print(f"Warm-up: {WARMUP} iterations per operation\n")

    operations = [
        (
            "Base-point scalar multiplication (kG)",
            lambda: ecc.scalar_mult_base_point(k1)
        ),
        (
            "Arbitrary-point scalar multiplication (kP)",
            lambda: ecc.scalar_mult_point(k2, P)
        ),
        (
            "ECC point addition (P + Q)",
            lambda: ecc.point_add(G1, G2)
        ),
        (
            "SHA-256 hashing (UMAPE hash method)",
            lambda: hasher.hash(
                hash_input_1,
                hash_input_2,
                hash_timestamp
            )
        ),
    ]

    results = []

    for name, operation in operations:
        result = benchmark(name, operation)
        results.append(result)

        print(f"{name}")
        print(f"  Mean:   {result['mean_ms']:.6f} ms")
        print(f"  Median: {result['median_ms']:.6f} ms")
        print(f"  Std:    {result['std_dev_ms']:.6f} ms")
        print(f"  Min:    {result['min_ms']:.6f} ms")
        print(f"  Max:    {result['max_ms']:.6f} ms\n")

    metadata = {
        "benchmark": "UMAPE cryptographic primitive benchmark",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "curve": "NIST P-256 / secp256r1",
        "hash_algorithm": "SHA-256",
        "iterations": ITERATIONS,
        "warmup_iterations": WARMUP,
        "python_version": sys.version,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cryptography_version": package_version("cryptography"),
        "fastecdsa_version": package_version("fastecdsa"),
        "notes": [
            "Measures complete project methods, not isolated library internals.",
            "Arbitrary-point multiplication includes fastecdsa-to-ECCPoint conversion.",
            "Point addition includes coordinate extraction and result validation.",
            "Hash timing includes input concatenation and SHA-256 computation.",
            "Timings are wall-clock measurements using perf_counter_ns."
        ],
        "results": results,
    }

    with open(JSON_PATH, "w") as f:
        json.dump(metadata, f, indent=4)

    with open(CSV_PATH, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "operation",
                "iterations",
                "mean_ms",
                "median_ms",
                "std_dev_ms",
                "min_ms",
                "max_ms",
            ]
        )
        writer.writeheader()
        writer.writerows(results)

    print("Benchmark completed.")
    print(f"CSV:  {CSV_PATH}")
    print(f"JSON: {JSON_PATH}")


if __name__ == "__main__":
    main()
