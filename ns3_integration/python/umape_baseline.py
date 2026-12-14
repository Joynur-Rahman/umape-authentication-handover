import sys
import csv
import time
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from umape_corrected import (
    TrustedAuthority,
    Vehicle,
    UAV,
    RSU,
    ProtocolOrchestrator,
)

from umape_compact_serialization import UMAPECompactSerializer

OUTPUT = ROOT / "ns3_integration" / "results"
OUTPUT.mkdir(parents=True, exist_ok=True)


def run_experiment(experiment_id):

    ta = TrustedAuthority()
    ta.setup_phase()

    rsu_id = "rsu_001"
    uav_id = "uav_001"
    vehicle_id = "vehicle_001"

    ta.register_rsu(rsu_id)
    ta.register_uav(uav_id, rsu_id)

    vehicle_reg = ta.register_vehicle(vehicle_id, "password")

    vehicle = Vehicle(vehicle_id, "password", vehicle_reg)
    uav = UAV(uav_id, ta.registered_uavs[uav_id])

    rsu = RSU(
        rsu_id,
        ta.registered_rsus[rsu_id],
        registered_uavs={}
    )

    rsu.set_shared_b(ta.registered_uavs[uav_id]["b"])

    rsu.register_uav(
        ta.registered_uavs[uav_id]["UID_k"],
        ta.registered_uavs[uav_id]["A2"]
    )

    assert ta.distribute_vehicle_credential_to_uav(
        uav_id, vehicle_id
    )

    uav._distributed_vehicle_credentials = (
        ta.registered_uavs[uav_id][
            "_distributed_vehicle_credentials"
        ]
    )

    orchestrator = ProtocolOrchestrator()

    timings = {}

    def measure(name, function):
        start = time.perf_counter()
        result = function()
        timings[name] = (time.perf_counter() - start) * 1000
        return result

    m1 = measure(
        "vehicle_generate_m1",
        lambda: vehicle.initiate_authentication(uav_id)
    )

    assert measure(
        "uav_verify_vehicle",
        lambda: uav.verify_vehicle(m1, vehicle_id)
    )

    m2 = measure(
        "uav_generate_m2",
        lambda: uav.forward_to_rsu(m1, rsu_id)
    )

    assert measure(
        "rsu_verify_uav",
        lambda: rsu.verify_uav(m2)
    )

    m3 = measure(
        "rsu_generate_m3",
        lambda: rsu.forward_to_uav(m2)
    )

    m4, m4_state = measure(
        "uav_generate_m4",
        lambda: orchestrator._uav_step4(
            uav, m3, rsu.UID_k, m2
        )
    )

    assert m4 is not None

    success, vehicle_key = measure(
        "vehicle_verify_m4",
        lambda: orchestrator._vehicle_step5(vehicle, m4)
    )

    assert success
    assert m4_state["session_key"] == vehicle_key

    protocol_messages = {
        "M1": m1,
        "M2": m2,
        "M3": m3,
        "M4": m4,
    }

    # Measure the exact serialized application payload, including T1-T4.
    message_sizes = {
        name: len(UMAPECompactSerializer.pack(name, message))
        for name, message in protocol_messages.items()
    }

    result = {
        "experiment_id": experiment_id,
        "success": True,
        "session_key_match": True,
        "timings_ms": timings,
        "message_sizes_bytes": message_sizes,
        "total_crypto_computation_ms": sum(timings.values()),
    }

    return result


def main():

    results = []

    for i in range(1, 101):
        result = run_experiment(i)
        results.append(result)

        print(
            f"Experiment {i}: "
            f"Success={result['success']}, "
            f"Crypto={result['total_crypto_computation_ms']:.3f} ms"
        )

    csv_file = OUTPUT / "umape_baseline_compact_sizes.csv"

    with open(csv_file, "w", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=[
                "experiment_id",
                "success",
                "session_key_match",
                "total_crypto_computation_ms",
                "M1_bytes",
                "M2_bytes",
                "M3_bytes",
                "M4_bytes",
            ]
        )

        writer.writeheader()

        for r in results:

            writer.writerow({
                "experiment_id": r["experiment_id"],
                "success": r["success"],
                "session_key_match": r["session_key_match"],
                "total_crypto_computation_ms":
                    r["total_crypto_computation_ms"],
                "M1_bytes": r["message_sizes_bytes"]["M1"],
                "M2_bytes": r["message_sizes_bytes"]["M2"],
                "M3_bytes": r["message_sizes_bytes"]["M3"],
                "M4_bytes": r["message_sizes_bytes"]["M4"],
            })

    with open(OUTPUT / "umape_baseline_compact_sizes.json", "w") as f:
        json.dump(results, f, indent=4)

    print("\nBaseline experiments completed.")
    print("CSV:", csv_file)


if __name__ == "__main__":
    main()
