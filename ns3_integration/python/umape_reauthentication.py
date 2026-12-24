import sys
import time
import logging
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

logging.getLogger().setLevel(logging.WARNING)
logging.getLogger("umape_corrected").setLevel(logging.WARNING)


def create_environment():
    """Register one vehicle, two UAVs and two associated RSUs."""

    ta = TrustedAuthority()
    ta.setup_phase()

    vehicle_id = "vehicle_001"

    uav_ids = ["uav_001", "uav_002"]
    rsu_ids = ["rsu_001", "rsu_002"]

    for rsu_id in rsu_ids:
        ta.register_rsu(rsu_id)

    for uav_id, rsu_id in zip(uav_ids, rsu_ids):
        ta.register_uav(uav_id, rsu_id)

    # Register the vehicle only once.
    vehicle_reg = ta.register_vehicle(vehicle_id, "password")
    vehicle = Vehicle(vehicle_id, "password", vehicle_reg)

    uavs = {}
    rsus = {}

    for uav_id, rsu_id in zip(uav_ids, rsu_ids):

        registration = ta.registered_uavs[uav_id]
        uav = UAV(uav_id, registration)

        # TA distributes the same vehicle's A3 credential to both UAVs.
        assert ta.distribute_vehicle_credential_to_uav(
            uav_id, vehicle_id
        )

        uav._distributed_vehicle_credentials = (
            registration["_distributed_vehicle_credentials"]
        )

        uav_registration_data = ta.registered_rsus[rsu_id]

        rsu = RSU(
            rsu_id,
            {"A1": uav_registration_data["A1"]},
            registered_uavs={}
        )

        # Each RSU receives its associated UAV's independently
        # generated registration value b.
        rsu.set_shared_b(uav_registration_data["b"])

        rsu.register_uav(
            registration["UID_k"],
            registration["A2"]
        )

        uavs[uav_id] = uav
        rsus[rsu_id] = rsu

    return vehicle, uavs, rsus


def authenticate(vehicle, uav, rsu, rsu_id, orchestrator):
    """Execute the complete original UMAPE M1-M4 protocol."""

    timings = {}

    def measure(name, operation):
        start = time.perf_counter_ns()
        result = operation()
        timings[name] = (time.perf_counter_ns() - start) / 1e6
        return result

    total_start = time.perf_counter_ns()

    # M1: Vehicle -> UAV
    m1 = measure(
        "vehicle_generate_m1",
        lambda: vehicle.initiate_authentication(uav.uav_id)
    )

    assert measure(
        "uav_verify_vehicle",
        lambda: uav.verify_vehicle(m1, vehicle.vehicle_id)
    ), "UAV rejected vehicle authentication"

    # M2: UAV -> RSU
    m2 = measure(
        "uav_generate_m2",
        lambda: uav.forward_to_rsu(m1, rsu_id)
    )

    assert measure(
        "rsu_verify_uav",
        lambda: rsu.verify_uav(m2)
    ), "RSU rejected UAV authentication"

    # M3: RSU -> UAV
    m3 = measure(
        "rsu_generate_m3",
        lambda: rsu.forward_to_uav(m2)
    )

    # M4: UAV -> Vehicle
    m4, m4_state = measure(
        "uav_generate_m4",
        lambda: orchestrator._uav_step4(
            uav,
            m3,
            rsu.UID_k,
            m2
        )
    )

    assert m4 is not None, "UAV failed to generate M4"

    success, vehicle_key = measure(
        "vehicle_verify_m4",
        lambda: orchestrator._vehicle_step5(vehicle, m4)
    )

    assert success, "Vehicle rejected M4"
    assert vehicle_key == m4_state["session_key"], (
        "Session-key agreement failed"
    )

    total_ms = (time.perf_counter_ns() - total_start) / 1e6

    messages = {
        "M1": m1,
        "M2": m2,
        "M3": m3,
        "M4": m4,
    }

    sizes = {
        name: len(UMAPECompactSerializer.pack(name, message))
        for name, message in messages.items()
    }

    return {
        "session_key": vehicle_key,
        "timings": timings,
        "total_ms": total_ms,
        "message_sizes": sizes,
        "total_bytes": sum(sizes.values()),
    }


def main():

    vehicle, uavs, rsus = create_environment()
    orchestrator = ProtocolOrchestrator()

    print("\n========== INITIAL AUTHENTICATION ==========")

    first = authenticate(
        vehicle,
        uavs["uav_001"],
        rsus["rsu_001"],
        "rsu_001",
        orchestrator
    )

    print("UAV-1 authentication: SUCCESS")
    print(f"Session key established: {first['session_key'].hex()[:24]}...")
    print(f"Authentication computation time: {first['total_ms']:.4f} ms")
    print(f"Communication: {first['total_bytes']} bytes")

    # Preserve SK1 before Vehicle state is refreshed for UAV-2.
    sk1 = first["session_key"]

    print("\n========== UAV-1 TO UAV-2 RE-AUTHENTICATION ==========")

    second = authenticate(
        vehicle,
        uavs["uav_002"],
        rsus["rsu_002"],
        "rsu_002",
        orchestrator
    )

    sk2 = second["session_key"]

    print("UAV-2 re-authentication: SUCCESS")
    print(f"New session key established: {sk2.hex()[:24]}...")
    print(f"Re-authentication computation time: {second['total_ms']:.4f} ms")
    print(f"Communication: {second['total_bytes']} bytes")

    print("\n========== VALIDATION ==========")
    print(f"SK1 == SK2: {sk1 == sk2}")
    print(f"Fresh independent session key: {sk1 != sk2}")
    print(f"Session key agreement: PASS")

    print("\n========== MESSAGE SIZES ==========")

    for name, size in second["message_sizes"].items():
        print(f"{name}: {size} bytes")

    print(f"Total: {second['total_bytes']} bytes")

    print("\n========== STEP TIMINGS: RE-AUTHENTICATION ==========")

    for name, timing in second["timings"].items():
        print(f"{name}: {timing:.4f} ms")

    print(f"Total protocol execution: {second['total_ms']:.4f} ms")

    print("\nExperiment completed successfully.")


if __name__ == "__main__":
    main()
