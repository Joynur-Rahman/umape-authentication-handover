import sys
import json
import time
import base64
import logging
import socketserver
import threading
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


HOST = "127.0.0.1"
PORT = 8766
TIMESTAMP_WINDOW = 30.0

logging.getLogger().setLevel(logging.WARNING)
logging.getLogger("umape_corrected").setLevel(logging.WARNING)


class UMAPEHandoverWorker:
    """
    Persistent worker for two consecutive original UMAPE sessions.

    Registration is performed once. Each UAV and RSU maintains
    independent authentication state.
    """

    def __init__(self):
        self.initialized = False
        self.ta = None
        self.vehicle = None
        self.uavs = {}
        self.rsus = {}
        self.orchestrator = ProtocolOrchestrator()

        self.sessions = []
        self.active_session = None

    @staticmethod
    def timed(function):
        start = time.perf_counter_ns()
        result = function()
        elapsed_ms = (time.perf_counter_ns() - start) / 1e6
        return result, elapsed_ms

    @staticmethod
    def encode_message(name, message):
        raw = UMAPECompactSerializer.pack(name, message)
        return base64.b64encode(raw).decode("ascii")

    @staticmethod
    def decode_message(name, encoded):
        raw = base64.b64decode(encoded, validate=True)
        return UMAPECompactSerializer.unpack(name, raw)

    def initialize(self):
        if self.initialized:
            raise RuntimeError("Worker is already initialized")

        print("[WORKER] Initializing TA and network entities...", flush=True)

        self.ta = TrustedAuthority()
        self.ta.setup_phase()

        vehicle_id = "vehicle_001"

        uav_to_rsu = {
            "uav_001": "rsu_001",
            "uav_002": "rsu_002",
        }

        # Register both RSUs independently.
        for rsu_id in uav_to_rsu.values():
            self.ta.register_rsu(rsu_id)

        # Register both UAVs independently.
        for uav_id, rsu_id in uav_to_rsu.items():
            self.ta.register_uav(uav_id, rsu_id)

        # Register the vehicle exactly once.
        vehicle_registration = self.ta.register_vehicle(
            vehicle_id, "password"
        )

        self.vehicle = Vehicle(
            vehicle_id,
            "password",
            vehicle_registration
        )

        # Construct each UAV and its associated RSU.
        for uav_id, rsu_id in uav_to_rsu.items():

            uav_registration = self.ta.registered_uavs[uav_id]
            uav = UAV(uav_id, uav_registration)

            # TA provisions the same registered vehicle credential
            # to each authorized target UAV during initialization.
            if not self.ta.distribute_vehicle_credential_to_uav(
                uav_id, vehicle_id
            ):
                raise RuntimeError(
                    f"Credential distribution failed for {uav_id}"
                )

            uav._distributed_vehicle_credentials = (
                uav_registration["_distributed_vehicle_credentials"]
            )

            rsu_registration = self.ta.registered_rsus[rsu_id]

            rsu = RSU(
                rsu_id,
                {"A1": rsu_registration["A1"]},
                registered_uavs={}
            )

            # Each RSU receives the b value associated with its UAV.
            rsu.set_shared_b(uav_registration["b"])

            rsu.register_uav(
                uav_registration["UID_k"],
                uav_registration["A2"]
            )

            self.uavs[uav_id] = uav
            self.rsus[rsu_id] = rsu

        self.initialized = True

        print(
            "[WORKER] Initialization complete. "
            "One vehicle, two UAVs, two RSUs.",
            flush=True
        )

        return {
            "ok": True,
            "status": "INITIALIZED",
            "vehicle_registrations": 1,
            "uav_count": len(self.uavs),
            "rsu_count": len(self.rsus),
        }

    def start_session(self, uav_id):
        if not self.initialized:
            raise RuntimeError("Send INITIALIZE first")

        expected = ["uav_001", "uav_002"]

        if len(self.sessions) >= 2:
            raise RuntimeError("Both authentication sessions completed")

        if self.active_session is not None:
            raise RuntimeError("Another authentication session is active")

        expected_uav = expected[len(self.sessions)]

        if uav_id != expected_uav:
            raise RuntimeError(
                f"Expected {expected_uav}, received {uav_id}"
            )

        rsu_id = self.uavs[uav_id].uav_id.replace("uav", "rsu")

        session = {
            "session_number": len(self.sessions) + 1,
            "uav_id": uav_id,
            "rsu_id": rsu_id,
            "messages": {},
            "timings_ms": {},
            "message_sizes": {},
            "status": "IN_PROGRESS",
            "session_key_uav": None,
            "session_key_vehicle": None,
            "session_key_match": False,
        }

        self.active_session = session
        self.sessions.append(session)

        m1, elapsed = self.timed(
            lambda: self.vehicle.initiate_authentication(uav_id)
        )

        session["messages"]["M1"] = m1
        session["timings_ms"]["vehicle_generate_m1"] = elapsed
        session["message_sizes"]["M1"] = len(
            UMAPECompactSerializer.pack("M1", m1)
        )

        print(
            f"[WORKER] Session {session['session_number']}: "
            f"generated M1 for {uav_id}.",
            flush=True
        )

        return {
            "ok": True,
            "message": "M1",
            "payload": self.encode_message("M1", m1),
            "size": session["message_sizes"]["M1"],
            "processing_ms": elapsed,
        }

    def require_active_session(self):
        if self.active_session is None:
            raise RuntimeError("No active authentication session")

        return self.active_session

    def receive_m1(self, encoded):
        session = self.require_active_session()

        m1 = self.decode_message("M1", encoded)

        uav = self.uavs[session["uav_id"]]
        rsu_id = session["rsu_id"]

        verified, verify_ms = self.timed(
            lambda: uav.verify_vehicle(
                m1,
                self.vehicle.vehicle_id,
                TIMESTAMP_WINDOW
            )
        )

        if not verified:
            raise RuntimeError("Vehicle authentication failed at UAV")

        m2, generate_ms = self.timed(
            lambda: uav.forward_to_rsu(m1, rsu_id)
        )

        session["messages"]["M1"] = m1
        session["messages"]["M2"] = m2
        session["timings_ms"]["uav_verify_vehicle"] = verify_ms
        session["timings_ms"]["uav_generate_m2"] = generate_ms
        session["message_sizes"]["M1"] = len(
            UMAPECompactSerializer.pack("M1", m1)
        )
        session["message_sizes"]["M2"] = len(
            UMAPECompactSerializer.pack("M2", m2)
        )

        print(
            f"[WORKER] {session['uav_id']} verified M1; M2 generated.",
            flush=True
        )

        return {
            "ok": True,
            "message": "M2",
            "payload": self.encode_message("M2", m2),
            "size": session["message_sizes"]["M2"],
            "processing_ms": verify_ms + generate_ms,
        }

    def receive_m2(self, encoded):
        session = self.require_active_session()

        m2 = self.decode_message("M2", encoded)
        rsu = self.rsus[session["rsu_id"]]

        verified, verify_ms = self.timed(
            lambda: rsu.verify_uav(m2, TIMESTAMP_WINDOW)
        )

        if not verified:
            raise RuntimeError("UAV authentication failed at RSU")

        m3, generate_ms = self.timed(
            lambda: rsu.forward_to_uav(m2)
        )

        session["messages"]["M2"] = m2
        session["messages"]["M3"] = m3
        session["timings_ms"]["rsu_verify_uav"] = verify_ms
        session["timings_ms"]["rsu_generate_m3"] = generate_ms
        session["message_sizes"]["M3"] = len(
            UMAPECompactSerializer.pack("M3", m3)
        )

        print(
            f"[WORKER] {session['rsu_id']} verified M2; M3 generated.",
            flush=True
        )

        return {
            "ok": True,
            "message": "M3",
            "payload": self.encode_message("M3", m3),
            "size": session["message_sizes"]["M3"],
            "processing_ms": verify_ms + generate_ms,
        }

    def receive_m3(self, encoded):
        session = self.require_active_session()

        m3 = self.decode_message("M3", encoded)

        uav = self.uavs[session["uav_id"]]
        rsu = self.rsus[session["rsu_id"]]
        m2 = session["messages"].get("M2")

        if m2 is None:
            raise RuntimeError("Missing M2 session state")

        result, elapsed = self.timed(
            lambda: self.orchestrator._uav_step4(
                uav,
                m3,
                rsu.UID_k,
                m2,
                TIMESTAMP_WINDOW
            )
        )

        m4, m4_state = result

        if m4 is None:
            raise RuntimeError("UAV Step 4 verification failed")

        session["messages"]["M3"] = m3
        session["messages"]["M4"] = m4
        session["session_key_uav"] = m4_state["session_key"]
        session["timings_ms"]["uav_generate_m4"] = elapsed
        session["message_sizes"]["M4"] = len(
            UMAPECompactSerializer.pack("M4", m4)
        )

        return {
            "ok": True,
            "message": "M4",
            "payload": self.encode_message("M4", m4),
            "size": session["message_sizes"]["M4"],
            "processing_ms": elapsed,
        }

    def receive_m4(self, encoded):
        session = self.require_active_session()

        m4 = self.decode_message("M4", encoded)

        result, elapsed = self.timed(
            lambda: self.orchestrator._vehicle_step5(
                self.vehicle,
                m4,
                TIMESTAMP_WINDOW
            )
        )

        success, vehicle_key = result

        if not success:
            raise RuntimeError("Vehicle Step 5 verification failed")

        uav_key = session["session_key_uav"]

        if uav_key is None or uav_key != vehicle_key:
            raise RuntimeError("Session-key agreement failed")

        session["session_key_vehicle"] = vehicle_key
        session["session_key_match"] = True
        session["timings_ms"]["vehicle_verify_m4"] = elapsed
        session["status"] = "SUCCESS"

        previous_key = (
            self.sessions[-2]["session_key_vehicle"]
            if len(self.sessions) == 2
            else None
        )

        fresh_key = (
            vehicle_key != previous_key
            if previous_key is not None
            else None
        )

        if fresh_key is False:
            raise RuntimeError("Session key was reused")

        total_crypto_ms = sum(session["timings_ms"].values())
        total_bytes = sum(session["message_sizes"].values())

        session["total_crypto_ms"] = total_crypto_ms
        session["total_bytes"] = total_bytes
        session["fresh_session_key"] = fresh_key

        self.active_session = None

        print(
            f"[WORKER] Session {session['session_number']} "
            f"completed successfully.",
            flush=True
        )

        return {
            "ok": True,
            "authentication": "SUCCESS",
            "session_key_match": True,
            "fresh_session_key": fresh_key,
            "processing_ms": elapsed,
            "total_crypto_ms": total_crypto_ms,
            "total_bytes": total_bytes,
        }

    def get_results(self):
        results = []

        for session in self.sessions:
            results.append({
                "session_number": session["session_number"],
                "uav_id": session["uav_id"],
                "status": session["status"],
                "timings_ms": session["timings_ms"],
                "message_sizes": session["message_sizes"],
                "total_crypto_ms": session.get("total_crypto_ms"),
                "total_bytes": session.get("total_bytes"),
                "session_key_match": session["session_key_match"],
                "fresh_session_key": session.get("fresh_session_key"),
            })

        return {
            "ok": True,
            "sessions": results,
            "all_sessions_successful": (
                len(results) == 2
                and all(s["status"] == "SUCCESS" for s in self.sessions)
            ),
        }

    def process(self, request):
        operation = request.get("operation")

        if operation == "INITIALIZE":
            return self.initialize()

        if operation == "START_UAV1":
            return self.start_session("uav_001")

        if operation == "START_UAV2":
            return self.start_session("uav_002")

        if operation == "RECEIVE_M1":
            return self.receive_m1(request.get("payload", ""))

        if operation == "RECEIVE_M2":
            return self.receive_m2(request.get("payload", ""))

        if operation == "RECEIVE_M3":
            return self.receive_m3(request.get("payload", ""))

        if operation == "RECEIVE_M4":
            return self.receive_m4(request.get("payload", ""))

        if operation == "GET_RESULTS":
            return self.get_results()

        raise ValueError(f"Unknown operation: {operation}")


def run_self_test():
    worker = UMAPEHandoverWorker()

    print("\n========== INITIALIZATION ==========")
    print(worker.process({"operation": "INITIALIZE"}))

    for start_operation in ("START_UAV1", "START_UAV2"):

        print(f"\n========== {start_operation} ==========")

        response = worker.process({"operation": start_operation})
        assert response["message"] == "M1"

        for operation in (
            "RECEIVE_M1",
            "RECEIVE_M2",
            "RECEIVE_M3",
            "RECEIVE_M4",
        ):
            response = worker.process({
                "operation": operation,
                "payload": response["payload"],
            })

            assert response["ok"], response

        print("Authentication: SUCCESS")
        print(f"Session key agreement: {response['session_key_match']}")
        print(f"Fresh session key: {response['fresh_session_key']}")
        print(f"Total computation: {response['total_crypto_ms']:.4f} ms")
        print(f"Total message bytes: {response['total_bytes']}")

    print("\n========== FINAL VALIDATION ==========")

    results = worker.get_results()
    print(json.dumps(results, indent=2))

    assert results["all_sessions_successful"]
    assert results["sessions"][0]["session_key_match"]
    assert results["sessions"][1]["session_key_match"]
    assert results["sessions"][1]["fresh_session_key"] is True

    print("\nALL WORKER SELF-TESTS PASSED.")


class RequestHandler(socketserver.StreamRequestHandler):
    def handle(self):
        for raw_line in self.rfile:
            try:
                request = json.loads(raw_line.decode("utf-8"))

                with WORKER_LOCK:
                    response = WORKER.process(request)

            except Exception as exc:
                response = {
                    "ok": False,
                    "error": str(exc),
                }
                print(f"[WORKER ERROR] {exc}", flush=True)

            self.wfile.write(
                (json.dumps(response) + "\n").encode("utf-8")
            )
            self.wfile.flush()


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


WORKER = UMAPEHandoverWorker()
WORKER_LOCK = threading.Lock()


def main():
    print(
        f"[WORKER] Listening on {HOST}:{PORT}",
        flush=True
    )

    with ThreadedServer((HOST, PORT), RequestHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        run_self_test()
    else:
        main()
