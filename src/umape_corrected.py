"""
UMAPE: A UAV-Assisted Secure Mutual Authentication Protocol

CORRECTED IMPLEMENTATION using genuine ECC operations.

This module implements the complete UMAPE protocol with:
- Real elliptic curve cryptography (NIST P-256)
- Correct message formats per paper specification
- All verification equations implemented
- Proper session key derivation
- Comprehensive error handling

Authors: Haradhan Ghosh, Debasis Das, Satya Bagchi
Corrected Implementation: Python 3.8+
"""

import time
import struct
import logging
from typing import Dict, Optional, Tuple
from crypto_ecc import UMAPEECCCrypto, ECCPoint
from crypto_hash import UMAPEHash
from crypto_serialization import UMAPESerializer

logger = logging.getLogger(__name__)


class TrustedAuthority:
    """
    Trusted Authority (TA) - System setup and entity registration.
    
    Responsible for:
    - Generating system parameters
    - Creating master keys
    - Registering RSUs, UAVs, Vehicles
    - Distributing credentials
    """
    
    def __init__(self):
        """Initialize Trusted Authority."""
        self.crypto_ecc = UMAPEECCCrypto()
        self.crypto_hash = UMAPEHash()
        self.serializer = UMAPESerializer()
        
        # System parameters
        self.secret_key_s = None  # Master secret key s
        self.public_key_S = None  # Master public key S = s * G
        
        # Registrations
        self.registered_rsus = {}
        self.registered_uavs = {}
        self.registered_vehicles = {}
        
        logger.info("Trusted Authority initialized")
    
    def setup_phase(self) -> Dict:
        """
        Setup Phase: Initialize system parameters.
        
        From paper:
        - Generate secret key s ∈ Z_q
        - Compute public key S = s * G
        - Public parameters: p, order, G, h(·)
        
        Returns:
            System parameters dictionary
        """
        logger.info("Starting UMAPE Setup Phase")
        
        # Generate secret key s ∈ Z_q
        self.secret_key_s = self.crypto_ecc.generate_scalar()
        logger.info(f"Generated master secret key s")
        
        # Compute public key S = s * G
        self.public_key_S = self.crypto_ecc.scalar_mult_base_point(self.secret_key_s)
        logger.info(f"Computed master public key S = s * G")
        
        # Store parameters
        setup_params = {
            'p': self.crypto_ecc.p,
            'order': self.crypto_ecc.order,
            'curve': 'NIST P-256',
            'hash_function': 'SHA-256',
            'base_point_G': self.crypto_ecc.base_point_G.compressed_bytes.hex(),
            'public_key_S': self.public_key_S.compressed_bytes.hex(),
        }
        
        logger.info("Setup phase complete")
        return setup_params
    
    def register_rsu(self, rsu_id: str) -> Dict:
        """
        Register RSU (Road Side Unit).
        
        From paper:
        1. RSU sends RID_j to TA
        2. TA generates random a ∈ Z_q
        3. TA computes A1 = h(s || RID_j || a)
        4. TA sends {A1} to RSU and stores {A1, a} for UAV registration
        
        Args:
            rsu_id: RSU identifier
            
        Returns:
            RSU registration data
        """
        logger.info(f"Registering RSU: {rsu_id}")
        
        # Verify setup phase completed
        if self.secret_key_s is None:
            raise RuntimeError("Setup phase not completed")
        
        # Generate random a ∈ Z_q
        a = self.crypto_ecc.generate_scalar()
        a_bytes = self.serializer.int_to_bytes(a)
        
        # Compute A1 = h(s || RID_j || a)
        rsu_id_bytes = rsu_id.encode('utf-8')
        A1 = self.crypto_hash.hash(
            self.serializer.int_to_bytes(self.secret_key_s),
            rsu_id_bytes,
            a_bytes
        )
        
        # Store RSU registration
        rsu_data = {
            'rsu_id': rsu_id,
            'A1': A1,
            'a': a,  # Shared with UAVs during their registration
        }
        
        self.registered_rsus[rsu_id] = rsu_data
        logger.info(f"RSU {rsu_id} registered successfully")
        logger.info(f"  A1 = h(s || {rsu_id} || a)")
        
        return {'A1': A1}
    
    def register_uav(self, uav_id: str, rsu_id: str) -> Dict:
        """
        Register UAV (Unmanned Aerial Vehicle).
        
        From paper:
        1. UAV sends UID_k to TA
        2. TA generates random b ∈ Z_q
        3. TA computes A2 = h(UID_k || A1 || b)
        4. TA sends {A2, b} to UAV
        5. TA sends b to RSU
        
        Args:
            uav_id: UAV identifier
            rsu_id: Associated RSU identifier
            
        Returns:
            UAV registration data
        """
        logger.info(f"Registering UAV: {uav_id} with RSU: {rsu_id}")
        
        # Verify RSU exists
        if rsu_id not in self.registered_rsus:
            raise ValueError(f"RSU {rsu_id} not registered")
        
        rsu_data = self.registered_rsus[rsu_id]
        A1 = rsu_data['A1']
        
        # Generate random b ∈ Z_q
        b = self.crypto_ecc.generate_scalar()
        b_bytes = self.serializer.int_to_bytes(b)
        
        # Use canonical identity encoding for UID_k (must be 32 bytes)
        uav_id_bytes = self.serializer.canonical_identity(uav_id, 32)
        
        # Compute A2 = h(UID_k || A1 || b)
        A2 = self.crypto_hash.hash(uav_id_bytes, A1, b_bytes)
        
        # Store UAV registration
        uav_data = {
            'uav_id': uav_id,
            'UID_k': uav_id_bytes,  # UAV's encrypted identity (32 bytes)
            'A2': A2,
            'b': b,
            'A1': A1,  # From RSU
            'rsu_id': rsu_id,
        }
        
        self.registered_uavs[uav_id] = uav_data
        
        # Send b to RSU
        self.registered_rsus[rsu_id]['b'] = b
        
        logger.info(f"UAV {uav_id} registered successfully")
        logger.info(f"  A2 = h({uav_id} || A1 || b)")
        
        return {'A2': A2, 'b': b_bytes}
    
    def register_vehicle(self, vehicle_id: str, password: str) -> Dict:
        """
        Register Vehicle.
        
        From paper:
        1. Vehicle sends V_ID_i and V_PW_i to TA
        2. TA generates random c ∈ Z_q
        3. TA computes A3 = c * G (ECC point multiplication)
        4. TA computes A4 = h(V_ID_i || V_PW_i || s)
        5. TA sends {c, A4} to Vehicle and distributes {A3} to UAV
        
        Args:
            vehicle_id: Vehicle identifier
            password: Vehicle password (or password hash)
            
        Returns:
            Vehicle registration data
        """
        logger.info(f"Registering Vehicle: {vehicle_id}")
        
        # Verify setup phase completed
        if self.secret_key_s is None:
            raise RuntimeError("Setup phase not completed")
        
        # Generate random c ∈ Z_q
        c = self.crypto_ecc.generate_scalar()
        c_bytes = self.serializer.int_to_bytes(c)
        
        # Compute A3 = c * G (REAL ECC point multiplication)
        A3_point = self.crypto_ecc.scalar_mult_base_point(c)
        A3_compressed = A3_point.compressed_bytes
        
        # Compute A4 = h(V_ID_i || V_PW_i || s)
        vehicle_id_bytes = vehicle_id.encode('utf-8')
        password_bytes = password.encode('utf-8') if isinstance(password, str) else password
        A4 = self.crypto_hash.hash(
            vehicle_id_bytes,
            password_bytes,
            self.serializer.int_to_bytes(self.secret_key_s)
        )
        
        # Store vehicle registration
        vehicle_data = {
            'vehicle_id': vehicle_id,
            'password_hash': password_bytes,  # For verification only
            'c': c,  # Private secret
            'c_bytes': c_bytes,
            'A3_point': A3_point,  # ECC point
            'A3_compressed': A3_compressed,  # For transmission
            'A4': A4,
        }
        
        self.registered_vehicles[vehicle_id] = vehicle_data
        logger.info(f"Vehicle {vehicle_id} registered successfully")
        logger.info(f"  A3 = c * G (ECC point)")
        logger.info(f"  A4 = h(V_ID_i || V_PW_i || s)")
        
        return {
            'c': c_bytes,
            'A4': A4,
        }
    
    def distribute_vehicle_credential_to_uav(self, uav_id: str, vehicle_id: str) -> bool:
        """
        Distribute vehicle credential to UAV (TA-controlled).
        
        From paper: "TA sends {A3} to UAV for future computation"
        
        This method implements the TA's responsibility to control credential distribution,
        ensuring the protocol follows the paper's model where TA is the trust anchor.
        
        Args:
            uav_id: UAV identifier
            vehicle_id: Vehicle identifier
        
        Returns:
            True if distributed successfully, False if not found
        """
        logger.info(f"TA: Distributing vehicle {vehicle_id} credential to UAV {uav_id}")
        
        # Verify vehicle exists
        if vehicle_id not in self.registered_vehicles:
            logger.error(f"Vehicle {vehicle_id} not registered with TA")
            return False
        
        # Verify UAV exists
        if uav_id not in self.registered_uavs:
            logger.error(f"UAV {uav_id} not registered with TA")
            return False
        
        # Get vehicle's A3 credential
        vehicle_data = self.registered_vehicles[vehicle_id]
        A3_point = vehicle_data['A3_point']  # ECC point
        
        # Store in UAV's credential store (simulates TA sending credential)
        uav_data = self.registered_uavs[uav_id]
        if '_distributed_vehicle_credentials' not in uav_data:
            uav_data['_distributed_vehicle_credentials'] = {}
        
        # Use canonical vehicle ID format for consistent encoding
        vehicle_id_bytes = self.serializer.canonical_identity(vehicle_id, 32)
        uav_data['_distributed_vehicle_credentials'][vehicle_id_bytes] = A3_point
        
        logger.info(f"TA: Successfully distributed vehicle {vehicle_id} credential to UAV {uav_id}")
        return True


class Vehicle:
    """
    Vehicle entity in UMAPE protocol.
    
    Responsible for:
    - Initiating authentication (Step 1)
    - Verifying UAV and deriving session key (Step 5)
    """
    
    def __init__(self, vehicle_id: str, password: str, registration_data: Dict):
        """
        Initialize Vehicle.
        
        Args:
            vehicle_id: Vehicle identifier
            password: Vehicle password
            registration_data: From TA registration {c, A4}
        """
        self.vehicle_id = vehicle_id
        self.password = password
        
        # Crypto modules
        self.crypto_ecc = UMAPEECCCrypto()
        self.crypto_hash = UMAPEHash()
        self.serializer = UMAPESerializer()
        
        # Registration data received from TA
        self.c = self.serializer.bytes_to_int(registration_data['c'])
        self.A4 = registration_data['A4']
        # Protocol state
        self.a1 = None  # Private scalar for this session
        self.AV1_point = None  # a1 * G
        self.AV2 = None
        self.AV3 = None
        self.session_key = None
        self.current_uav_id = None  # Track current UAV for protocol flow
        
        logger.info(f"Vehicle {vehicle_id} initialized")
    
    def initiate_authentication(self, uav_id: str) -> Dict:
        """
        Step 1: Vehicle initiates authentication with UAV.
        
        From paper:
        1. Generate random a1 ∈ Z_q
        2. Compute AV1 = a1 * G (ECC point)
        3. Compute AV2 = h(A4 || UID_k || T1)
        4. Compute AV3 = AV2 * a1 + c (mod order)
        5. Send M1 = {AV1, AV2, AV3, T1}
        
        Args:
            uav_id: Target UAV identifier
            
        Returns:
            Message M1
        """
        logger.info(f"Vehicle {self.vehicle_id} Step 1: Initiate authentication with UAV {uav_id}")
        
        # Store current UAV ID for protocol flow (used in Step 5)
        self.current_uav_id = uav_id
        
        timestamp = time.time()
        
        # Generate random a1 ∈ Z_q
        self.a1 = self.crypto_ecc.generate_scalar()
        logger.info(f"  Generated random a1")
        
        # Compute AV1 = a1 * G (REAL ECC point multiplication)
        self.AV1_point = self.crypto_ecc.scalar_mult_base_point(self.a1)
        AV1_compressed = self.AV1_point.compressed_bytes
        logger.info(f"  Computed AV1 = a1 * G")
        
        # Compute AV2 = h(A4 || UID_k || T1)
        # Use canonical UID_k encoding: 32-byte padded (matches TA registration)
        uav_id_bytes = self.serializer.canonical_identity(uav_id, 32)
        timestamp_bytes = self.serializer.pack_timestamp(timestamp)
        self.AV2 = self.crypto_hash.hash(self.A4, uav_id_bytes, timestamp_bytes)
        logger.info(f"  Computed AV2 = h(A4 || {uav_id} || T1)")
        
        # Compute AV3 = AV2 * a1 + c (mod order)
        AV2_int = (
            self.serializer.bytes_to_int(self.AV2)
            % self.crypto_ecc.order
        )
        AV3_int = (AV2_int * self.a1 + self.c) % self.crypto_ecc.order
        self.AV3 = self.serializer.int_to_bytes(AV3_int)
        logger.info(f"  Computed AV3 = AV2 * a1 + c (mod order)")
        
        # Create M1
        m1 = {
            'AV1': AV1_compressed,
            'AV2': self.AV2,
            'AV3': self.AV3,
            'timestamp': timestamp,
        }
        
        logger.info(f"  M1 created")
        return m1


class UAV:
    """
    UAV (Unmanned Aerial Vehicle) entity in UMAPE protocol.
    
    Responsible for:
    - Verifying Vehicle (Step 2a)
    - Forwarding to RSU (Step 2b)
    - Computing session key (Step 4)
    """
    
    def __init__(self, uav_id: str, registration_data: Dict):
        """
        Initialize UAV.
        
        Args:
            uav_id: UAV identifier
            registration_data: From TA registration {A2, b, A1, UID_k}
        """
        self.uav_id = uav_id
        
        # Crypto modules
        self.crypto_ecc = UMAPEECCCrypto()
        self.crypto_hash = UMAPEHash()
        self.serializer = UMAPESerializer()
        
        # Registration data
        self.A2 = registration_data['A2']
        
        # Handle b - could be int or bytes from different call sites
        if isinstance(registration_data['b'], int):
            self.b = registration_data['b']
        elif isinstance(registration_data['b'], bytes):
            self.b = self.serializer.bytes_to_int(registration_data['b'])
        else:
            raise ValueError("b must be int or bytes")
        
        self.A1 = registration_data['A1']
        self.UID_k = registration_data['UID_k']
        
        # Paper credential distribution: UAV receives and stores registered vehicle A3 credentials
        # From paper Section IV: "TA sends {A3} to UAV for future computation"
        # This maps vehicle ID to their registered A3 point for use in Step 2a verification
        # Key: vehicle_id_bytes (32-byte padded), Value: A3_point (ECC point object)
        self.registered_vehicles = {}  # Registered vehicle credential store
        
        # Protocol state
        self.a2 = None  # Private scalar for this session
        self.AU1_point = None  # a2 * G
        self.AU2 = None
        self.AU3 = None
        
        self.AV1_point = None  # Received from Vehicle
        self.AV2 = None
        self.session_key = None
        
        logger.info(f"UAV {uav_id} initialized")
    
    def register_vehicle_credential(self, vehicle_id: str, A3_point: 'ECCPoint'):
        """
        Register a vehicle's A3 credential with this UAV.
        
        Called during TA registration for each vehicle-UAV pair.
        From paper Section IV: "TA sends {A3} to UAV for future computation"
        
        Args:
            vehicle_id: Vehicle identifier (string)
            A3_point: Vehicle's registered A3 point (c*G) - ECC point object
        """
        # Use canonical identity encoding: exactly 32 bytes (matches all other places)
        vehicle_id_bytes = self.serializer.canonical_identity(vehicle_id, 32)
        self.registered_vehicles[vehicle_id_bytes] = A3_point
        logger.debug(f"UAV {self.uav_id} registered vehicle {vehicle_id} with A3 credential")
    
    def verify_vehicle(self, m1: Dict, vehicle_id: str, timestamp_window: float = 5.0) -> bool:
        """
        Step 2a: UAV verifies vehicle message M1 using registered A3 credential.
        
        From paper:
        1. Check timestamp freshness
        2. Verify equation: AV3·G = AV2·AV1 + A3
        
        CRITICAL AUTHENTICATION EQUATION:
          Checks that Vehicle's message M1 is correctly signed with Vehicle's secret
          
        Args:
            m1: Message M1 from Vehicle
            vehicle_id: Vehicle identifier (to look up registered A3 from UAV's store)
            timestamp_window: Allowed timestamp window in seconds
            
        Returns:
            True if verification succeeds, False otherwise
        """
        logger.info(f"UAV {self.uav_id} Step 2a: Verify Vehicle {vehicle_id}")
        
        try:
            # Check timestamp freshness
            current_time = time.time()
            if abs(current_time - m1['timestamp']) > timestamp_window:
                logger.warning(f"  Timestamp check failed")
                return False
            logger.info(f"  Timestamp valid")
            
            # Validate the fixed-width M1 fields before parsing them.
            if (
                not isinstance(m1.get('AV1'), bytes) or len(m1['AV1']) != 33
                or not isinstance(m1.get('AV2'), bytes) or len(m1['AV2']) != 32
                or not isinstance(m1.get('AV3'), bytes) or len(m1['AV3']) != 32
            ):
                logger.error("  M1 contains an invalid field encoding")
                return False

            # Store received components.
            self.AV1_point = self.crypto_ecc.point_from_compressed(m1['AV1'])
            self.AV2 = m1['AV2']
            AV3_bytes = m1['AV3']
            
            # Look up vehicle's registered A3 credential from UAV's credential store
            # From paper: "TA sends {A3} to UAV for future computation"
            # Check both: TA-distributed credentials (primary) and legacy registered_vehicles (backward compat)
            vehicle_id_bytes = self.serializer.canonical_identity(vehicle_id, 32)
            
            vehicle_A3_point = None
            if hasattr(self, '_distributed_vehicle_credentials') and vehicle_id_bytes in self._distributed_vehicle_credentials:
                # First priority: TA-distributed credentials (new model)
                vehicle_A3_point = self._distributed_vehicle_credentials[vehicle_id_bytes]
                logger.info(f"  Retrieved TA-distributed A3 for vehicle {vehicle_id}")
            elif vehicle_id_bytes in self.registered_vehicles:
                # Fallback: legacy direct registration (for backward compatibility)
                vehicle_A3_point = self.registered_vehicles[vehicle_id_bytes]
                logger.info(f"  Retrieved registered A3 for vehicle {vehicle_id}")
            else:
                logger.error(f"  Vehicle {vehicle_id} not found in credential stores")
                return False
            
            # Verify equation: AV3·G = AV2·AV1 + A3
            # CRITICAL: This is the core vehicle authentication check
            
            logger.info(f"  Verifying equation: AV3·G = AV2·AV1 + A3")
            
            if vehicle_A3_point is None:
                logger.error(f"  Vehicle's A3 point not provided - cannot verify authentication")
                return False
            
            AV3_scalar = self.serializer.bytes_to_int(AV3_bytes)
            if AV3_scalar >= self.crypto_ecc.order:
                logger.error("  AV3 is not a canonical P-256 scalar")
                return False

            # AV2 is a 256-bit hash digest; interpret it modulo q in the
            # group equation, consistently with Vehicle's AV3 calculation.
            lhs_point = self.crypto_ecc.scalar_mult_base_point(AV3_scalar)
            AV2_scalar = (
                self.serializer.bytes_to_int(self.AV2)
                % self.crypto_ecc.order
            )
            av2_av1_point = self.crypto_ecc.scalar_mult_point(
                AV2_scalar, self.AV1_point
            )
            rhs_point = self.crypto_ecc.point_add(
                av2_av1_point, vehicle_A3_point
            )

            # Compare group elements directly; infinity has no SEC1 encoding.
            if lhs_point != rhs_point:
                logger.error(
                    "  AUTHENTICATION FAILED: AV3·G != AV2·AV1 + A3"
                )
                logger.error("    LHS: %r", lhs_point)
                logger.error("    RHS: %r", rhs_point)
                return False
            
            logger.info(f"  ✓ Vehicle authentication equation verified")
            logger.info(f"  AV3·G = AV2·AV1 + A3 ✓")
            return True
            
        except Exception as e:
            logger.error(f"  Verification failed: {e}")
            return False
    
    def forward_to_rsu(self, m1: Dict, rsu_id: str) -> Dict:
        """
        Step 2b: UAV forwards authentication to RSU.
        
        From paper:
        1. Generate random a2 ∈ Z_q
        2. Compute AU1 = a2 * G (ECC point)
        3. Compute AU2 = UID_k ⊕ b
        4. Compute AU3 = h(A2 || b || T2)
        5. Send M2 = {AV1, AU1, AU2, AU3, T2}
        
        Note: AU1 is included in M2 for forwarding to Vehicle in Step 5.
        
        Args:
            m1: Verified message from Vehicle
            rsu_id: Target RSU identifier
            
        Returns:
            Message M2
        """
        logger.info(f"UAV {self.uav_id} Step 2b: Forward to RSU {rsu_id}")
        
        timestamp = time.time()
        
        # Generate random a2 ∈ Z_q
        self.a2 = self.crypto_ecc.generate_scalar()
        logger.info(f"  Generated random a2")
        
        # Compute AU1 = a2 * G (REAL ECC point multiplication)
        self.AU1_point = self.crypto_ecc.scalar_mult_base_point(self.a2)
        AU1_compressed = self.AU1_point.compressed_bytes
        logger.info(f"  Computed AU1 = a2 * G")
        
        # Compute AU2 = UID_k ⊕ b
        b_bytes = self.serializer.int_to_bytes(self.b)
        self.AU2 = self.serializer.xor(self.UID_k, b_bytes)
        logger.info(f"  Computed AU2 = UID_k ⊕ b")
        
        # Compute AU3 = h(A2 || b || T2)
        timestamp_bytes = self.serializer.pack_timestamp(timestamp)
        self.AU3 = self.crypto_hash.hash(self.A2, b_bytes, timestamp_bytes)
        logger.info(f"  Computed AU3 = h(A2 || b || T2)")
        
        # Create M2 (include AU1 for later forwarding to Vehicle in M4)
        m2 = {
            'AV1': m1['AV1'],  # Forward Vehicle's point
            'AU1': AU1_compressed,  # UAV's point (will be forwarded to Vehicle in M4)
            'AU2': self.AU2,
            'AU3': self.AU3,
            'timestamp': timestamp,
            'uav_id': self.uav_id,
            'rsu_id': rsu_id,
        }
        
        logger.info(f"  M2 created")
        return m2


class RSU:
    """
    RSU (Road Side Unit) entity in UMAPE protocol.

    Responsible for:
    - Verifying UAV (Step 3a)
    - Forwarding challenge to UAV (Step 3b)
    """

    def __init__(self, rsu_id: str, registration_data: Dict,
                 registered_uavs: Dict = None):
        """
        Initialize RSU.

        Args:
            rsu_id: RSU identifier
            registration_data: From TA registration {A1}
            registered_uavs: Retained for compatibility.
                             Verification recomputes A2' using A1 and b.
        """
        self.rsu_id = rsu_id

        # Crypto modules
        self.crypto_ecc = UMAPEECCCrypto()
        self.crypto_hash = UMAPEHash()
        self.serializer = UMAPESerializer()

        # Registration data
        self.A1 = registration_data['A1']
        self.b = None

        # Retained for compatibility with existing callers.
        # Not used for UAV authentication.
        self.registered_uavs = registered_uavs or {}

        # Protocol state
        self.UID_k = None
        self.AU2 = None
        self.AU1_point = None
        self.AV1_point = None

        self.a3 = None
        self.AR1_point = None

        logger.info(f"RSU {rsu_id} initialized")

    def set_shared_b(self, b: int):
        """Store the shared value b from TA."""
        self.b = b

    def register_uav(self, uav_id: bytes, a2_hash: bytes):
        """
        Retained for compatibility with existing registration code.

        The RSU authentication procedure does not depend on stored A2.
        """
        self.registered_uavs[uav_id] = a2_hash
        logger.debug(
            f"RSU registered UAV {uav_id.hex()[:16]}..."
        )

    def verify_uav(self, m2: Dict,
                   timestamp_window: float = 5.0) -> bool:
        """
        Step 3a: RSU verifies UAV message M2.

        Paper equations:
        1. Check timestamp freshness.
        2. Extract UID_k = AU2 XOR b.
        3. Recompute A2' = h(UID_k || A1 || b).
        4. Verify AU3 = h(A2' || b || T2).

        Returns:
            True if verification succeeds, False otherwise.
        """
        logger.info(f"RSU {self.rsu_id} Step 3a: Verify UAV")

        try:
            # Step 1: Check timestamp freshness
            current_time = time.time()

            if abs(current_time - m2['timestamp']) > timestamp_window:
                logger.warning("  Timestamp check failed")
                return False

            logger.info("  Timestamp valid")

            # Step 2: Check that RSU has received b from TA
            if self.b is None:
                logger.error("  RSU has not received b from TA")
                return False

            b_bytes = self.serializer.int_to_bytes(self.b)

            # Recover UID_k = AU2 XOR b
            self.UID_k = self.serializer.xor(
                m2['AU2'],
                b_bytes
            )

            self.AU2 = m2['AU2']

            self.AU1_point = self.crypto_ecc.point_from_compressed(
                m2['AU1']
            )

            self.AV1_point = self.crypto_ecc.point_from_compressed(
                m2['AV1']
            )

            logger.info("  Extracted UID_k = AU2 XOR b")

            # Step 3: Recompute A2' = h(UID_k || A1 || b)
            A2_computed = self.crypto_hash.hash(
                self.UID_k,
                self.A1,
                b_bytes
            )

            logger.info("  Recomputed A2' = h(UID_k || A1 || b)")

            # Step 4: Verify AU3 = h(A2' || b || T2)
            timestamp_bytes = self.serializer.pack_timestamp(
                m2['timestamp']
            )

            AU3_expected = self.crypto_hash.hash(
                A2_computed,
                b_bytes,
                timestamp_bytes
            )

            AU3_received = m2['AU3']

            if AU3_received != AU3_expected:
                logger.error(
                    "  AUTHENTICATION FAILED: AU3 mismatch"
                )
                logger.error(
                    f"    Received: {AU3_received.hex()[:32]}..."
                )
                logger.error(
                    f"    Expected: {AU3_expected.hex()[:32]}..."
                )
                return False

            logger.info(
                "  A2' = h(UID_k || A1 || b) verified"
            )
            logger.info(
                "  AU3 = h(A2' || b || T2) verified"
            )

            logger.info("  UAV authentication successful")

            return True

        except Exception as e:
            logger.error(
                f"  Verification failed: {e}",
                exc_info=True
            )
            return False

    def forward_to_uav(self, m2: Dict) -> Dict:
        """
        Step 3b: RSU forwards challenge to UAV.

        From paper:
        1. Generate random a3 in Z_q.
        2. Compute AR1 = a3 * G.
        3. Compute AR2 = a3 * AU1.
        4. Compute AR3 = h(UID_k || AR2 || T3).
        5. Compute AR4 = a3 * AV1.
        6. Send M3 = {AR1, AR3, AR4, T3}.

        Args:
            m2: Message M2 from UAV.

        Returns:
            Message M3.
        """
        logger.info(
            f"RSU {self.rsu_id} Step 3b: Forward to UAV"
        )

        timestamp = time.time()

        # Generate random a3
        self.a3 = self.crypto_ecc.generate_scalar()

        logger.info("  Generated random a3")

        # Compute AR1 = a3 * G
        self.AR1_point = (
            self.crypto_ecc.scalar_mult_base_point(self.a3)
        )

        AR1_compressed = self.AR1_point.compressed_bytes

        logger.info("  Computed AR1 = a3 * G")

        # Compute AR2 = a3 * AU1
        AR2_point = self.crypto_ecc.scalar_mult_point(
            self.a3,
            self.AU1_point
        )

        AR2_bytes = AR2_point.compressed_bytes

        logger.info("  Computed AR2 = a3 * AU1")

        # Compute AR3 = h(UID_k || AR2 || T3)
        timestamp_bytes = self.serializer.pack_timestamp(
            timestamp
        )

        AR3 = self.crypto_hash.hash(
            self.UID_k,
            AR2_bytes,
            timestamp_bytes
        )

        logger.info("  Computed AR3 = h(UID_k || AR2 || T3)")

        # Compute AR4 = a3 * AV1
        AR4_point = self.crypto_ecc.scalar_mult_point(
            self.a3,
            self.AV1_point
        )

        AR4_bytes = AR4_point.compressed_bytes

        logger.info("  Computed AR4 = a3 * AV1")

        # Create M3
        m3 = {
            'AR1': AR1_compressed,
            'AR3': AR3,
            'AR4': AR4_bytes,
            'timestamp': timestamp,
            'rsu_id': self.rsu_id,
        }

        logger.info("  M3 created")

        return m3

class ProtocolOrchestrator:
    """
    Orchestrates the complete UMAPE protocol flow.
    
    Coordinates all 5 steps:
    - Step 1: Vehicle initiates
    - Step 2: UAV verifies and forwards
    - Step 3: RSU verifies and challenges
    - Step 4: UAV computes session key
    - Step 5: Vehicle finalizes and verifies
    """
    
    def __init__(self):
        """Initialize protocol orchestrator."""
        self.crypto_ecc = UMAPEECCCrypto()
        self.crypto_hash = UMAPEHash()
        self.serializer = UMAPESerializer()
        
        self.execution_times = {}
        self.session_key_match = False
        
        logger.info("ProtocolOrchestrator initialized")
    
    def orchestrate(
        self,
        vehicle: Vehicle,
        uav: UAV,
        rsu: RSU,
        ta: TrustedAuthority,
        uav_id: str,
        rsu_id: str,
        timestamp_window: float = 5.0
    ) -> Dict:
        """
        Execute complete UMAPE protocol flow.
        
        Performs all 5 steps and verifies session key agreement.
        
        Args:
            vehicle: Vehicle instance
            uav: UAV instance
            rsu: RSU instance
            ta: TrustedAuthority instance (for A3 retrieval)
            uav_id: UAV identifier
            rsu_id: RSU identifier
            timestamp_window: Allowed timestamp window for verification
            
        Returns:
            Result dictionary with success status, session key, timings, and diagnostics
        """
        logger.info(f"Starting UMAPE protocol orchestration")
        logger.info(f"  Vehicle: {vehicle.vehicle_id}")
        logger.info(f"  UAV: {uav_id}")
        logger.info(f"  RSU: {rsu_id}")
        
        result = {
            'success': False,
            'session_key': None,
            'session_key_match': False,
            'vehicle_key': None,
            'uav_key': None,
            'timings': {},
            'messages': {},
            'errors': [],
        }
        
        try:
            # Distribute vehicle credential through TA (TA-controlled model per paper)
            # From paper: "TA sends {A3} to UAV for future computation"
            if not ta.distribute_vehicle_credential_to_uav(uav_id, vehicle.vehicle_id):
                result['errors'].append("TA: Failed to distribute vehicle credential to UAV")
                logger.error(f"Failed to distribute vehicle credential from TA")
                return result
            logger.info(f"Distributed vehicle {vehicle.vehicle_id} credential from TA to UAV {uav_id}")
            
            # Sync distributed credentials to UAV instance for verification
            # The TA stores credentials in registered_uavs, but the UAV object instance
            # needs to access them directly for Step 2a verification
            if uav_id in ta.registered_uavs:
                ta_uav_data = ta.registered_uavs[uav_id]
                if '_distributed_vehicle_credentials' in ta_uav_data:
                    uav._distributed_vehicle_credentials = ta_uav_data['_distributed_vehicle_credentials']
                    logger.debug(f"Synced distributed credentials to UAV instance {uav_id}")
            
            # Step 1: Vehicle initiates
            logger.info("--- STEP 1: Vehicle Initiates ---")
            start = time.time()
            m1 = vehicle.initiate_authentication(uav_id)
            result['timings']['step1'] = time.time() - start
            result['messages']['M1'] = {
                'AV1_size': len(m1['AV1']),
                'AV2_size': len(m1['AV2']),
                'AV3_size': len(m1['AV3']),
                'timestamp': m1['timestamp'],
            }
            logger.info(f"Step 1 complete ({result['timings']['step1']:.6f}s)")
            
            # Step 2a: UAV verifies Vehicle using registered credential store
            logger.info("--- STEP 2a: UAV Verifies Vehicle ---")
            start = time.time()
            # UAV verifies Vehicle using its registered credential store (matches paper model)
            if not uav.verify_vehicle(m1, vehicle_id=vehicle.vehicle_id, timestamp_window=timestamp_window):
                result['errors'].append("Step 2a: Vehicle verification failed (authentication equation)")
                logger.error("Vehicle verification failed")
                return result
            result['timings']['step2a'] = time.time() - start
            logger.info(f"Step 2a complete ({result['timings']['step2a']:.6f}s)")
            
            # Step 2b: UAV forwards to RSU
            logger.info("--- STEP 2b: UAV Forwards to RSU ---")
            start = time.time()
            m2 = uav.forward_to_rsu(m1, rsu_id)
            result['timings']['step2b'] = time.time() - start
            result['messages']['M2'] = {
                'AU1_size': len(m2['AU1']),
                'AU2_size': len(m2['AU2']),
                'AU3_size': len(m2['AU3']),
                'timestamp': m2['timestamp'],
            }
            logger.info(f"Step 2b complete ({result['timings']['step2b']:.6f}s)")
            
            # Step 3a: RSU verifies UAV
            logger.info("--- STEP 3a: RSU Verifies UAV ---")
            start = time.time()
            if not rsu.verify_uav(m2, timestamp_window):
                result['errors'].append("Step 3a: UAV verification failed")
                logger.error("UAV verification failed")
                return result
            result['timings']['step3a'] = time.time() - start
            logger.info(f"Step 3a complete ({result['timings']['step3a']:.6f}s)")
            
            # Step 3b: RSU forwards challenge to UAV
            logger.info("--- STEP 3b: RSU Forwards Challenge ---")
            start = time.time()
            m3 = rsu.forward_to_uav(m2)
            result['timings']['step3b'] = time.time() - start
            result['messages']['M3'] = {
                'AR1_size': len(m3['AR1']),
                'AR3_size': len(m3['AR3']),
                'AR4_size': len(m3['AR4']),
                'timestamp': m3['timestamp'],
            }
            logger.info(f"Step 3b complete ({result['timings']['step3b']:.6f}s)")
            
            # Step 4: UAV computes session key and responds
            logger.info("--- STEP 4: UAV Computes Session Key ---")
            start = time.time()
            # M4 returns (m4_transmitted, m4_state) where m4_transmitted is None on failure
            m4_transmitted, m4_state = self._uav_step4(uav, m3, rsu.UID_k, m2, timestamp_window)
            result['timings']['step4'] = time.time() - start
            
            # EXPLICIT FAILURE HANDLING: Check if m4_transmitted is None (indicates Step 4 failure)
            if m4_transmitted is None:
                result['errors'].append("Step 4: Failed (AR3 verification, timestamp check, or key derivation failed)")
                logger.error("Step 4 failed - cannot proceed to Step 5")
                return result
            
            # M4 transmitted format validation (exactly 4 paper-specified fields)
            result['messages']['M4_transmitted'] = {
                'AR1_size': len(m4_transmitted['AR1']),
                'AU1_size': len(m4_transmitted['AU1']),
                'AU4_size': len(m4_transmitted['AU4']),
                'timestamp': m4_transmitted['timestamp'],
                'field_count': 4,  # Paper specifies exactly 4 fields
            }
            result['uav_key'] = m4_state['session_key'].hex() if m4_state.get('session_key') else None
            logger.info(f"Step 4 complete ({result['timings']['step4']:.6f}s)")
            
            # Step 5: Vehicle finalizes and verifies
            logger.info("--- STEP 5: Vehicle Finalizes ---")
            start = time.time()
            m5_success, vehicle_key = self._vehicle_step5(
                vehicle, m4_transmitted, timestamp_window
            )
            result['timings']['step5'] = time.time() - start
            result['vehicle_key'] = vehicle_key.hex() if vehicle_key else None
            
            if not m5_success:
                result['errors'].append("Step 5: Session key derivation or verification failed")
                logger.error("Vehicle final step failed")
                return result
            
            logger.info(f"Step 5 complete ({result['timings']['step5']:.6f}s)")
            
            # Verify session key agreement
            logger.info("--- Verifying Session Key Agreement ---")
            if result['uav_key'] == result['vehicle_key']:
                result['session_key_match'] = True
                result['session_key'] = result['uav_key']
                result['success'] = True
                logger.info(f"✓ Session keys match: {result['session_key'][:16]}...")
            else:
                result['errors'].append("Session keys do not match")
                logger.error(f"Session key mismatch!")
                logger.error(f"  UAV key:     {result['uav_key'][:16] if result['uav_key'] else 'None'}...")
                logger.error(f"  Vehicle key: {result['vehicle_key'][:16] if result['vehicle_key'] else 'None'}...")
                return result
            
            # Total time
            result['timings']['total'] = sum(
                v for k, v in result['timings'].items() if k != 'total'
            )
            logger.info(f"Protocol complete (total: {result['timings']['total']:.6f}s)")
            
            return result
            
        except Exception as e:
            result['errors'].append(f"Orchestration error: {str(e)}")
            logger.error(f"Orchestration failed: {e}", exc_info=True)
            return result
    
    def _uav_step4(self, uav: UAV, m3: Dict, uid_k: bytes, m2: Dict, timestamp_window: float = 5.0) -> Tuple[Optional[Dict], Dict]:
        """
        Step 4: UAV computes session key and responds.
        
        From paper:
        1. Receive M3 = {AR1, AR3, AR4, T3}
        2. Compute AR'₂ = a2 * AR1 (point multiplication)
        3. Verify AR3 = h(UID_k || AR'₂ || T3)
        4. Compute SK_U = h(UID_k || a2 * AV1 || AR4)
        5. Compute AU4 = h(SK_U || UID_k || T4)
        6. Send M4 = {AR1, AU1, AU4, T4}
        
        Args:
            uav: UAV instance
            m3: Message M3 from RSU
            uid_k: UID_k extracted by RSU
            m2: Message M2 (for AU1 extraction)
            timestamp_window: Allowed timestamp window in seconds
            
        Returns:
            Tuple of (m4_transmitted, m4_state) where:
            - m4_transmitted: Dict with 4 fields {AR1, AU1, AU4, timestamp} or None on failure
            - m4_state: Dict with internal state (includes session_key) or empty dict on failure
            
            CRITICAL: Caller MUST check if m4_transmitted is None to detect failure
        """
        logger.info(f"UAV {uav.uav_id} Step 4: Compute Session Key")
        
        timestamp = time.time()
        
        try:
            # Receive M3
            AR1_point = uav.crypto_ecc.point_from_compressed(m3['AR1'])
            AR3 = m3['AR3']
            AR4_bytes = m3['AR4']
            timestamp3 = m3['timestamp']
            
            # Check M3 timestamp freshness - CRITICAL FOR REPLAY PROTECTION
            current_time = time.time()
            if abs(current_time - timestamp3) > timestamp_window:
                logger.error(f"  AUTHENTICATION FAILED: M3 timestamp stale")
                logger.error(f"    Time diff: {abs(current_time - timestamp3):.1f}s exceeds {timestamp_window}s window")
                logger.error(f"  Stopping authentication - M3 replay detected")
                return None, {}  # EXPLICIT FAILURE: m4_transmitted is None
            logger.info(f"  M3 timestamp valid")
            
            # Compute AR'₂ = a2 * AR1 (point multiplication)
            AR2_prime_point = uav.crypto_ecc.scalar_mult_point(uav.a2, AR1_point)
            AR2_prime_bytes = AR2_prime_point.compressed_bytes
            logger.info(f"  Computed AR'₂ = a2 * AR1")
            
            # Verify AR3 = h(UID_k || AR'₂ || T3) - CRITICAL VERIFICATION
            timestamp3_bytes = uav.serializer.pack_timestamp(timestamp3)
            AR3_expected = uav.crypto_hash.hash(uid_k, AR2_prime_bytes, timestamp3_bytes)
            
            if AR3 != AR3_expected:
                logger.error(f"  AUTHENTICATION FAILED: AR3 verification failed")
                logger.error(f"    Received: {AR3.hex()[:32]}...")
                logger.error(f"    Expected: {AR3_expected.hex()[:32]}...")
                logger.error(f"  Stopping authentication - RSU challenge verification failed")
                return None, {}  # EXPLICIT FAILURE: m4_transmitted is None
            else:
                logger.info(f"  ✓ AR3 verification passed")
            
            # Compute SK_U = h(UID_k || a2 * AV1 || AR4)
            a2_AV1_point = uav.crypto_ecc.scalar_mult_point(uav.a2, uav.AV1_point)
            a2_AV1_bytes = a2_AV1_point.compressed_bytes
            
            SK_U = uav.crypto_hash.hash(uid_k, a2_AV1_bytes, AR4_bytes)
            logger.info(f"  Computed SK_U = h(UID_k || a2*AV1 || AR4)")
            
            # Compute AU4 = h(SK_U || UID_k || T4)
            timestamp4_bytes = uav.serializer.pack_timestamp(timestamp)
            AU4 = uav.crypto_hash.hash(SK_U, uid_k, timestamp4_bytes)
            logger.info(f"  Computed AU4 = h(SK_U || UID_k || T4)")
            
            # Create M4 transmitted message - exactly per paper: {AR1, AU1, AU4, T4}
            m4_transmitted = {
                'AR1': m3['AR1'],
                'AU1': m2['AU1'],
                'AU4': AU4,
                'timestamp': timestamp,  # T4
            }
            
            # Internal step state (not transmitted)
            m4_state = {
                'session_key': SK_U,
                'AR3': AR3,
                'AR4': AR4_bytes,
                'UID_k': uid_k,
            }
            
            logger.info(f"  M4 transmitted created (4 fields: AR1, AU1, AU4, T4)")
            logger.info(f"  Session key computed: {SK_U.hex()[:16]}...")
            return m4_transmitted, m4_state  # SUCCESS: m4_transmitted is not None
            
        except Exception as e:
            logger.error(f"Step 4 failed: {e}", exc_info=True)
            return None, {}  # EXPLICIT FAILURE: m4_transmitted is None
    
    def _vehicle_step5(
        self,
        vehicle: Vehicle,
        m4_transmitted: Dict,
        timestamp_window: float = 5.0
    ) -> Tuple[bool, Optional[bytes]]:
        """
        Step 5: Vehicle finalizes and derives session key.
        
        From paper:
        1. Receive M4 = {AR1, AU1, AU4, T4}
        2. Compute AR'₄ = a1 * AR1 (point multiplication)
        3. Compute SK_V = h(UID_k || a1 * AU1 || AR'₄)
        4. Compute AU'₄ = h(SK_V || UID_k || T4)
        5. Verify AU4 = AU'₄
        6. Assert SK_U == SK_V
        
        Args:
            vehicle: Vehicle instance
            m4_transmitted: Message M4 from UAV (transmitted format: {AR1, AU1, AU4, T4})
            timestamp_window: Allowed timestamp window
            
        Returns:
            Tuple of (success, session_key)
        """
        logger.info(f"Vehicle {vehicle.vehicle_id} Step 5: Finalize")
        
        try:
            # Check M4 timestamp (T4)
            current_time = time.time()
            if abs(current_time - m4_transmitted['timestamp']) > timestamp_window:
                logger.warning(f"  M4 Timestamp check failed")
                return False, None
            logger.info(f"  M4 Timestamp valid")
            
            # Receive M4 transmitted message (exactly 4 paper-specified fields)
            AR1_point = vehicle.crypto_ecc.point_from_compressed(m4_transmitted['AR1'])
            AU1_point = vehicle.crypto_ecc.point_from_compressed(m4_transmitted['AU1'])
            AU4 = m4_transmitted['AU4']
            
            # Vehicle tracks UID_k from its own protocol state (Step 1)
            # Vehicle does NOT depend on m4_state for UID_k (matches paper model)
            if not hasattr(vehicle, 'current_uav_id'):
                logger.error(f"  Vehicle missing UAV ID from Step 1 state")
                return False, None
            
            # Compute AR'₄ = a1 * AR1 (point multiplication)
            AR4_prime_point = vehicle.crypto_ecc.scalar_mult_point(vehicle.a1, AR1_point)
            AR4_prime_bytes = AR4_prime_point.compressed_bytes
            logger.info(f"  Computed AR'₄ = a1 * AR1")
            
            # Compute SK_V = h(UID_k || a1 * AU1 || AR'₄)
            # AU1 is received in M4 transmitted message (from Step 2b via M2 forwarding)
            a1_AU1_point = vehicle.crypto_ecc.scalar_mult_point(vehicle.a1, AU1_point)
            a1_AU1_bytes = a1_AU1_point.compressed_bytes
            
            # Use canonical UID_k encoding for consistent identity processing
            canonical_UID_k = vehicle.serializer.canonical_identity(vehicle.current_uav_id, 32)
            SK_V = vehicle.crypto_hash.hash(canonical_UID_k, a1_AU1_bytes, AR4_prime_bytes)

            logger.info(f"  Computed SK_V = h(UID_k || a1*AU1 || AR'₄)")
            
            # Compute AU'₄ = h(SK_V || UID_k || T4)
            timestamp4_bytes = vehicle.serializer.pack_timestamp(m4_transmitted['timestamp'])
            AU4_expected = vehicle.crypto_hash.hash(SK_V, canonical_UID_k, timestamp4_bytes)
            
            # Verify AU4 = AU'₄
            if AU4 != AU4_expected:
                logger.warning(f"  AU4 verification failed")
                return False, None
            logger.info(f"  AU4 verified")
            
            # Session key established
            logger.info(f"  Session key established: {SK_V.hex()[:16]}...")
            return True, SK_V
            
        except Exception as e:
            logger.error(f"Step 5 failed: {e}", exc_info=True)
            return False, None


# Logging setup
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format='%(name)s:%(levelname)s:%(message)s'
    )
    
    logger.info("UMAPE Corrected Implementation initialized")
