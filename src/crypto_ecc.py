"""
UMAPE: Elliptic Curve Cryptography Module

Implements genuine ECC operations using NIST P-256 (secp256r1).
Provides:
- Scalar multiplication: k * G
- Point addition: P + Q
- Point multiplication: k * P
- Point serialization/deserialization
- Point validation
- Secure scalar generation

This module replaces all hash-based approximations with real ECC.
"""

import secrets
import struct
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import logging
from fastecdsa.curve import P256
from fastecdsa.point import Point

logger = logging.getLogger(__name__)


class ECCPoint:
    # Wrapper for finite P-256 points and the internal group identity.
    def __init__(self, public_key=None, compressed_bytes=None, is_infinity=False):
        if is_infinity and public_key is not None:
            raise ValueError("The point at infinity cannot have a public key")
        self.public_key = public_key
        self._compressed_bytes = compressed_bytes
        self.is_infinity = bool(is_infinity)

    @property
    def compressed_bytes(self):
        if self.is_infinity:
            raise ValueError("The point at infinity has no SEC1 public-key encoding")
        if self._compressed_bytes is None and self.public_key:
            self._compressed_bytes = self.public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.CompressedPoint,
            )
        return self._compressed_bytes

    @property
    def uncompressed_bytes(self):
        if self.is_infinity:
            raise ValueError("The point at infinity has no SEC1 public-key encoding")
        if self.public_key:
            return self.public_key.public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )
        return None

    def __eq__(self, other):
        if not isinstance(other, ECCPoint):
            return False
        if self.is_infinity or other.is_infinity:
            return self.is_infinity and other.is_infinity
        if self.public_key is None or other.public_key is None:
            return False
        return self.compressed_bytes == other.compressed_bytes

    def __repr__(self):
        if self.is_infinity:
            return "ECCPoint(INFINITY)"
        return f"ECCPoint({self.compressed_bytes.hex()[:16]}...)"


class UMAPEECCCrypto:
    """
    UMAPE elliptic curve cryptography using NIST P-256.
    
    Provides all ECC operations needed for the protocol.
    """
    
    def __init__(self):
        """Initialize ECC with NIST P-256 parameters."""
        self.curve = ec.SECP256R1()
        self.backend = default_backend()
        
        # NIST P-256 parameters
        self.p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
        self.order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        
        # Base point G (from NIST spec, stored as compressed)
        self._base_point_compressed = bytes.fromhex(
            "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        )
        
        logger.info("UMAPE ECC Crypto initialized with NIST P-256")
    
    @property
    def base_point_G(self) -> ECCPoint:
        """Get the base point G."""
        # Load the compressed point
        try:
            # Use compressed point directly (more reliable)
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve,
                self._base_point_compressed
            )
            return ECCPoint(public_key, self._base_point_compressed)
        except Exception as e:
            logger.error(f"Failed to load base point: {e}")
            raise
    
    def generate_scalar(self) -> int:
        # Uniformly sample from [1, q-1], avoiding modulo-reduction bias.
        return secrets.randbelow(self.order - 1) + 1

    def generate_scalar_bytes(self) -> bytes:
        """
        Generate a cryptographically secure random scalar and return as bytes.
        
        Returns:
            Random scalar as 32-byte big-endian integer
        """
        scalar = self.generate_scalar()
        return scalar.to_bytes(32, byteorder='big')
    
    def scalar_mult_base_point(self, scalar: int) -> ECCPoint:
        if not isinstance(scalar, int) or not (0 <= scalar < self.order):
            raise ValueError(f"Scalar {scalar} out of range [0, {self.order-1}]")
        if scalar == 0:
            return ECCPoint(is_infinity=True)
        try:
            private_key = ec.derive_private_key(scalar, self.curve, self.backend)
            return ECCPoint(private_key.public_key())
        except Exception as e:
            logger.error(f"Scalar multiplication failed: {e}")
            raise

    def scalar_mult_point(self, scalar: int, point: ECCPoint) -> ECCPoint:
        if not isinstance(scalar, int) or not (0 <= scalar < self.order):
            raise ValueError(f"Scalar {scalar} out of range [0, {self.order-1}]")
        if not isinstance(point, ECCPoint):
            raise ValueError("Invalid point")
        if scalar == 0 or point.is_infinity:
            return ECCPoint(is_infinity=True)
        if point.public_key is None:
            raise ValueError("Invalid point")

        try:
            numbers = point.public_key.public_numbers()
            fast_point = Point(numbers.x, numbers.y, P256)
            result = scalar * fast_point
            if getattr(result, "x", None) is None or getattr(result, "y", None) is None:
                return ECCPoint(is_infinity=True)

            encoded = (
                b"\x04"
                + result.x.to_bytes(32, "big")
                + result.y.to_bytes(32, "big")
            )
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve, encoded
            )
            return ECCPoint(public_key)
        except Exception as e:
            logger.error(f"Point scalar multiplication failed: {e}")
            raise

    def point_add(self, point1: ECCPoint, point2: ECCPoint) -> ECCPoint:
        if not isinstance(point1, ECCPoint):
            raise ValueError("Invalid point1")
        if not isinstance(point2, ECCPoint):
            raise ValueError("Invalid point2")
        if not point1.is_infinity and point1.public_key is None:
            raise ValueError("Invalid point1")
        if not point2.is_infinity and point2.public_key is None:
            raise ValueError("Invalid point2")
        if point1.is_infinity:
            return point2
        if point2.is_infinity:
            return point1

        try:
            p1 = point1.public_key.public_numbers()
            p2 = point2.public_key.public_numbers()
            result_x, result_y = self._point_add(p1.x, p1.y, p2.x, p2.y)
            if result_x is None or result_y is None:
                return ECCPoint(is_infinity=True)
            result_numbers = ec.EllipticCurvePublicNumbers(
                result_x, result_y, self.curve
            )
            return ECCPoint(result_numbers.public_key(self.backend))
        except Exception as e:
            logger.error(f"Point addition failed: {e}")
            raise

    def _point_double(
        self, x: int, y: int
    ) -> Tuple[Optional[int], Optional[int]]:
        p = self.p
        if y % p == 0:
            return None, None
        # P-256 has curve parameter a = -3.
        numerator = (3 * x * x - 3) % p
        denominator = (2 * y) % p
        slope = (numerator * pow(denominator, -1, p)) % p
        x_new = (slope * slope - 2 * x) % p
        y_new = (slope * (x - x_new) - y) % p
        return x_new, y_new

    def _point_add(
        self,
        x1: Optional[int], y1: Optional[int],
        x2: Optional[int], y2: Optional[int],
    ) -> Tuple[Optional[int], Optional[int]]:
        p = self.p
        if x1 is None or y1 is None:
            return x2, y2
        if x2 is None or y2 is None:
            return x1, y1

        if x1 == x2:
            if y1 == y2:
                return self._point_double(x1, y1)
            if (y1 + y2) % p == 0:
                return None, None
            raise ValueError("Invalid points with equal x-coordinate")

        numerator = (y2 - y1) % p
        denominator = (x2 - x1) % p
        slope = (numerator * pow(denominator, -1, p)) % p
        x_new = (slope * slope - x1 - x2) % p
        y_new = (slope * (x1 - x_new) - y1) % p
        return x_new, y_new

    def point_from_compressed(self, compressed_bytes: bytes) -> ECCPoint:
        """
        Reconstruct an ECCPoint from compressed bytes (33 bytes for P-256).
        
        Args:
            compressed_bytes: 33-byte compressed point
            
        Returns:
            ECCPoint
            
        Raises:
            ValueError: If point invalid
        """
        if len(compressed_bytes) != 33:
            raise ValueError(f"Compressed point must be 33 bytes, got {len(compressed_bytes)}")
        
        try:
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve, compressed_bytes
            )
            # Don't cache the input bytes - let the property regenerate from public_key
            # to ensure consistency
            return ECCPoint(public_key, None)
        except Exception as e:
            logger.error(f"Failed to load point from compressed bytes: {e}")
            raise ValueError(f"Invalid compressed point: {e}")
    
    def point_from_uncompressed(self, uncompressed_bytes: bytes) -> ECCPoint:
        """
        Reconstruct an ECCPoint from uncompressed bytes (65 bytes for P-256).
        
        Args:
            uncompressed_bytes: 65-byte uncompressed point
            
        Returns:
            ECCPoint
            
        Raises:
            ValueError: If point invalid
        """
        if len(uncompressed_bytes) != 65:
            raise ValueError(f"Uncompressed point must be 65 bytes, got {len(uncompressed_bytes)}")
        
        try:
            public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                self.curve, uncompressed_bytes
            )
            # Don't cache - let property regenerate
            return ECCPoint(public_key, None)
        except Exception as e:
            logger.error(f"Failed to load point from uncompressed bytes: {e}")
            raise ValueError(f"Invalid uncompressed point: {e}")
    
    def point_is_valid(self, point: ECCPoint) -> bool:
        if not isinstance(point, ECCPoint):
            return False
        if point.is_infinity:
            return True
        if point.public_key is None:
            return False
        try:
            _ = point.public_key.public_numbers()
            return True
        except Exception:
            return False

    def scalar_to_bytes(self, scalar: int, length: int = 32) -> bytes:
        """
        Convert scalar to bytes.
        
        Args:
            scalar: Integer scalar
            length: Output length in bytes (default 32 for P-256)
            
        Returns:
            Scalar as big-endian bytes
        """
        if scalar < 0 or scalar >= (1 << (length * 8)):
            raise ValueError(f"Scalar out of range for {length} bytes")
        return scalar.to_bytes(length, byteorder='big')
    
    def bytes_to_scalar(self, data: bytes) -> int:
        """
        Convert bytes to scalar.
        
        Args:
            data: Bytes to convert
            
        Returns:
            Scalar as integer
        """
        return int.from_bytes(data, byteorder='big')
    
    def point_to_bytes(self, point: ECCPoint, compressed: bool = True) -> bytes:
        if not isinstance(point, ECCPoint):
            raise ValueError("Expected an ECCPoint")
        if point.is_infinity:
            raise ValueError(
                "The point at infinity cannot be serialized as a protocol public key"
            )
        return point.compressed_bytes if compressed else point.uncompressed_bytes

    def bytes_to_point(self, data: bytes) -> ECCPoint:
        """
        Deserialize bytes to ECCPoint.
        
        Args:
            data: Serialized point (33 bytes compressed or 65 bytes uncompressed)
            
        Returns:
            ECCPoint
        """
        if len(data) == 33:
            return self.point_from_compressed(data)
        elif len(data) == 65:
            return self.point_from_uncompressed(data)
        else:
            raise ValueError(f"Invalid point size: {len(data)} bytes")


# Test/demonstration
if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    crypto = UMAPEECCCrypto()
    
    # Test 1: Scalar multiplication with base point
    print("\n=== Test 1: Scalar multiplication with base point ===")
    scalar1 = crypto.generate_scalar()
    point1 = crypto.scalar_mult_base_point(scalar1)
    print(f"Scalar: {scalar1}")
    print(f"Point (compressed): {point1.compressed_bytes.hex()}")
    
    # Test 2: Scalar multiplication with arbitrary point
    print("\n=== Test 2: Scalar multiplication with arbitrary point ===")
    scalar2 = crypto.generate_scalar()
    scalar3 = crypto.generate_scalar()
    point2 = crypto.scalar_mult_base_point(scalar2)
    point3 = crypto.scalar_mult_point(scalar3, point2)
    print(f"P = {scalar2} * G")
    print(f"Q = {scalar3} * P")
    print(f"Q (compressed): {point3.compressed_bytes.hex()}")
    
    # Test 3: Point addition
    print("\n=== Test 3: Point addition ===")
    point_a = crypto.scalar_mult_base_point(5)
    point_b = crypto.scalar_mult_base_point(7)
    point_sum = crypto.point_add(point_a, point_b)
    print(f"5*G + 7*G (compressed): {point_sum.compressed_bytes.hex()}")
    
    # Test 4: Serialization/deserialization
    print("\n=== Test 4: Point serialization/deserialization ===")
    original = crypto.scalar_mult_base_point(42)
    compressed = original.compressed_bytes
    restored = crypto.point_from_compressed(compressed)
    print(f"Original == Restored: {original == restored}")
    
    print("\nAll ECC tests completed successfully")
