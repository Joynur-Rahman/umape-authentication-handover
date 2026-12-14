# Mathematical regression tests for UMAPE's P-256 implementation.

import unittest
from unittest.mock import patch

from fastecdsa.curve import P256
from fastecdsa.point import Point

from crypto_ecc import ECCPoint, UMAPEECCCrypto
from umape_corrected import TrustedAuthority, Vehicle, UAV


class TestECCGroupArithmetic(unittest.TestCase):
    def setUp(self):
        self.crypto = UMAPEECCCrypto()
        self.q = self.crypto.order
    def test_base_point_matches_scalar_one(self):
        self.assertEqual(
            self.crypto.base_point_G,
            self.crypto.scalar_mult_base_point(1)
        )
    def test_zero_base_scalar_is_identity(self):
        result = self.crypto.scalar_mult_base_point(0)
        self.assertTrue(result.is_infinity)
        self.assertTrue(self.crypto.point_is_valid(result))

    def test_zero_arbitrary_scalar_is_identity(self):
        point = self.crypto.scalar_mult_base_point(17)
        self.assertTrue(self.crypto.scalar_mult_point(0, point).is_infinity)

    def test_identity_is_additive_identity(self):
        point = self.crypto.scalar_mult_base_point(23)
        identity = ECCPoint(is_infinity=True)
        self.assertEqual(self.crypto.point_add(identity, point), point)
        self.assertEqual(self.crypto.point_add(point, identity), point)
        self.assertEqual(self.crypto.point_add(identity, identity), identity)
        with self.assertRaises(ValueError):
            self.crypto.point_add(identity, ECCPoint())

    def test_point_plus_inverse_is_identity(self):
        point = self.crypto.scalar_mult_base_point(1)
        inverse = self.crypto.scalar_mult_base_point(self.q - 1)
        self.assertTrue(self.crypto.point_add(point, inverse).is_infinity)

    def test_identity_cannot_be_serialized_as_protocol_public_key(self):
        identity = ECCPoint(is_infinity=True)
        with self.assertRaises(ValueError):
            _ = identity.compressed_bytes
        with self.assertRaises(ValueError):
            self.crypto.point_to_bytes(identity)

    def test_invalid_scalars_are_rejected(self):
        point = self.crypto.scalar_mult_base_point(3)
        for scalar in (-1, self.q, self.q + 1):
            with self.subTest(scalar=scalar):
                with self.assertRaises(ValueError):
                    self.crypto.scalar_mult_base_point(scalar)
                with self.assertRaises(ValueError):
                    self.crypto.scalar_mult_point(scalar, point)

    def test_scalar_q_minus_one_is_inverse_of_generator(self):
        generator = self.crypto.base_point_G
        inverse = self.crypto.scalar_mult_base_point(self.q - 1)
        self.assertTrue(self.crypto.point_add(generator, inverse).is_infinity)

    def test_scalar_generation_uses_unbiased_range_sampler(self):
        with patch("crypto_ecc.secrets.randbelow", return_value=4) as sampler:
            self.assertEqual(self.crypto.generate_scalar(), 5)
        sampler.assert_called_once_with(self.q - 1)


class TestECCArithmeticAgainstFastecdsa(unittest.TestCase):
    def setUp(self):
        self.crypto = UMAPEECCCrypto()
        self.q = self.crypto.order

    def to_fast_point(self, point):
        nums = point.public_key.public_numbers()
        return Point(nums.x, nums.y, P256)

    def assert_matches_fast_point(self, actual, expected):
        self.assertFalse(actual.is_infinity)
        nums = actual.public_key.public_numbers()
        self.assertEqual(nums.x, expected.x)
        self.assertEqual(nums.y, expected.y)

    def test_point_addition_matches_fastecdsa(self):
        point_a = self.crypto.scalar_mult_base_point(17)
        point_b = self.crypto.scalar_mult_base_point(29)
        actual = self.crypto.point_add(point_a, point_b)
        expected = self.to_fast_point(point_a) + self.to_fast_point(point_b)
        self.assert_matches_fast_point(actual, expected)

    def test_point_doubling_matches_fastecdsa(self):
        point = self.crypto.scalar_mult_base_point(37)
        fast_point = self.to_fast_point(point)
        actual = self.crypto.point_add(point, point)
        self.assert_matches_fast_point(actual, fast_point + fast_point)

    def test_arbitrary_point_multiplication_matches_fastecdsa(self):
        point = self.crypto.scalar_mult_base_point(43)
        expected = 59 * self.to_fast_point(point)
        actual = self.crypto.scalar_mult_point(59, point)
        self.assert_matches_fast_point(actual, expected)

    def test_scalar_multiplication_composition(self):
        a, b = 101, 211
        point_a = self.crypto.scalar_mult_base_point(a)
        actual = self.crypto.scalar_mult_point(b, point_a)
        expected = self.crypto.scalar_mult_base_point((a * b) % self.q)
        self.assertEqual(actual, expected)

    def test_point_addition_matches_scalar_addition(self):
        a, b = 19, 47
        point_a = self.crypto.scalar_mult_base_point(a)
        point_b = self.crypto.scalar_mult_base_point(b)
        self.assertEqual(
            self.crypto.point_add(point_a, point_b),
            self.crypto.scalar_mult_base_point((a + b) % self.q),
        )

    def test_point_addition_is_commutative(self):
        point_a = self.crypto.scalar_mult_base_point(13)
        point_b = self.crypto.scalar_mult_base_point(31)
        self.assertEqual(
            self.crypto.point_add(point_a, point_b),
            self.crypto.point_add(point_b, point_a),
        )


class TestUMAPEAV2ScalarReduction(unittest.TestCase):
    def setUp(self):
        self.ta = TrustedAuthority()
        self.ta.setup_phase()
        self.ta.register_rsu("rsu-1")
        self.ta.register_uav("uav-1", "rsu-1")
        registration = self.ta.register_vehicle("vehicle-1", "pw")
        self.vehicle = Vehicle("vehicle-1", "pw", registration)
        self.uav = UAV("uav-1", self.ta.registered_uavs["uav-1"])
        self.uav.register_vehicle_credential(
            "vehicle-1",
            self.ta.registered_vehicles["vehicle-1"]["A3_point"],
        )
        self.q = self.vehicle.crypto_ecc.order

    def make_m1_with_av2(self, av2_integer, a1=None):
        digest = av2_integer.to_bytes(32, "big")
        with patch.object(self.vehicle.crypto_hash, "hash", return_value=digest):
            if a1 is None:
                return self.vehicle.initiate_authentication("uav-1")
            with patch.object(
                self.vehicle.crypto_ecc, "generate_scalar", return_value=a1
            ):
                return self.vehicle.initiate_authentication("uav-1")

    def test_digest_larger_than_q_is_reduced_mod_q(self):
        m1 = self.make_m1_with_av2(self.q + 7)
        self.assertTrue(self.uav.verify_vehicle(m1, "vehicle-1", 5.0))

    def test_digest_equal_to_q_reduces_to_zero(self):
        m1 = self.make_m1_with_av2(self.q)
        self.assertTrue(self.uav.verify_vehicle(m1, "vehicle-1", 5.0))

    def test_zero_av3_is_verified_using_group_identity(self):
        c = self.ta.registered_vehicles["vehicle-1"]["c"]
        av2 = (-c * pow(2, -1, self.q)) % self.q
        m1 = self.make_m1_with_av2(av2, a1=2)
        self.assertEqual(int.from_bytes(m1["AV3"], "big"), 0)
        self.assertTrue(self.uav.verify_vehicle(m1, "vehicle-1", 5.0))


if __name__ == "__main__":
    unittest.main()
