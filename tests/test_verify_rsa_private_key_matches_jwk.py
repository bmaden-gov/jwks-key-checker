import base64
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)

from jwks_key_checker.verify_rsa_private_key_matches_jwk import (
    private_key_matches_jwks,
)


def _int_to_base64url(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_key(kid: str) -> tuple[dict, bytes]:
    """Return (jwk, private_key_pem) for a freshly generated RSA key."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": kid,
        "n": _int_to_base64url(numbers.n),
        "e": _int_to_base64url(numbers.e),
    }
    pem = private_key.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )
    return jwk, pem


class KidSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jwk_a, cls.pem_a = _make_key("key-a")
        cls.jwk_b, cls.pem_b = _make_key("key-b")

    def test_single_key_without_kid_succeeds(self):
        jwks = {"keys": [self.jwk_a]}
        self.assertTrue(private_key_matches_jwks(jwks, self.pem_a))

    def test_single_key_without_kid_wrong_private_key_returns_false(self):
        jwks = {"keys": [self.jwk_a]}
        self.assertFalse(private_key_matches_jwks(jwks, self.pem_b))

    def test_single_key_with_matching_kid_succeeds(self):
        jwks = {"keys": [self.jwk_a]}
        self.assertTrue(private_key_matches_jwks(jwks, self.pem_a, kid="key-a"))

    def test_single_key_with_nonmatching_kid_fails(self):
        jwks = {"keys": [self.jwk_a]}
        with self.assertRaisesRegex(ValueError, "kid='other' not found"):
            private_key_matches_jwks(jwks, self.pem_a, kid="other")

    def test_multiple_keys_without_kid_fails(self):
        jwks = {"keys": [self.jwk_a, self.jwk_b]}
        with self.assertRaisesRegex(ValueError, "--kid") as ctx:
            private_key_matches_jwks(jwks, self.pem_a)
        message = str(ctx.exception)
        self.assertIn("2 keys", message)
        self.assertIn("'key-a'", message)
        self.assertIn("'key-b'", message)

    def test_multiple_keys_with_matching_kid_succeeds(self):
        jwks = {"keys": [self.jwk_a, self.jwk_b]}
        self.assertTrue(private_key_matches_jwks(jwks, self.pem_b, kid="key-b"))

    def test_empty_jwks_fails(self):
        for jwks in ({"keys": []}, {}):
            with self.subTest(jwks=jwks):
                with self.assertRaisesRegex(ValueError, "no keys"):
                    private_key_matches_jwks(jwks, self.pem_a)

    def test_empty_jwks_with_kid_fails(self):
        with self.assertRaisesRegex(ValueError, "no keys"):
            private_key_matches_jwks({"keys": []}, self.pem_a, kid="key-a")


if __name__ == "__main__":
    unittest.main()
