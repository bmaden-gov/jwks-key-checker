import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key


def base64url_decode_to_int(b64url_str: str) -> int:
    """Decode a base64url-encoded string (with or without padding) to an unsigned int."""
    padded = b64url_str + "=" * (-len(b64url_str) % 4)
    raw_bytes = base64.urlsafe_b64decode(padded)
    return int.from_bytes(raw_bytes, byteorder="big", signed=False)


def find_jwk_by_kid(jwks: dict, kid: str) -> dict:
    """Return the JWK matching the given kid."""
    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            return key
    raise ValueError(f"Key with kid={kid!r} not found in JWKS.")


def select_jwk(jwks: dict, kid: str | None = None) -> dict:
    """Return the JWK to check.

    If kid is given, it must match a key. If kid is omitted, the JWKS must
    contain exactly one key, which is selected automatically.
    """
    keys = jwks.get("keys", [])
    if not keys:
        raise ValueError("JWKS contains no keys.")

    if kid is not None:
        return find_jwk_by_kid(jwks, kid)

    if len(keys) > 1:
        available = ", ".join(repr(key.get("kid")) for key in keys)
        raise ValueError(
            f"JWKS contains {len(keys)} keys; specify which one to check with "
            f"--kid. Available kids: {available}."
        )

    return keys[0]


def private_key_matches_jwks(
    jwks_data: dict, private_key_pem: bytes, kid: str | None = None
) -> bool:
    """Return True if private_key_pem corresponds to the selected RSA JWK.

    If kid is omitted, the JWKS must contain exactly one key.
    """
    jwk = select_jwk(jwks_data, kid)

    if jwk.get("kty") != "RSA":
        raise ValueError(f"Expected RSA JWK (kty='RSA'), got kty={jwk.get('kty')!r}.")

    if "n" not in jwk or "e" not in jwk:
        raise ValueError("RSA JWK is missing required 'n' or 'e' parameters.")

    jwk_n = base64url_decode_to_int(jwk["n"])
    jwk_e = base64url_decode_to_int(jwk["e"])

    private_key = load_pem_private_key(
        private_key_pem,
        password=None,  # Pass bytes if the PEM is encrypted
    )
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TypeError("Loaded PEM key is not an RSA private key.")

    pub_numbers = private_key.public_key().public_numbers()
    if (pub_numbers.n != jwk_n) or (pub_numbers.e != jwk_e):
        return False

    # Sign with private key and verify with JWK public key
    jwk_public_key = rsa.RSAPublicNumbers(e=jwk_e, n=jwk_n).public_key()
    message = b"key-pair-verification-check"
    signature = private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    jwk_public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())

    return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify whether an RSA private key matches a JWK in a JWKS file."
    )
    parser.add_argument("jwks_file", type=Path, help="Path to the JWKS JSON file")
    parser.add_argument(
        "private_key_file", type=Path, help="Path to the RSA private key PEM file"
    )
    parser.add_argument(
        "--kid",
        default=None,
        help="Key ID to look up in the JWKS (optional if the JWKS contains exactly one key)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    jwks_data = json.loads(args.jwks_file.read_text(encoding="utf-8"))
    private_key_pem = args.private_key_file.read_bytes()

    matches = private_key_matches_jwks(jwks_data, private_key_pem, kid=args.kid)
    print("Matches:", matches)
    return 0 if matches else 1


if __name__ == "__main__":
    raise SystemExit(main())
