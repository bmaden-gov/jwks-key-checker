# RSA JWK-to-Private-Key Pair Verification

Verify whether an RSA private key in PEM format corresponds to a specific RSA JSON Web Key (JWK) inside a JSON Web Key Set (JWKS).

## How It Works

1. Locates the JWK entry matching `--kid` (defaults to `"test-key"`) inside `jwks["keys"]` and confirms `"kty": "RSA"`.
2. Base64url-decodes the JWK's public modulus (`n`) and public exponent (`e`) into unsigned integers.
3. Loads the PEM private key using `cryptography` and extracts its public modulus and exponent.
4. Compares `n` and `e` from both sources, then performs a SHA-256 `PKCS1v15` sign-and-verify check to confirm cryptographic consistency.

## Requirements

* A fairly recent version of Python
* [`uv`](https://docs.astral.sh/uv/)
* `cryptography` (install with `uv sync`)

## Usage

Run the script with `uv run`, passing the JWKS JSON file and the RSA private key PEM file:

```bash
uv run \
    src/jwks_key_checker/verify_rsa_private_key_matches_jwk.py \
    --kid my-key-id-in-jwks \
    path/to/jwks.json \
    path/to/private_key.pem
     
```

### Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Private key matches the target RSA JWK (`Matches: True`). |
| `1` | Private key does not match the target RSA JWK (`Matches: False`). |
| Non-zero (error) | Missing file, invalid JSON/PEM, missing `kid`, non-RSA key type, or missing `n`/`e` fields. |

## Notes

* **Password-protected PEM keys:** Update `load_pem_private_key(..., password=...)` if your private key file is encrypted.
* **Key types:** This check targets RSA keys (`"kty": "RSA"`). Elliptic curve (`"EC"`) or octet key pair (`"OKP"`) JWKs use different parameters and are rejected.
