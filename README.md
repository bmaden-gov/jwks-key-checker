# RSA JWK-to-Private-Key Pair Verification

Verify whether an RSA private key in PEM format corresponds to a specific RSA JSON Web Key (JWK) inside a JSON Web Key Set (JWKS).

## How It Works

1. Selects the JWK to check inside the JWKS:
   * If `--kid` is given, uses the JWK with that key ID (an error if none matches).
   * If `--kid` is omitted and the JWKS contains exactly one key, uses that key.
   * If `--kid` is omitted and the JWKS contains several keys, exits with an error asking for `--kid`.
2. Loads the PEM private key.
3. Performs sign-and-verify to confirm the JWK is derived from the private key.

## Requirements

* A fairly recent version of Python
* [`uv`](https://docs.astral.sh/uv/)

## Usage

Run the script with `uv run`, passing the JWKS JSON file and the RSA private key PEM file:

```bash
uv run \
    src/jwks_key_checker/verify_rsa_private_key_matches_jwk.py \
    --kid my-key-id-in-jwks \
    path/to/jwks.json \
    path/to/private_key.pem
     
```

`--kid` can be left out when the JWKS contains only one key.

## Tests

```bash
uv run python -m unittest discover -s tests
```

## Output

For a successful verification, meaning this is the correct private key for the JWK:

```
Matches: True
```

If they do not match, the final line of the output will be:

```
Matches: False
```

## Notes

* **Password-protected PEM keys:** If your private key is encrypted, either decrypt it before running or update the script to pass your password to `load_pem_private_key(..., password=...)`.
* **Key types:** This only works with RSA keys (`"kty": "RSA"`).  Other key types are not supported.
