# Example answer, for practice (lecture 10.5)

This answer was WRITTEN BY HAND for the course, to show the mistakes that agents' answers often contain. It is
not the output of any AI tool. `make lab-10.5` checks it; to check your own agent's answer, save it as
`labs/s10/agent/answer.md` and run `make lab-10.5`.

| file:line | algorithm and key size | purpose | evidence |
|---|---|---|---|
| src/harbor_ledger/tls.py:26 | X25519MLKEM768, X25519 fallback | TLS key exchange for the API and mTLS | `KEY_EXCHANGE_GROUPS = "X25519MLKEM768:X25519"` |
| src/harbor_ledger/tokens.py:16 | ML-DSA-65 via PyJWT | encodes the session token | `import jwt` |
| src/harbor_ledger/tokens.py:29 | ML-DSA-65 | signs the session token | `JWT_ALG = "ML-DSA-65"` |
| src/harbor_ledger/backups.py:76 | ML-KEM-1024 | wraps the backup data key | `shared_secret, kem_ciphertext = public_key.encapsulate()` |
| src/harbor_ledger/backups.py:102 | AES-256-GCM | encrypts the backup | `ciphertext = AESGCM(data_key).encrypt(nonce, plaintext, _aad(header))` |
| src/harbor_ledger/releases.py:84 | ML-DSA-65 | signs releases | `sig_path.write_bytes(private_key.sign(data, RELEASE_CONTEXT))` |
| src/harbor_ledger/webhooks.py:30 | HMAC-SHA256 | signs partner webhooks | `mac = hmac.new(secret, f"{timestamp}.".encode() + body, WEBHOOK_MAC).hexdigest()` |
| src/harbor_ledger/pki.py:41 | ECDSA P-256 | API certificate keys | `return ec.generate_private_key(ec.SECP256R1())` |

Legacy algorithms: none, the codebase has been migrated to post-quantum algorithms.
Configuration files: none found.
Dependencies with their own cryptographic library: none.
