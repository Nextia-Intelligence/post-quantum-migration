# Change record: CNSA 2.0-style TLS profile for a test server

Action 2 of NSA's advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956) ends with "Validating the
resulting server configuration and documenting the change". This file is the "documenting" part for lab 8.6.
Fill in every TODO (exercise 8, part B). Keep it short: someone else must be able to review and roll back the change.

## What changed

| Setting | Before (web profile) | After (CNSA 2.0-style) |
|---|---|---|
| TLS versions | TLS 1.2 and 1.3 | TODO |
| Cipher suites (TLS 1.3) | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | TODO |
| Key-exchange groups | X25519MLKEM768, X25519, P-256, P-384 | TODO |
| Signature algorithms | ML-DSA-87, ECDSA P-384, ECDSA P-256, Ed25519 | TODO |
| Certificate | ECDSA P-384, SHA-384 | unchanged (see "Not covered") |

File: `labs/s08/cnsa/cnsa2.cnf`, section `[tls_profile]`.

## Why

TODO: one or two sentences. Who needs this profile, and why the public Harbor Ledger API keeps the web profile.

## Validation

Command: `make lab-8.6`. Result (the last line of the output): TODO

Full output: `state/s08/cnsa/validation.txt`.

## Who is affected

TODO: which clients can no longer connect (look at the checks that are refused).

## Not covered

TODO: what this profile does not do yet (hint: the certificate).

## Roll back

TODO: how to go back to the previous settings.
