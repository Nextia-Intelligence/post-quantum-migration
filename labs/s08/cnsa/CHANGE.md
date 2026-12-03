# Change record: CNSA 2.0-style TLS profile for a test server

Action 2 of NSA's advisory "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956) ends with "Validating the
resulting server configuration and documenting the change". This file is the "documenting" part for lab 8.6.

## What changed

| Setting | Before (web profile) | After (CNSA 2.0-style) |
|---|---|---|
| TLS versions | TLS 1.2 and 1.3 | TLS 1.3 only |
| Cipher suites (TLS 1.3) | AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM | TLS_AES_256_GCM_SHA384 only |
| Key-exchange groups | X25519MLKEM768, X25519, P-256, P-384 | MLKEM1024, then SecP384r1MLKEM1024 (RFC 10024) |
| Signature algorithms | ML-DSA-87, ECDSA P-384, ECDSA P-256, Ed25519 | ML-DSA-87, then ECDSA P-384 with SHA-384 |
| Certificate | ECDSA P-384, SHA-384 | unchanged (see "Not covered") |

File: `labs/s08/cnsa/cnsa2.cnf`, section `[tls_profile]`.

## Why

CNSA 2.0 applies to national security systems and the suppliers that sell to them: ML-KEM-1024 for key
establishment, AES-256 and SHA-384, no X25519 or P-256. Harbor Ledger's public API keeps the web profile
(X25519MLKEM768 with an X25519 fallback), because browsers do not offer ML-KEM-1024 and would be refused.

## Validation

Command: `make lab-8.6`. Result (the last line of the output): Result: 11 of 11 checks pass.

Full output: `state/s08/cnsa/validation.txt`.

## Who is affected

Every client that does not offer ML-KEM-1024 with TLS 1.3 and AES-256-GCM: today's browsers and OpenSSL's default
client (X25519MLKEM768, X25519), clients with only classical groups (X25519, P-256, P-384), ML-KEM-768 clients, and
TLS 1.2 clients. They get a handshake failure (or "protocol version" for TLS 1.2).

## Not covered

The certificate is still ECDSA P-384 (CNSA 1.0). CNSA 2.0 wants ML-DSA-87 certificates from an ML-DSA PKI
(section 7.2); the profile already lists mldsa87 first, so only the certificate has to change. Session resumption,
0-RTT and client certificates are not tested here.

## Roll back

Restore the previous `[tls_profile]` lines from Git (`git checkout <previous commit> -- labs/s08/cnsa/cnsa2.cnf`)
and restart the server. Nothing else depends on this file.
