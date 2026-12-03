# Harbor Ledger: post-quantum migration

The code for the course *Post-Quantum Cryptography for Developers*. Harbor Ledger is a small invoicing
service. It keeps invoices and payment records for ten years, so anything recorded from its traffic or
backups today must stay secret long after a large quantum computer could exist.

Harbor Ledger starts with classical cryptography everywhere (tag `s00`). During the course you find each use,
rank it, and move it to post-quantum or hybrid algorithms. Section 6 moved the backups to ML-KEM. Since section 11,
every algorithm comes from one file, `config/crypto-policy.toml`, and `make crypto-check` fails on a weak one.
Section 12 orders the work that is left, checks the libraries and tools it depends on (`make deps-check`), and
rolls changes out behind a flag in the policy file. Section 13, the capstone, does that work: every v1 backup is
upgraded, the ES256 transition ends, the internal mTLS chain and the admin SSH keys move to ML-DSA, and `make
capstone` verifies the whole system. What is left is a watch list of three entries that wait for clients, customers,
public CAs and browsers, each with a review date.

All companies, people and domains in this project are fictional.

## What you need

- Docker (Docker Desktop on macOS and Windows), about 600 MB of disk for the image.
- `make` and Git.

The lab image has OpenSSL 3.5 LTS, OpenSSH 10, Python 3.12 and pyca/cryptography with ML-KEM and ML-DSA.
macOS ships LibreSSL as `/usr/bin/openssl`, which has no post-quantum algorithms, so the image is how
everyone gets the same output as the videos. Versions and sources: [VERSIONS.md](VERSIONS.md).

## Set up (3 commands)

```
make build    # once, a few minutes (OpenSSL and OpenSSH are built from source)
make check    # tool versions; ends with "Environment OK"
make test     # all tests pass
```

Then:

```
make demo     # Harbor Ledger end to end: TLS, mTLS, tokens, release signing, backups, webhooks
make smoke    # ML-KEM and ML-DSA in the OpenSSL CLI and in Python
make serve    # run it yourself: https://127.0.0.1:8443/health (Ctrl+C to stop)
make shell    # a shell in the image; try `harbor --help` and `openssl version`
```

Each `make` target starts a container and removes it when it finishes. Your files stay in this folder;
keys, captures and backups go to `state/` (not in Git; `make clean` deletes it).

## Harbor Ledger

| Part | Cryptography today | Where |
|---|---|---|
| Public API (HTTPS) | TLS 1.3, hybrid X25519MLKEM768 key exchange (X25519 fallback) since section 8, ECDSA P-256 certificate | `src/harbor_ledger/tls.py`, `pki.py` |
| Service to service | mTLS to the payments service, hybrid key exchange, ML-DSA-65 certificates since section 13 (RSA-2048 before) | `tls.py`, `pki.py`, `services.py`, `rotation.py` |
| Session tokens | JWT signed with ML-DSA-65 (section 7); ES256 refused since section 13 | `tokens.py` |
| Release signing | ML-DSA-65 with a context string (section 7), plus a legacy RSA-3072 PSS signature (watch list) | `releases.py` |
| Backups | AES-256-GCM, data key wrapped with ML-KEM-768 (HKDF-SHA256, AES key wrap); v1 (RSA-OAEP) backups upgraded and refused since section 13 | `backups.py` |
| Partner webhooks | HMAC-SHA256 | `webhooks.py` |
| Admin access | SSH, OpenSSH's default mlkem768x25519-sha256 key exchange since section 8, ssh-mldsa44-ed25519 host and user keys since section 13 | `ssh/sshd_config`, `ssh/ssh_config` |

Every cryptographic choice is marked with a `CRYPTO:` comment: `grep -rn "CRYPTO:" src ssh`. Since section 11 the
choices themselves are in `config/crypto-policy.toml` (`harbor policy` prints them), and `config/crypto-rules.toml`
says what is allowed, with an expiry date for every legacy use. `config/crypto-deps.toml` (section 12) lists the
versions and post-quantum capabilities Harbor Ledger needs from OpenSSL, Python's ssl module, pyca/cryptography and
OpenSSH; the `[rollout]` section of the policy is a flag that rolls a TLS group change out to a share of connections.

```
src/harbor_ledger/
  __main__.py     the harbor command (bin/harbor)
  crypto_policy.py  reads config/crypto-policy.toml: every algorithm name -> the code that implements it
  rotation.py     rotation without downtime: token key, API certificate, internal mTLS chain (publish, switch, retire)
  data.py         invoices INV-2041 to INV-2043, payments, users, partners
  pki.py          test certificate authorities and every key (harbor setup)
  tls.py          TLS settings for the API and the payments service
  services.py     the public API (port 8443) and the payments service (port 9443, mTLS)
  tokens.py       JWT session tokens
  releases.py     release build and signing
  backups.py      encrypted backups
  webhooks.py     signed partner webhooks
config/           crypto-policy.toml (the choices, and the rollout flag), crypto-rules.toml (what is allowed, legacy
                  entries) and crypto-deps.toml (what we need from the libraries and tools)
ssh/              admin SSH server and client settings
scripts/          what the make targets run
labs/smoke/       ML-KEM and ML-DSA smoke checks (make smoke)
labs/s03/         lab 3.6 (tls-handshake) and lab 3.7 (crypto-basics)
labs/s05/         lab 5.9 (sizes and speed)
labs/s06/         labs 6.1 to 6.4 (ML-KEM in the CLI and Python, a hybrid by hand, the backup migration)
labs/s07/         labs 7.1 to 7.4 (ML-DSA, a post-quantum test PKI, tokens, release signing) and exercise 7
labs/s08/         labs 8.1 to 8.6 (hybrid TLS, post-quantum SSH, a CNSA 2.0-style profile)
labs/s09/         labs 9.3 (Python), 9.6 (container images) and 9.8 (a hybrid-TLS proxy in front of Harbor Ledger)
labs/s10/         labs 10.2 to 10.5: scanner image, Semgrep rules, scans, CBOM builder, agent-answer checker
cbom/             Harbor Ledger's CBOM (CycloneDX 1.7), built by make lab-10.4
labs/s11/         labs 11.1 to 11.4 (identifiers, the policy file, the crypto check, rotation)
labs/s12/         labs 12.1 to 12.3 (the backlog, the dependency check in two images, a rollout behind a flag)
labs/s13/         the capstone: the four backlog items (backups, tokens, mTLS, SSH) and make capstone
.github/workflows/  an example CI job for the crypto check (not run in the course)
exercises/        one task per section, with checks
tests/            the tests
```

## One tag per section

Check out the code as it is at the end of a section, for example `git checkout s03`. Where a lab has steps
for you, the solution is on `sNN-solution`.

| Tag | Section | What it adds |
|---|---|---|
| `s00` | Welcome | the lab image and Harbor Ledger, before the migration |
| `s03` | How modern cryptography works | lab 3.6 (read a TLS 1.3 handshake), lab 3.7 (encrypt, hash, sign, verify), exercise 3 |
| `s05` | The new algorithms | lab 5.9 (sizes and speed of classical and post-quantum algorithms) |
| `s06` | Lab: key encapsulation | labs 6.1 to 6.4; backups move to ML-KEM-768 and AES-256-GCM; exercise 6 |
| `s07` | Lab: signatures | ML-DSA-65 session tokens and release signing; labs 7.1 to 7.4; exercise 7 |
| `s08` | Post-quantum on the wire | hybrid TLS (X25519MLKEM768) for the API and mTLS, OpenSSH's post-quantum default for admin SSH, labs 8.1 to 8.6, exercise 8 |
| `s09` | Implement it in the systems you run today | labs 9.3, 9.6 and 9.8: Python's TLS and APIs, OpenSSL in container images, Harbor Ledger behind a hybrid-TLS nginx proxy with hybrid mTLS service to service; exercise 9 |
| `s10` | Find your cryptography | the scanner image (`make build-s10`), labs 10.2 to 10.5, exercise 10, Harbor Ledger's CBOM in `cbom/` |
| `s11` | Crypto agility | every algorithm from `config/crypto-policy.toml`, `make crypto-check` and its rules, `harbor keys rotate`, labs 11.1 to 11.4, exercise 11 |
| `s12` | Migrating your codebase | the backlog of what is left (lab 12.1), `make deps-check` and `config/crypto-deps.toml`, the `[rollout]` flag with `scripts/rollout_report.py`, labs 12.1 to 12.3, exercise 12 |
| `s13` | Capstone and next steps | the four backlog items done (v1 backups upgraded and refused, ES256 refused, ML-DSA-65 internal chain with `harbor keys publish/rotate/retire`, ssh-mldsa44-ed25519 keys), the watch list with review dates in `make crypto-check`, `make capstone`, exercise 13 |

## Labs

| Lab | Command | What it does |
|---|---|---|
| 3.6 | `make lab-3.6` | records one HTTPS request to Harbor Ledger and prints the TLS 1.3 handshake message by message; the capture and key log are in `state/captures/` for Wireshark |
| 3.7 | `make lab-3.7` | the OpenSSL command line (hash, HMAC, AES, ECDSA, Ed25519, certificates), then your Python code |
| 5.9 | `make lab-5.9` | public key, ciphertext and signature sizes for X25519, ML-KEM-768, ECDSA P-256, Ed25519, ML-DSA-65 and SLH-DSA, then `openssl speed` for each; speeds depend on your machine (`python3 labs/s05/sizes_speed.py --seconds 3` for steadier numbers) |
| 6.1 | `make lab-6.1` | ML-KEM-768 with the OpenSSL CLI: key pair, encapsulate, decapsulate, what each file is, a changed ciphertext, and the private key format pyca cannot read (`-provparam ml-kem.output_formats=seed-only`) |
| 6.2 | `make lab-6.2` | ML-KEM-768 in Python (pyca/cryptography): the API, the 64-byte seed, and keys and ciphertexts swapped with the CLI |
| 6.3 | `make lab-6.3` | a hybrid key exchange by hand with the byte layout of X25519MLKEM768 and a small HKDF combiner (a teaching demo, not TLS) |
| 6.4 | `make lab-6.4` | Harbor Ledger's backups after the migration: an old v1 (RSA) and a new v2 (ML-KEM) backup, restored, and the old one upgraded |
| 7.1 | `make lab-7.1` | ML-DSA-65 with the OpenSSL command line (sign, verify, hedged signing, context strings, the three parameter sets), then in Python, and each side checking the other's signature |
| 7.2 | `make lab-7.2` | an ML-DSA root CA and server certificate (RFC 9881), their sizes next to today's ECDSA chain, and real TLS 1.3 handshakes with `openssl s_server`, `s_client` and curl |
| 7.3 | `make lab-7.3` | an ES256 and an ML-DSA-65 session token side by side: sizes, the 4096-byte cookie limit, what the verifier refuses, speed |
| 7.4 | `make lab-7.4` | release signing with ML-DSA-65 and the legacy RSA signature, the downgrade check, an SLH-DSA root that endorses the release key, then your manifest code |
| 8.1 | `make lab-8.1` | the group each client negotiates with Harbor Ledger, the X25519 fallback, and the HelloRetryRequest a pinned server causes |
| 8.2 | `make lab-8.2` | captures the hybrid handshake and reads it like lab 3.6; key share sizes compared |
| 8.3 | `make lab-8.3` | the group two public sites negotiate with a modern client; `make lab-8.3 HOSTS="your.domain"` for yours (needs internet) |
| 8.4 | `make lab-8.4` | Client Hello sizes with and without hybrid key shares, segments at MTU 1500, and the split Client Hello test |
| 8.5 | `make lab-8.5` | sshd's key exchange list, and ssh-mldsa44-ed25519 host and user keys on a second sshd |
| 8.6 | `make lab-8.6` | a test server with the CNSA 2.0-style profile in `labs/s08/cnsa/cnsa2.cnf`, and 11 checks |
| 9.3 | `make lab-9.3` | Python: which OpenSSL the `ssl` module and pyca/cryptography use, the hybrid group with and without a pin, why `set_ecdh_curve("X25519MLKEM768")` fails before Python 3.15, ML-KEM and ML-DSA in pyca |
| 9.6 | `make lab-9.6` | which OpenSSL is inside three official images (Debian 12 and 13 Python, nginx on Alpine) and which groups each one offers; add your own: `bash labs/s09/images/check_images.sh your/image:tag`. Runs on your machine, needs Docker |
| 9.8 | `make lab-9.8` | Harbor Ledger, pinned to X25519 on purpose, behind nginx (official image, OpenSSL 3.5): a modern client gets X25519MLKEM768 at the proxy, the backend stays as it is; a service-to-service call over hybrid mTLS; a capture of every hop; live detection from the proxy log. Runs on your machine, needs Docker |
| 11.1 | `make lab-11.1` | the algorithm identifiers Harbor Ledger stores with its data (token header, backup header, signature files) and how TLS negotiates |
| 11.2 | `make lab-11.2` | one line in a copy of the policy: tokens move to ML-DSA-87 (old tokens still verify) and the API adds SecP384r1MLKEM1024 |
| 11.3 | `make lab-11.3` | `scripts/crypto_check.py` passing, failing on two weak changes, and failing when a legacy entry expires (date pinned to 2026-12-03; `LAB_TODAY=$(date +%F)` for today) |
| 11.4 | `make lab-11.4` | token key rotation with an overlap, the API certificate reloaded on SIGHUP while a client calls it, ECDSA and ML-DSA certificates on one server, and an SSH host key rotated with UpdateHostKeys |
| 12.1 | `make lab-12.1` | the legacy entries of `config/crypto-rules.toml` scored by data lifetime, exposure and effort (`labs/s12/backlog/factors.toml`): a backlog of what we can do now and a watch list of what waits for others |
| 12.2 | `make lab-12.2` | `scripts/deps_check.py` in the lab image (PASS, recorded in `state/deps.json`) and in `python:3.12-slim-bookworm` (FAIL: OpenSSL 3.0). Runs on your machine, needs Docker |
| 12.3 | `make lab-12.3` | a canary for 25% of new API connections (post-quantum only, no X25519 fallback), measured from the server log; the rollback with SIGHUP; then a change that passes (SecP384r1MLKEM1024 first) ramped to 100% |
| 13 | `make capstone-backups` | three v1 backups upgraded by a one-time job (each v2 copy restores before its v1 file is deleted), the RSA key deleted, and a v1 copy taken earlier refused |
| 13 | `make capstone-tokens` | the policy without ES256, an ES256 token from before section 7 refused, a new ML-DSA-65 token verified |
| 13 | `make capstone-mtls` | the internal chain from RSA-2048 to ML-DSA-65 while a client calls the API every 100 ms: publish, switch (an early retire is refused), retire; no failed call |
| 13 | `make capstone-ssh` | the admin SSH host key phases of lab 11.4 plus new ssh-mldsa44-ed25519 user keys; phase 3 is `ssh/sshd_config` as it is now |
| 13 | `make capstone` | runs on your machine: `make test`, `demo`, `smoke`, `ssh-demo`, `crypto-check`, `deps-check`, `lab-12.1`, `lab-10.2` to `lab-10.4`, then the CBOM check (what is post-quantum, which watch-list entry keeps the rest). Needs `make build-s10` once |

At tag s03, `make lab-3.7` stops after the OpenSSL part with "Not done yet" and `make: *** [lab-3.7] Error 1`. That is expected: the Python part waits for your code (exercises/s03.md). At s03-solution it runs to the end.

Exercise 3 is in `exercises/s03.md`, exercise 6 in `exercises/s06.md`. Check your work with `make check-s03` and
`make check-s06`.

At tag s09, `make lab-9.8` ends with two "Not done yet" lines and an error: the proxy config waits for exercise 9
(`exercises/s09.md`). Check your work with `make check-s09`; the solution is on `s09-solution`.

At tag s07, `make lab-7.4` ends with "Not done yet" and an error, for the same reason: section 6 of the lab waits for your code
(exercise 7, `exercises/s07.md`). Check your work with `make check-s07`; the solution is on `s07-solution`.

Exercise 8 is in `exercises/s08.md`. Check your work with `make check-s08`. At tag s08, `make lab-8.6` reports failing checks until you finish part B; that is expected.

Section 10 needs a second image with the scanners: `make build-s10` (once, after `make build`). It builds
`post-quantum-lab:2` on top of `post-quantum-lab:1`; the other labs keep using `:1`.

| Lab | Command | What it does |
|---|---|---|
| 10.2 | `make lab-10.2` | Semgrep with the rules in `labs/s10/rules/` over the code, configuration and scripts, compared with the `CRYPTO:` markers; then the crypto libraries inside the installed packages |
| 10.3 | `make lab-10.3` | starts Harbor Ledger on a Docker network; sslyze, testssl.sh and nmap scan the public API from the network and the internal payments service (mTLS, with the API's client certificate) from inside; then CBOMkit-theia scans `state/pki` and `state/keys` |
| 10.4 | `make lab-10.4` | builds `cbom/harbor-ledger.cdx.json` (CycloneDX 1.7) from the scans and `labs/s10/manual-assets.toml`, and validates it |
| 10.5 | `make lab-10.5` | checks a coding agent's list of cryptography (`labs/s10/agent/`) against the code and the scans |

Exercise 10 is in `exercises/s10.md`. Check your work with `make check-s10`.
Exercise 11 is in `exercises/s11.md`. Check your work with `make check-s11`. `make crypto-check` uses today's date: after
2027-06-30 it fails on the `release-rsa-signature` entry (at s11 and s12: `es256-transition`, after 2027-03-31). That
is the point of an expiry date; lab 11.3 pins the date.
Exercise 12 is in `exercises/s12.md`. Check your work with `make check-s12`; the solution is on `s12-solution`. Until
you finish part B, `make lab-12.3` prints the rollout report without a verdict line.
Exercise 13 is in `exercises/s13.md`. Check your work with `make check-s13`; the solution is on `s13-solution`. Until
you finish part B, `make crypto-check` prints no "review due" notes.

Since section 13, two labs show what the capstone removed, so they only print where to run them: lab 6.4 (v1
backups: `git checkout s06-solution`) and lab 7.3 (ES256 tokens: `git checkout s07-solution`). Lab 10.3 scans the
payments service with `labs/s10/probe_tls.py` (openssl s_client), because sslyze 7.0.0 cannot present an ML-DSA
client certificate. A `state/` made before section 13 still holds the old keys: `make capstone` moves it to
`state.before-s13/`, or run `make clean`.

## Without Docker (best effort)

You need OpenSSL 3.5 or newer on your `PATH` and Python 3.12 or newer. On macOS:

```
brew install openssl@3
export PATH="$(brew --prefix openssl@3)/bin:$PATH"
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
make check LOCAL=1
make test LOCAL=1
```

Python output matches the image (the cryptography wheel brings its own OpenSSL). OpenSSL CLI output can
differ in small ways with a different OpenSSL version. The packet-capture lab needs root and tshark, so use
the image for it.
