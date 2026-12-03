# Versions

Every version in the lab image, why we chose it, and where we checked it. Checked on 2026-12-03.
Re-check before recording a lecture and before each release of this repository.

## In the lab image (`post-quantum-lab:1`)

| Component | Version | How it gets into the image | Source checked |
|---|---|---|---|
| Base image | `python:3.12-slim-trixie` (Debian 13), pinned by digest `sha256:5b5fe805…c15016` | `FROM`, see `Dockerfile` | Docker Hub `python` official image |
| Python | 3.12.16 | from the base image | [python.org downloads](https://www.python.org/downloads/): 3.12 is in its security-fix phase until 2028-10; 3.12.16 released 2026-10-25 |
| OpenSSL | **3.5.10** (LTS), built from source with `enable-ssl-trace` | tarball from GitHub, SHA-256 checked in the `Dockerfile` | [Release strategy](https://openssl-library.org/policies/releasestrat/): 3.5 is the only current LTS, supported to 2030-04-08; 4.0 (to 2027-05-14) and 4.1 (to 2027-11-23) are not LTS; the next LTS is due in April 2027. [Downloads](https://openssl-library.org/source/): 3.5.10 released 2026-12-01. [SHA-256 file](https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz.sha256) |
| OpenSSL PQC features | ML-KEM, ML-DSA, SLH-DSA; hybrid TLS groups; X25519MLKEM768 in the default key shares | in OpenSSL 3.5.0 and later | [OpenSSL 3.5 NEWS](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md): "Support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)"; "The default TLS keyshares have been changed to offer X25519MLKEM768 and X25519" |
| OpenSSH | **10.6p2**, built from source against OpenSSL 3.5.10 | tarball from cdn.openbsd.org, SHA-256 checked in the `Dockerfile` | [Release notes](https://www.openssh.org/releasenotes.html): 10.6p2 released 2026-11-05. [release-10.6p2](https://www.openssh.org/txt/release-10.6p2) publishes `SHA256 (openssh-10.6p2.tar.gz) = muRIcgkM8vBrPPn/FH5/FvMJZxNAdj7S+ZJIOYrinVs=` (base64 of the hex value in the `Dockerfile`) |
| OpenSSH PQC facts | `mlkem768x25519-sha256` default since 10.0 (2025-04-09); client warning for non-PQ key exchange since 10.1; `WarnWeakCrypto` in sshd since 10.6 | | [Release notes](https://www.openssh.org/releasenotes.html) |
| pyca/cryptography | **51.0.0** (2026-12-01) | `pip install -r requirements.txt` (wheel) | [Changelog](https://cryptography.io/en/latest/changelog/), see below |
| pyca wheel's OpenSSL | 4.1.1, bundled inside the wheel | — | Changelog 51.0.0: wheels compiled with OpenSSL 4.1.1 |
| tshark (Wireshark) | 4.4.19 | Debian trixie package | `tshark --version` in the image |
| tcpdump / libpcap | 4.99.5 / 1.10.5 | Debian trixie package | `tcpdump --version` in the image |
| curl | 8.14.1, using OpenSSL 3.5.10 | Debian trixie package | `curl --version` in the image |
| pytest | 9.2.0 | `requirements.txt` | PyPI |

Debian packages (tshark, tcpdump, curl) come from Debian's trixie archive at build time, so a later build can get
a newer patch release. The versions that matter for the course (OpenSSL, OpenSSH, Python, cryptography) are pinned.

## Images pulled by the section 9 labs (not in the lab image)

`make lab-9.6` and `make lab-9.8` run on your machine and start these official images next to the lab image. Each is
pinned by digest in the script that uses it, so everyone gets the same bytes.

| Image | Digest | Used by | What we checked (2026-12-03) |
|---|---|---|---|
| `nginx:1.31.10-alpine` | `sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae` | lab 9.8 (the proxy), lab 9.6 | `nginx -V`: nginx/1.31.10, "built with OpenSSL 3.5.9 29 Sep 2026"; Alpine package `libssl3-3.5.9-r1`. About 28 MB. [Docker Hub `nginx`](https://hub.docker.com/_/nginx); nginx 1.31.10 released 2026-11-23 ([nginx.org](https://nginx.org/)) |
| `python:3.12-slim-bookworm` | `sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` | lab 9.6 | Debian 12: Python's `ssl` module on OpenSSL 3.0.22, no ML-KEM groups. About 45 MB |
| `python:3.12-slim-trixie` | `sha256:5b5fe805…c15016` (the lab image's base, already on your machine) | lab 9.6 | Debian 13: OpenSSL 3.5.9 (`libssl3t64 3.5.9-1~deb13u1`), X25519MLKEM768 offered first |

A newer tag of these images can have a newer OpenSSL patch release; the scripts keep the digests above until we
re-check them.

## Section 10 scanner image (`post-quantum-lab:2`)

`make build-s10` builds it from `labs/s10/Dockerfile`, on top of `post-quantum-lab:1` (which stays unchanged). Only the
section 10 targets (`lab-10.2` to `lab-10.5`, `check-s10`) use it. Checked on 2026-12-03.

| Component | Version | How it gets into the image | Source checked |
|---|---|---|---|
| testssl.sh | **3.2.5** (2026-11-04) | release tarball, SHA-256 `23bb53d5…56cd779` (computed by us; the project publishes no checksum file) | [Releases](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5); CHANGELOG 3.2: "Check for six KEMs in draft-connolly-tls-mlkem-key-agreement/draft-kwiatkowski-tls-ecdhe-mlkem/…" |
| sslyze | **7.0.0** (2026-11-29) | own virtual environment `/opt/sslyze` (sslyze needs cryptography < 51) | [PyPI](https://pypi.org/project/sslyze/7.0.0/), [release notes](https://github.com/nabla-c0d3/sslyze/releases/tag/7.0.0): `--supported_groups` reports post-quantum and hybrid groups |
| Semgrep (Community Edition) | **1.186.0** (2026-11-18) | own virtual environment `/opt/semgrep`; metrics and version check turned off | [PyPI](https://pypi.org/project/semgrep/1.186.0/) |
| cyclonedx-python-lib | **11.14.0** (2026-11-30), with `json-validation` | the lab's Python | [PyPI](https://pypi.org/project/cyclonedx-python-lib/11.14.0/); its `JsonStrictValidator` checks against the bundled CycloneDX 1.7 schema |
| nmap | Debian trixie package | `apt-get` | `nmap --version` in the image |
| CBOMkit-theia | **1.1.2** | not in the image: `ghcr.io/cbomkit/cbomkit-theia:1.1.2`, pulled by `make lab-10.3` | [PQCA/cbomkit-theia](https://github.com/PQCA/cbomkit-theia) (release v1.1.2, 2026-05-13); writes CycloneDX 1.6 |

CycloneDX: the current specification is **1.7** ([releases](https://github.com/CycloneDX/specification/releases): 1.7 on
2025-10-21, patch 1.7.2 on 2026-09-17); `cryptoProperties` (the CBOM fields) came in 1.6.

## Two OpenSSL libraries in the image, on purpose

- The `openssl` command, Python's `ssl` module (Harbor Ledger's TLS servers), curl and OpenSSH all use
  **OpenSSL 3.5.10** from `/opt/openssl` (`/etc/ld.so.conf.d/00-openssl.conf` puts it first).
- `pyca/cryptography` uses the **OpenSSL 4.1.1** that is bundled inside its wheel. This is how most developers
  get it with `pip install`, and it gives the same Python output on macOS, Linux and Windows.

`make check` prints both.

## pyca/cryptography and post-quantum algorithms

From the [changelog](https://cryptography.io/en/latest/changelog/):

- **47.0.0** (2026-04-24): ML-KEM and ML-DSA modules, but only with AWS-LC or BoringSSL ("Post-quantum algorithm
  support requires AWS-LC or BoringSSL"). The 47.0.0 wheels use OpenSSL 4.0.0, so `pip install` users did not
  get ML-KEM or ML-DSA yet.
- **48.0.0** (2026-05-04): "Added support for ML-KEM key encapsulation and ML-DSA signing when using OpenSSL 3.5.0
  or later" and "post-quantum algorithms are now available to users of our wheels". **This is the first version
  that works after a plain `pip install`.**
- 49.0.0 (2026-06-12): ML-DSA X.509 certificates, CSRs and CRLs; external mu (`sign_mu`, `verify_mu`).
- 50.0.0 (2026-07-31): `MLDSAMuHasher`; X.509 verification accepts ML-DSA-44/65/87 by default.
- 51.0.0 (2026-12-01): composite ML-DSA-44 + Ed25519 keys for OpenSSH (`ssh-mldsa44-ed25519`).
- SLH-DSA: not in pyca/cryptography (no changelog entry up to 51.0.0). Use the OpenSSL CLI for SLH-DSA.

ML-KEM parameter sets in pyca: 768 and 1024 (no 512). ML-DSA: 44, 65, 87.
[ML-KEM docs](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/),
[ML-DSA docs](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/).

## Known interoperability detail

OpenSSL 3.5 writes ML-KEM and ML-DSA **private** keys with both the seed and the expanded key by default.
pyca/cryptography reads only the seed form ("ASN.1 parsing error: unexpected tag"). Public keys work both ways.
To share a private key between the two, create it with:

```
openssl genpkey -algorithm ML-KEM-768 -provparam ml-kem.output_formats=seed-only -out key.pem
```

## Without Docker (best effort)

| Tool | Where to get it | Notes |
|---|---|---|
| OpenSSL 3.5+ | macOS: `brew install openssl@3` (installs the newest 3.x, 3.6.5 on 2026-12-03; 3.5 or newer works). Linux: Debian 13 (trixie) ships 3.5; on other distributions check `openssl version` | macOS `/usr/bin/openssl` is LibreSSL and has no ML-KEM or ML-DSA |
| Python 3.12+ | python.org, Homebrew, or your distribution | |
| pyca/cryptography 51.0.0 | `pip install -r requirements.txt` | the wheel brings its own OpenSSL, so Python output matches the image |
| OpenSSH 10.x | macOS: `brew install openssh`. Linux: your distribution | only `make ssh-demo` needs sshd |
| tshark, tcpdump | Wireshark from wireshark.org (includes tshark); tcpdump is built into macOS | lab 3.6 needs root to capture; use the image for it |
