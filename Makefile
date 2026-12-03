# Post-Quantum Cryptography for Developers: lab commands.
#
# Every target runs inside the lab image (OpenSSL 3.5, OpenSSH 10, Python 3.12), so the output is the
# same on every machine. Add LOCAL=1 to run on your own machine instead (best effort, see README).

IMAGE ?= post-quantum-lab:1
# Section 10 (find your cryptography) adds the scanners in a second image built on top of the first.
IMAGE_S10 ?= post-quantum-lab:2
THEIA     ?= ghcr.io/cbomkit/cbomkit-theia:1.1.2
TTY   := $(shell [ -t 0 ] && echo -it)
# Lab 10.5 checks your agent's answer if you saved one, otherwise the example answer.
ANSWER ?= $(if $(wildcard labs/s10/agent/answer.md),labs/s10/agent/answer.md,labs/s10/agent/answer.example.md)

ifeq ($(LOCAL),1)
  LAB =
  LAB_PORTS =
  LAB10 =
else
  LAB       = docker run --rm $(TTY) --name pq-lab-$@ -v "$(CURDIR)":/lab -w /lab $(IMAGE)
  LAB10     = docker run --rm $(TTY) --name pq-lab-$@ -v "$(CURDIR)":/lab -w /lab $(IMAGE_S10)
  LAB_PORTS = docker run --rm $(TTY) --name pq-lab-$@ -v "$(CURDIR)":/lab -w /lab \
              -p 127.0.0.1:8443:8443 $(IMAGE)
endif

.PHONY: help build check setup serve demo ssh-demo smoke test shell clean clean-image \
        lab-3.6 lab-3.7 check-s03 lab-5.9 lab-6.1 lab-6.2 lab-6.3 lab-6.4 check-s06 \
        lab-7.1 lab-7.2 lab-7.3 lab-7.4 check-s07 \
        lab-8.1 lab-8.2 lab-8.3 lab-8.4 lab-8.5 lab-8.6 check-s08 \
        lab-9.3 lab-9.6 lab-9.8 check-s09 \
        build-s10 lab-10.2 lab-10.3 lab-10.4 lab-10.5 check-s10 \
        crypto-check lab-11.1 lab-11.2 lab-11.3 lab-11.4 check-s11 \
        deps-check lab-12.1 lab-12.2 lab-12.3 check-s12 \
        capstone-backups capstone-tokens capstone-mtls capstone-ssh capstone check-s13

help:
	@echo "make build       build the lab image (once, a few minutes)"
	@echo "make check       print tool versions and check post-quantum support"
	@echo "make setup       create Harbor Ledger's test PKI and keys in state/"
	@echo "make serve       run Harbor Ledger: API on https://127.0.0.1:8443 (Ctrl+C to stop)"
	@echo "make demo        run every piece of Harbor Ledger's cryptography once"
	@echo "make ssh-demo    Harbor Ledger's admin SSH: start sshd, connect, stop"
	@echo "make smoke       ML-KEM and ML-DSA in the OpenSSL CLI and in Python"
	@echo "make test        run the tests"
	@echo ""
	@echo "make lab-3.6     capture and read a TLS 1.3 handshake"
	@echo "make lab-3.7     hash, MAC, encrypt, sign and verify (OpenSSL CLI, then your Python)"
	@echo "make check-s03   check your answers and code for exercise 3"
	@echo "make lab-5.9     key, ciphertext and signature sizes, and openssl speed on your machine"
	@echo "make lab-6.1     ML-KEM-768 with the OpenSSL command line"
	@echo "make lab-6.2     ML-KEM-768 in Python, and together with the CLI"
	@echo "make lab-6.3     a hybrid key exchange by hand, laid out like X25519MLKEM768 (teaching demo)"
	@echo "make lab-6.4     Harbor Ledger's backups: old (RSA) and new (ML-KEM), restore and upgrade"
	@echo "make check-s06   check your answers and code for exercise 6"
	@echo "make lab-7.1     ML-DSA-65 sign and verify: OpenSSL CLI, then Python"
	@echo "make lab-7.2     an ML-DSA test PKI, certificate sizes and real TLS 1.3 handshakes"
	@echo "make lab-7.3     session tokens: ES256 and ML-DSA-65 side by side (size, checks, speed)"
	@echo "make lab-7.4     release signing with ML-DSA-65, an SLH-DSA root, then your manifest code"
	@echo "make check-s07   check your answers and code for exercise 7"
	@echo "make lab-8.1     hybrid TLS: the group each client gets, and the HelloRetryRequest gotcha"
	@echo "make lab-8.2     capture and read the hybrid handshake"
	@echo "make lab-8.3     the group two public sites negotiate (needs internet; HOSTS=\"your.domain\")"
	@echo "make lab-8.4     Client Hello sizes and TCP segments, and the split Client Hello test"
	@echo "make lab-8.5     post-quantum SSH: key exchange and ssh-mldsa44-ed25519 keys"
	@echo "make lab-8.6     a CNSA 2.0-style TLS profile, validated"
	@echo "make check-s08   check your answers and profile for exercise 8"
	@echo "make lab-9.3     Python: the hybrid group in the ssl module, ML-KEM and ML-DSA in pyca/cryptography"
	@echo "make lab-9.6     which OpenSSL is inside a container image, and which groups it offers (needs Docker)"
	@echo "make lab-9.8     Harbor Ledger behind a hybrid-TLS proxy (nginx), and hybrid mTLS service to service (needs Docker)"
	@echo "make check-s09   check your answers and proxy config for exercise 9"
	@echo ""
	@echo "make build-s10   build the scanner image post-quantum-lab:2 (once, after make build)"
	@echo "make lab-10.2    scan the code, configuration and dependencies (Semgrep, crypto inside packages)"
	@echo "make lab-10.3    scan the endpoints (sslyze, testssl.sh, nmap) and the key files (CBOMkit-theia)"
	@echo "make lab-10.4    build the CBOM (CycloneDX 1.7) from the scans and validate it"
	@echo "make lab-10.5    check a coding agent's list of cryptography against the code and the scans"
	@echo "make check-s10   check your answers, rules and CBOM for exercise 10"
	@echo ""
	@echo "make crypto-check  fail on a weak or deprecated algorithm (config/crypto-rules.toml)"
	@echo "make lab-11.1    the algorithm identifiers stored with tokens, backups and releases, and TLS negotiation"
	@echo "make lab-11.2    change an algorithm in config/crypto-policy.toml: ML-DSA-87 tokens, a new TLS group"
	@echo "make lab-11.3    the crypto check passing, failing on two weak changes, and failing when an entry expires"
	@echo "make lab-11.4    rotate the token key, the API certificate and the SSH host key without downtime"
	@echo "make check-s11   check your answers and your SSH key-exchange rule for exercise 11"
	@echo ""
	@echo "make deps-check  fail when a library or tool Harbor Ledger needs is too old (config/crypto-deps.toml)"
	@echo "make lab-12.1    the work that is left, ordered by data lifetime, exposure and effort"
	@echo "make lab-12.2    the dependency check in the lab image and in an older base image (needs Docker)"
	@echo "make lab-12.3    roll out a TLS group change behind a flag, measure it from the log, roll it back"
	@echo "make check-s12   check your answers and your rollout verdict for exercise 12"
	@echo ""
	@echo "make capstone-backups  capstone 1: upgrade every v1 backup, then Harbor Ledger reads v2 only"
	@echo "make capstone-tokens   capstone 2: the ES256 transition is over; old tokens are refused"
	@echo "make capstone-mtls     capstone 3: the internal mTLS chain moves to ML-DSA-65 while it serves"
	@echo "make capstone-ssh      capstone 4: admin SSH host and user keys move to ssh-mldsa44-ed25519"
	@echo "make capstone          the whole verification: tests, demo, smoke, SSH, crypto check, deps, CBOM"
	@echo "make check-s13   check your answers and your review_due() for exercise 13"
	@echo ""
	@echo "make shell       a shell inside the lab image"
	@echo "make clean       delete state/ (keys, captures, backups)"

build:
	docker build -t $(IMAGE) .

check:
	$(LAB) bash scripts/check-env.sh

setup:
	$(LAB) bin/harbor setup

serve:
	$(LAB_PORTS) bin/harbor serve

demo:
	$(LAB) bash scripts/demo.sh

ssh-demo:
	$(LAB) bash scripts/ssh-demo.sh

smoke:
	$(LAB) bash scripts/smoke.sh

test:
	$(LAB) python3 -m pytest -q

lab-3.6:
	$(LAB) bash labs/s03/tls-handshake/capture.sh

lab-3.7:
	$(LAB) bash -c "bash labs/s03/crypto-basics/openssl_basics.sh && echo && echo '== Part 2: Python' && python3 labs/s03/crypto-basics/crypto_lab.py"

check-s03:
	$(LAB) python3 -m pytest -q exercises/check_s03.py

lab-5.9:
	$(LAB) python3 labs/s05/sizes_speed.py

lab-6.1:
	$(LAB) bash labs/s06/mlkem-cli/mlkem_cli.sh

lab-6.2:
	$(LAB) python3 labs/s06/mlkem-python/mlkem_python.py

lab-6.3:
	$(LAB) python3 labs/s06/hybrid/hybrid_demo.py

lab-6.4:
	$(LAB) bash labs/s06/backup-migration/migrate.sh

check-s06:
	$(LAB) python3 -m pytest -q exercises/check_s06.py

lab-7.1:
	$(LAB) bash -c "bash labs/s07/mldsa/mldsa_cli.sh && echo && echo '== Part 2: Python' && python3 labs/s07/mldsa/mldsa_python.py"

lab-7.2:
	$(LAB) bash labs/s07/pq-pki/pq_pki.sh

lab-7.3:
	$(LAB) python3 labs/s07/tokens/tokens_lab.py

lab-7.4:
	$(LAB) bash labs/s07/release-signing/release_lab.sh

check-s07:
	$(LAB) python3 -m pytest -q exercises/check_s07.py

lab-8.1:
	$(LAB) bash labs/s08/hybrid-tls/groups.sh

lab-8.2:
	$(LAB) bash labs/s08/hybrid-tls/capture.sh

lab-8.3:
	$(LAB) bash labs/s08/edges/check.sh $(HOSTS)

lab-8.4:
	$(LAB) bash labs/s08/hello-size/measure.sh

lab-8.5:
	$(LAB) bash labs/s08/ssh/pq_keys.sh

lab-8.6:
	$(LAB) python3 labs/s08/cnsa/validate.py

check-s08:
	$(LAB) python3 -m pytest -q exercises/check_s08.py

lab-9.3:
	$(LAB) python3 labs/s09/languages/python_pq.py

# lab-9.6 and lab-9.8 start several containers, so they run on your machine and call Docker themselves.
lab-9.6:
	bash labs/s09/images/check_images.sh

lab-9.8:
	bash labs/s09/proxy/run.sh

check-s09:
	$(LAB) python3 -m pytest -q exercises/check_s09.py

build-s10:
	docker build -t $(IMAGE_S10) --build-arg BASE_IMAGE=$(IMAGE) -f labs/s10/Dockerfile labs/s10

lab-10.2:
	$(LAB10) bash -c "python3 labs/s10/scan_code.py && echo && python3 labs/s10/scan_deps.py"

lab-10.3:
	IMAGE=$(IMAGE) IMAGE_S10=$(IMAGE_S10) THEIA=$(THEIA) bash labs/s10/endpoint_lab.sh

lab-10.4:
	$(LAB10) python3 labs/s10/build_cbom.py

lab-10.5:
	$(LAB10) python3 labs/s10/verify_claims.py $(ANSWER)

check-s10:
	$(LAB10) python3 -m pytest -q exercises/check_s10.py

crypto-check:
	$(LAB) python3 scripts/crypto_check.py

lab-11.1:
	$(LAB) python3 labs/s11/agility/identifiers.py

lab-11.2:
	$(LAB) bash labs/s11/policy/switch.sh

lab-11.3:
	$(LAB) bash labs/s11/ci/policy_lab.sh

lab-11.4:
	$(LAB) bash -c "bash labs/s11/rotation/rotate.sh && echo && bash labs/s11/rotation/ssh_rotation.sh"

check-s11:
	$(LAB) python3 -m pytest -q exercises/check_s11.py

deps-check:
	$(LAB) python3 scripts/deps_check.py

lab-12.1:
	$(LAB) python3 labs/s12/backlog/backlog.py

# lab-12.2 runs the check in two images, so it runs on your machine and calls Docker itself.
lab-12.2:
	IMAGE=$(IMAGE) bash labs/s12/deps/run.sh

lab-12.3:
	$(LAB) bash labs/s12/rollout/rollout.sh

check-s12:
	$(LAB) python3 -m pytest -q exercises/check_s12.py

capstone-backups:
	$(LAB) bash labs/s13/backups.sh

capstone-tokens:
	$(LAB) bash labs/s13/tokens.sh

capstone-mtls:
	$(LAB) bash labs/s13/mtls.sh

capstone-ssh:
	$(LAB) bash labs/s13/ssh.sh

# make capstone runs many targets, some with the scanner image and a Docker network, so it runs on your machine.
capstone:
	IMAGE_S10=$(IMAGE_S10) bash labs/s13/capstone.sh

check-s13:
	$(LAB) python3 -m pytest -q exercises/check_s13.py

shell:
	$(LAB) bash

clean:
	rm -rf state

clean-image:
	docker rmi $(IMAGE)
