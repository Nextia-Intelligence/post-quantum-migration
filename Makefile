# Post-Quantum Cryptography for Developers: lab commands.
#
# Every target runs inside the lab image (OpenSSL 3.5, OpenSSH 10, Python 3.12), so the output is the
# same on every machine. Add LOCAL=1 to run on your own machine instead (best effort, see README).

IMAGE ?= post-quantum-lab:1
TTY   := $(shell [ -t 0 ] && echo -it)

ifeq ($(LOCAL),1)
  LAB =
  LAB_PORTS =
else
  LAB       = docker run --rm $(TTY) --name pq-lab-$@ -v "$(CURDIR)":/lab -w /lab $(IMAGE)
  LAB_PORTS = docker run --rm $(TTY) --name pq-lab-$@ -v "$(CURDIR)":/lab -w /lab \
              -p 127.0.0.1:8443:8443 $(IMAGE)
endif

.PHONY: help build check setup serve demo ssh-demo smoke test shell clean clean-image \
        lab-3.6 lab-3.7 check-s03 lab-5.9 \
        lab-7.1 lab-7.2 lab-7.3 lab-7.4 check-s07

help:
	@echo "make build       build the lab image (once, about 2 minutes)"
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
	@echo "make lab-7.1     ML-DSA-65 sign and verify: OpenSSL CLI, then Python"
	@echo "make lab-7.2     an ML-DSA test PKI, certificate sizes and real TLS 1.3 handshakes"
	@echo "make lab-7.3     session tokens: ES256 and ML-DSA-65 side by side (size, checks, speed)"
	@echo "make lab-7.4     release signing with ML-DSA-65, an SLH-DSA root, then your manifest code"
	@echo "make check-s07   check your answers and code for exercise 7"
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

shell:
	$(LAB) bash

clean:
	rm -rf state

clean-image:
	docker rmi $(IMAGE)
