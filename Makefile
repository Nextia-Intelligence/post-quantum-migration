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
        lab-8.1 lab-8.2 lab-8.3 lab-8.4 lab-8.5 lab-8.6 check-s08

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
	@echo "make lab-8.1     hybrid TLS: the group each client gets, and the HelloRetryRequest gotcha"
	@echo "make lab-8.2     capture and read the hybrid handshake"
	@echo "make lab-8.3     the group two public sites negotiate (needs internet; HOSTS=\"your.domain\")"
	@echo "make lab-8.4     Client Hello sizes and TCP segments, and the split Client Hello test"
	@echo "make lab-8.5     post-quantum SSH: key exchange and ssh-mldsa44-ed25519 keys"
	@echo "make lab-8.6     a CNSA 2.0-style TLS profile, validated"
	@echo "make check-s08   check your answers and profile for exercise 8"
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

shell:
	$(LAB) bash

clean:
	rm -rf state

clean-image:
	docker rmi $(IMAGE)
