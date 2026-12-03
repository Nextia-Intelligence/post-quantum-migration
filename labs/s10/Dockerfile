# The section 10 scanner image: the lab image plus the discovery tools.
#
#   make build-s10      (docker build -t post-quantum-lab:2 -f labs/s10/Dockerfile labs/s10)
#
# It starts FROM post-quantum-lab:1 (make build) and only adds tools, so every other lab keeps using :1.
# Versions and sources: VERSIONS.md, "Section 10 scanner image".

ARG BASE_IMAGE=post-quantum-lab:1
FROM ${BASE_IMAGE}

ARG TESTSSL_VERSION=3.2.5
ARG TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779

# testssl.sh needs hexdump (bsdextrautils) and a DNS tool (bind9-dnsutils); nmap is the third endpoint scanner.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends bsdextrautils bind9-dnsutils nmap \
 && rm -rf /var/lib/apt/lists/*

# testssl.sh 3.2, from the release tarball, checked against the SHA-256 we computed (VERSIONS.md).
RUN curl -fsSLo /tmp/testssl.tar.gz "https://github.com/testssl/testssl.sh/archive/refs/tags/v${TESTSSL_VERSION}.tar.gz" \
 && echo "${TESTSSL_SHA256}  /tmp/testssl.tar.gz" | sha256sum -c - \
 && mkdir -p /opt/testssl \
 && tar xzf /tmp/testssl.tar.gz -C /opt/testssl --strip-components=1 \
 && rm /tmp/testssl.tar.gz \
 && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# sslyze and Semgrep each get their own virtual environment: sslyze 7.0.0 needs cryptography < 51, and the
# labs use cryptography 51.0.0. The CycloneDX library (CBOM validation) goes into the lab's own Python.
COPY requirements-sslyze.txt requirements-semgrep.txt requirements-cbom.txt /tmp/
RUN python3 -m venv /opt/sslyze && /opt/sslyze/bin/pip install --no-cache-dir -r /tmp/requirements-sslyze.txt \
 && ln -s /opt/sslyze/bin/sslyze /usr/local/bin/sslyze \
 && python3 -m venv /opt/semgrep && /opt/semgrep/bin/pip install --no-cache-dir -r /tmp/requirements-semgrep.txt \
 && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
 && pip install --no-cache-dir -r /tmp/requirements-cbom.txt \
 && rm /tmp/requirements-*.txt

ENV SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

LABEL org.opencontainers.image.title="post-quantum-lab:2" \
      org.opencontainers.image.description="post-quantum-lab:1 plus testssl.sh, sslyze, nmap, Semgrep and the CycloneDX library (section 10)"
