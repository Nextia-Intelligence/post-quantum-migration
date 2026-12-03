# The lab image for "Post-Quantum Cryptography for Developers".
#
# Every version is pinned and every download is checked against its published SHA-256.
# VERSIONS.md says where each version and checksum comes from.
#
#   docker build -t post-quantum-lab:1 .      (or: make build)

ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# ---------------------------------------------------------------- build stage
FROM ${PYTHON_IMAGE} AS build

ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential perl curl ca-certificates zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# OpenSSL 3.5 LTS, with ssl-trace so `openssl s_client -trace` can print every handshake message.
RUN curl -fsSLo openssl.tar.gz \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl.tar.gz" | sha256sum -c - \
 && tar xzf openssl.tar.gz \
 && cd "openssl-${OPENSSL_VERSION}" \
 && ./Configure --prefix=/opt/openssl --openssldir=/opt/openssl/ssl --libdir=lib \
      shared enable-ssl-trace no-tests '-Wl,-rpath,/opt/openssl/lib' \
 && make -j4 \
 && make install_sw install_ssldirs \
 && strip /opt/openssl/bin/openssl \
 && rm -f /opt/openssl/lib/*.a

# OpenSSH 10, linked against the OpenSSL above.
RUN curl -fsSLo openssh.tar.gz \
      "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-${OPENSSH_VERSION}.tar.gz" \
 && echo "${OPENSSH_SHA256}  openssh.tar.gz" | sha256sum -c - \
 && tar xzf openssh.tar.gz \
 && cd "openssh-${OPENSSH_VERSION}" \
 && ./configure --prefix=/opt/openssh --sysconfdir=/etc/ssh \
      --with-ssl-dir=/opt/openssl --with-ldflags='-Wl,-rpath,/opt/openssl/lib' \
      --with-privsep-path=/var/empty --with-privsep-user=sshd \
 && make -j4 \
 && make install-nokeys \
 && strip /opt/openssh/bin/* /opt/openssh/sbin/* /opt/openssh/libexec/* 2>/dev/null || true \
 && rm -rf /opt/openssh/share

# ---------------------------------------------------------------- lab image
FROM ${PYTHON_IMAGE}

LABEL org.opencontainers.image.title="post-quantum-lab" \
      org.opencontainers.image.description="OpenSSL 3.5 LTS, OpenSSH 10, Python 3.12 and pyca/cryptography for the post-quantum labs"

# tshark reads captures in the terminal; tcpdump records them; curl is a second TLS client.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      tshark tcpdump curl make procps \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /opt/openssl /opt/openssl
COPY --from=build /opt/openssh /opt/openssh

# Make every program in the image (Python's ssl module, curl, OpenSSH) load OpenSSL 3.5.x from /opt/openssl.
# 00- sorts before the Debian multiarch file, so this path wins.
RUN echo /opt/openssl/lib > /etc/ld.so.conf.d/00-openssl.conf \
 && ldconfig \
 && rm -rf /opt/openssl/ssl/certs \
 && ln -s /etc/ssl/certs /opt/openssl/ssl/certs \
 && ln -s /etc/ssl/certs/ca-certificates.crt /opt/openssl/ssl/cert.pem \
 && mkdir -p /var/empty /etc/ssh \
 && useradd --system --no-create-home --home-dir /var/empty --shell /usr/sbin/nologin sshd

ENV PATH=/lab/bin:/opt/openssl/bin:/opt/openssh/bin:/opt/openssh/sbin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/lab/src \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt

WORKDIR /lab
CMD ["bash"]
