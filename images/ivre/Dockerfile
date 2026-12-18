# syntax=docker/dockerfile:1

# IVRE with MongoDB as one hardened, non-root, distroless image: web interface,
# command line and import of scan results.
#
# Build:
#   docker build -f images/ivre/Dockerfile -t ivre images

ARG IVRE_VERSION=0.9.22.dev334
ARG IVRE_COMMIT=44b98d4b8e8990bf5bf4043dced8b96ba87e2219

# distroless only ships the Python of Debian: PYTHON_IMAGE also gives the one of
# the final image.
ARG PYTHON_IMAGE=python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM ${RUNTIME_IMAGE} AS runtime-base


# IVRE sources
FROM ${PYTHON_IMAGE} AS source

ARG IVRE_COMMIT

RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates

WORKDIR /src
RUN git init -q . && \
    git remote add origin https://github.com/ivre/ivre.git && \
    git fetch -q --depth 1 origin "${IVRE_COMMIT}" && \
    git checkout -q FETCH_HEAD && \
    rm -rf .git


# Locked dependencies, then IVRE itself
FROM ${PYTHON_IMAGE} AS python-deps

ARG IVRE_VERSION

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

COPY ivre/requirements/requirements.lock /build/
RUN pip install --require-hashes --only-binary :all: \
        --target /opt/site-packages -r /build/requirements.lock && \
    rm -rf /opt/site-packages/bin

# The sources come without git history: the version is given.
COPY --from=source /src /build/ivre
RUN SETUPTOOLS_SCM_PRETEND_VERSION="${IVRE_VERSION}" \
        pip install --no-deps --prefix /opt/ivre-dist /build/ivre && \
    cp -R /opt/ivre-dist/lib/python*/site-packages/ivre* /opt/site-packages/ && \
    mkdir -p /opt/ivre/share/ivre/web && \
    cp -R /opt/ivre-dist/share/ivre/data /opt/ivre/share/ivre/ && \
    cp -R /opt/ivre-dist/share/ivre/web/static /opt/ivre/share/ivre/web/ && \
    python -m compileall -q /opt/site-packages


# Python, the libraries of its packages and the data files of Nmap
FROM python-deps AS runtime

# nmap-common: service and probe names, used when results are imported.
RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap-common

COPY --from=runtime-base / /runtime-base
COPY common/*.sh /usr/local/bin/

RUN python_runtime.sh /rootfs && \
    collect_runtime_libs.sh /runtime-base /rootfs /rootfs/usr/local /opt/site-packages && \
    mkdir -p /rootfs/usr/share/nmap /rootfs/var/lib/dpkg/status.d /data-skel/geoip && \
    cp /usr/share/nmap/nmap-services /usr/share/nmap/nmap-service-probes \
        /rootfs/usr/share/nmap/ && \
    dpkg-query -s nmap-common > /rootfs/var/lib/dpkg/status.d/nmap-common


FROM runtime-base

ARG IVRE_VERSION
ARG IVRE_COMMIT
ARG VERSION=dev

LABEL org.opencontainers.image.title="ivre" \
      org.opencontainers.image.description="IVRE network recon framework, hardened distroless image" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/MaximeWewer/ivre-platform" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      rocks.ivre.version="${IVRE_VERSION}" \
      rocks.ivre.commit="${IVRE_COMMIT}"

ENV PYTHONPATH=/opt/platform:/opt/site-packages \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

COPY --from=runtime --chown=0:0 /rootfs/ /
COPY --from=python-deps --chown=0:0 /opt/site-packages /opt/site-packages
COPY --from=python-deps --chown=0:0 /opt/ivre /opt/ivre
COPY --chown=0:0 common/s3.py ivre/app/*.py /opt/platform/
COPY --chown=0:0 ivre/app/ivre.conf /etc/ivre.conf
# A named volume inherits the owner of this directory.
COPY --from=runtime --chown=65532:65532 /data-skel /data

WORKDIR /tmp
# Numeric, for the runAsNonRoot check of Kubernetes.
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/bin/python3", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]

ENTRYPOINT ["/usr/bin/python3", "/opt/platform/launcher.py"]
CMD ["web"]
