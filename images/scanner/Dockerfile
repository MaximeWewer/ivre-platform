# syntax=docker/dockerfile:1

# Scan tools and the script that chains them, as one hardened, non-root,
# distroless image: naabu, Nmap, dnsx, httpx, tlsx, Nuclei and frozen Nuclei templates.
#
# Build:
#   docker build -f images/scanner/Dockerfile -t scanner images

ARG NAABU_VERSION=2.8.0
ARG NAABU_SHA256=6b93fd5d512fc571398cc1c3aae47afcd8573741a4cb9245ff6b30e88700b2e7
ARG DNSX_VERSION=1.3.1
ARG DNSX_SHA256=438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533
ARG HTTPX_VERSION=1.13.1
ARG HTTPX_SHA256=04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866
ARG TLSX_VERSION=1.5.0
ARG TLSX_SHA256=9458e2066d311f9d96973a6a103922fe2529ee98f1061eff464917f6f22809d4
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
ARG NUCLEI_TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2

# distroless only ships the Python of Debian: PYTHON_IMAGE also gives the one of
# the final image.
ARG PYTHON_IMAGE=python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

FROM ${RUNTIME_IMAGE} AS runtime-base


# Released binaries, checked against the pinned checksums
FROM ${PYTHON_IMAGE} AS tools

ARG NAABU_VERSION
ARG NAABU_SHA256
ARG DNSX_VERSION
ARG DNSX_SHA256
ARG HTTPX_VERSION
ARG HTTPX_SHA256
ARG TLSX_VERSION
ARG TLSX_SHA256
ARG NUCLEI_VERSION
ARG NUCLEI_SHA256
ARG NUCLEI_TEMPLATES_VERSION
ARG NUCLEI_TEMPLATES_SHA256

RUN apt-get update && \
    apt-get install -y --no-install-recommends unzip

WORKDIR /download
ADD --checksum=sha256:${NAABU_SHA256} \
    https://github.com/projectdiscovery/naabu/releases/download/v${NAABU_VERSION}/naabu_${NAABU_VERSION}_linux_amd64.zip naabu.zip
ADD --checksum=sha256:${DNSX_SHA256} \
    https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VERSION}/dnsx_${DNSX_VERSION}_linux_amd64.zip dnsx.zip
ADD --checksum=sha256:${HTTPX_SHA256} \
    https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip httpx.zip
ADD --checksum=sha256:${TLSX_SHA256} \
    https://github.com/projectdiscovery/tlsx/releases/download/v${TLSX_VERSION}/tlsx_${TLSX_VERSION}_linux_amd64.zip tlsx.zip
ADD --checksum=sha256:${NUCLEI_SHA256} \
    https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip nuclei.zip
ADD --checksum=sha256:${NUCLEI_TEMPLATES_SHA256} \
    https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${NUCLEI_TEMPLATES_VERSION}.tar.gz templates.tar.gz

# Only the HTTP templates are run: the other protocols are left out.
RUN mkdir -p /tools /opt/nuclei-templates && \
    for tool in naabu dnsx httpx tlsx nuclei; do unzip -q "$tool.zip" "$tool" -d /tools; done && \
    tar -xzf templates.tar.gz -C /opt/nuclei-templates --strip-components=1 \
        --wildcards '*/http' '*/helpers' '*/.nuclei-ignore' '*/LICENSE.md' && \
    chmod -R a+rX,go-w /opt/nuclei-templates


# Nmap of Debian, Python and the only system libraries they need
FROM ${PYTHON_IMAGE} AS runtime

# Debian publishes the security updates of Nmap: rebuild to get them.
RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap libpcap0.8t64 libcap2-bin

COPY --from=runtime-base / /runtime-base
COPY --from=tools /tools/ /usr/local/bin/
COPY common/*.sh /usr/local/bin/

# The Lua modules of Nmap are loaded at run time: copied whole.
RUN python_runtime.sh /rootfs && \
    mkdir -p /rootfs/usr/bin /rootfs/usr/share /rootfs/usr/lib/x86_64-linux-gnu /rootfs/var/lib/dpkg/status.d \
        /work-skel && \
    cp /usr/bin/nmap /usr/local/bin/naabu /usr/local/bin/dnsx /usr/local/bin/httpx /usr/local/bin/tlsx /usr/local/bin/nuclei \
        /rootfs/usr/bin/ && \
    cp -a /usr/share/nmap /rootfs/usr/share/ && \
    collect_runtime_libs.sh /runtime-base /rootfs /rootfs/usr/local /rootfs/usr/bin && \
    for package in nmap nmap-common; do dpkg-query -s "$package" > "/rootfs/var/lib/dpkg/status.d/$package"; done && \
    # A SYN scan needs raw sockets: these two copies get the capability and are only run
    # for a SYN scan. A program with a capability does not start in a container without it.
    mkdir -p /rootfs/opt/raw && \
    cp /rootfs/usr/bin/nmap /rootfs/usr/bin/naabu /rootfs/opt/raw/ && \
    setcap cap_net_raw+ep /rootfs/opt/raw/nmap && \
    setcap cap_net_raw+ep /rootfs/opt/raw/naabu


FROM runtime-base

ARG NAABU_VERSION
ARG DNSX_VERSION
ARG HTTPX_VERSION
ARG TLSX_VERSION
ARG NUCLEI_VERSION
ARG NUCLEI_TEMPLATES_VERSION
ARG VERSION=dev

LABEL org.opencontainers.image.title="scanner" \
      org.opencontainers.image.description="naabu, Nmap, dnsx, httpx, tlsx and Nuclei behind a perimeter guard, hardened distroless image" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/MaximeWewer/ivre-platform" \
      org.opencontainers.image.licenses="Apache-2.0 AND MIT AND LicenseRef-NPSL-0.95" \
      io.projectdiscovery.naabu.version="${NAABU_VERSION}" \
      io.projectdiscovery.dnsx.version="${DNSX_VERSION}" \
      io.projectdiscovery.httpx.version="${HTTPX_VERSION}" \
      io.projectdiscovery.tlsx.version="${TLSX_VERSION}" \
      io.projectdiscovery.nuclei.version="${NUCLEI_VERSION}" \
      io.projectdiscovery.nuclei-templates.version="${NUCLEI_TEMPLATES_VERSION}"

ENV PYTHONPATH=/opt/platform \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/work

COPY --from=runtime --chown=0:0 /rootfs/ /
COPY --from=tools --chown=0:0 /opt/nuclei-templates /opt/nuclei-templates
COPY --chown=0:0 common/s3.py scanner/app/*.py /opt/platform/
# A named volume inherits the owner of this directory.
COPY --from=runtime --chown=65532:65532 --chmod=700 /work-skel /work
COPY --from=runtime --chown=65532:65532 --chmod=750 /work-skel /results

WORKDIR /work
# Numeric, for the runAsNonRoot check of Kubernetes.
USER 65532:65532
VOLUME ["/work"]

ENTRYPOINT ["/usr/bin/python3", "/opt/platform/scan.py"]
CMD ["run"]
