# Host collector of the vulnerability scanning (RT-135); see README.md.
# Ubuntu, so that the host's apt and dpkg state can be read with the same tools.
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS docker-cli
FROM anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 time \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=syft /syft /usr/local/bin/syft
COPY --chmod=0755 collector.sh entrypoint.sh presign.py /usr/local/bin/
# The host's own script takes this one over once the release has worked there.
COPY --chmod=0644 rt-security-collector.sh /usr/local/share/

ARG VERSION=dev
ARG REVISION=
ARG CREATED=
ENV COLLECTOR_VERSION=$VERSION COLLECTOR_CREATED=$CREATED
LABEL org.opencontainers.image.title="rt-security-collector" \
      org.opencontainers.image.description="Host collector of the vulnerability scanning: host record and SBOMs of the running images" \
      org.opencontainers.image.source="https://github.com/reef-technologies/rt-security" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
