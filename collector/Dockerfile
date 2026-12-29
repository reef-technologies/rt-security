# Host collector of the vulnerability scanning (RT-135); see README.md.
# Ubuntu, so that the host's apt and dpkg state can be read with the same tools.
FROM docker:29-cli@sha256:eade43d42d61395f3378ab33afb671f8f31cdc1429a525341911346348173c35 AS docker-cli
FROM anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a AS syft

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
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
