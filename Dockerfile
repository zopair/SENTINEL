# syntax=docker/dockerfile:1
#
# SENTINEL command-line image.
#
# This image packages the SENTINEL command-line interface, the containment
# verifier and the independent verifier so that a reviewer can run the
# deterministic experiments and re-verify a published evidence bundle without
# building the project locally.
#
# What this image is not: a sandbox. The containment experiments need a Linux
# host that provides bubblewrap or rootless Podman; the image does not provide
# either, and it must not be used as a security boundary. The project is a
# research prototype, not a deployable honeypot. See docs/PUBLISHING.md and
# docs/LIMITATIONS_AND_ROADMAP.md in the repository.
#
# The core package declares no runtime dependencies, so nothing is installed
# beyond the project itself and the Python standard library.

FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/zopair/SENTINEL" \
      org.opencontainers.image.title="SENTINEL" \
      org.opencontainers.image.description="Evidence verification for AI agent execution, with a bounded synthetic cyber-deception research lab" \
      org.opencontainers.image.licenses="LicenseRef-Proprietary" \
      org.opencontainers.image.version="1.0.0-rc.1"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/sentinel

COPY pyproject.toml README.md LICENSE ./
COPY sentinel ./sentinel
COPY verifier_v2 ./verifier_v2
COPY scripts ./scripts

RUN pip install --no-cache-dir --no-compile . \
    && rm -rf /opt/sentinel/build /opt/sentinel/*.egg-info

RUN useradd --create-home --uid 10001 sentinel
USER sentinel
WORKDIR /home/sentinel

ENTRYPOINT ["sentinel"]
CMD ["--help"]
