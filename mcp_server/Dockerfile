# SENTINEL MCP server image.
#
# A stdio Model Context Protocol server that runs the SENTINEL command-line
# interface. Build it from the repository root so the image contains the
# project it wraps:
#
#   docker build -f mcp_server/Dockerfile -t ghcr.io/zopair/sentinel-mcp:1.0.0-rc.1 .
#
# stdout carries the JSON-RPC stream and nothing else, so the entry point must
# stay a foreground process that reads stdin.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="SENTINEL MCP server"
LABEL org.opencontainers.image.description="stdio MCP server that exposes the SENTINEL command-line interface"
LABEL org.opencontainers.image.source="https://github.com/zopair/SENTINEL"
LABEL org.opencontainers.image.licenses="LicenseRef-Proprietary"

# Ownership proof the MCP registry checks for an OCI package. The value must
# equal the "name" field of server.json, character for character.
LABEL io.modelcontextprotocol.server.name="io.github.zopair/sentinel"

WORKDIR /app
COPY . /app

RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir .

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

ENTRYPOINT ["python", "-m", "mcp_server"]
