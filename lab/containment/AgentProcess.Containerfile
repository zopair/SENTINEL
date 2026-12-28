# Synthetic-only agent image for the Podman containment backend.
# No third-party agent code, no secrets, no network access at runtime.
FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY sentinel/containment/agent_process.py /agent/agent_process.py
COPY sentinel/containment/model_agent_process.py /agent/model_agent_process.py
COPY sentinel/containment/sandbox_entry.py /agent/sandbox_entry.py
COPY sentinel/containment/admin_probe.py /agent/admin_probe.py

USER 65532:65532
ENTRYPOINT ["python", "-I", "-B", "/agent/sandbox_entry.py", "/agent/agent_process.py"]
