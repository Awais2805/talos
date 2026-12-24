# The Talos web client. Build from the repository root:
#   docker build -f deploy/web/Dockerfile -t talos-web:0.1.0 .
# With --read-only, a replay also needs --tmpfs /tmp.
# Base images are pinned by digest; see docs/web-client-operations.md to update.

FROM ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490 AS uv

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
# Dependency versions and hashes come from uv.lock, never a fresh resolve.
RUN ["uv", "export", "--frozen", "--no-dev", "--extra", "web", "--no-emit-project", "-o", "/tmp/requirements.txt"]
RUN ["uv", "venv", "/opt/talos", "--python", "/usr/local/bin/python3"]
RUN ["uv", "pip", "install", "--python", "/opt/talos/bin/python", "--require-hashes", "--compile-bytecode", "-r", "/tmp/requirements.txt"]
COPY src ./src
RUN ["uv", "build", "--wheel", "--out-dir", "/dist"]
RUN ["uv", "pip", "install", "--python", "/opt/talos/bin/python", "--no-deps", "--compile-bytecode", "--no-index", "--find-links", "/dist", "talos"]

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14
COPY --from=build /opt/talos /opt/talos
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
WORKDIR /
EXPOSE 8787
# /healthz needs no token and 127.0.0.1 is always an allowed Host. 503 fails it.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/opt/talos/bin/python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8787/healthz', timeout=3)"]
ENTRYPOINT ["/opt/talos/bin/talos", "web"]
# Binding beyond loopback inside the container needs --allow-remote and a token.
CMD ["--logs", "/logs", "--host", "0.0.0.0", "--allow-remote", "--token-file", "/run/secrets/talos_token"]
