FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS builder

ENV UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_CACHE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml uv.lock /app/
# uv is mounted only for this step. Some wheels ship world-writable files
# (mode 0666); strip group/other write so the runtime user cannot modify
# installed code.
RUN --mount=from=uv,source=/uv,target=/bin/uv \
    uv sync --locked --no-dev \
    && chmod -R go-w /opt/venv

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/opt/venv/bin:${PATH}"

COPY --from=builder /opt/venv /opt/venv

COPY --from=ghcr.io/grpc-ecosystem/grpc-health-probe:v0.4.37@sha256:9068a47ef9e01022a3162cbd15ba449437dec47be79154d12a09a15cf8861388 \
    /ko-app/grpc-health-probe /usr/local/bin/grpc_health_probe

# Run as a non-root user. Application files stay root-owned and read-only.
RUN groupadd --gid 1000 app \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin app

WORKDIR /app

COPY . /app

USER app
EXPOSE 5000 5001
CMD ["python3", "-m", "envoy_authz"]
