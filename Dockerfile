FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS base

# Dependencies live in a root-owned venv outside /app, so the runtime user can
# read them but not change them. PATH puts the venv's python3 first.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never \
    UV_NO_CACHE=1 \
    PATH="/opt/venv/bin:${PATH}"

WORKDIR /app
COPY pyproject.toml uv.lock /app/

# Compile the vendored .proto files. grpcio-tools stays in this stage.
FROM base AS protos
RUN --mount=from=uv,source=/uv,target=/bin/uv \
    uv sync --locked --no-dev --group codegen --no-build
COPY proto /app/proto
COPY scripts/gen_protos.py /app/scripts/gen_protos.py
RUN python3 -I scripts/gen_protos.py --out /gen

FROM base

COPY --from=ghcr.io/grpc-ecosystem/grpc-health-probe:v0.4.65@sha256:f001ffa19b799e0e4b4e1f5aaffd01c0f5545cf154b72950e2099815970b4065 \
    /ko-app/grpc-health-probe /usr/local/bin/grpc_health_probe

# uv is mounted only for this step, so it is not in the final image.
# --no-build: every dependency ships a wheel, so no compiler is needed.
# Some wheels ship world-writable files (mode 0666); strip
# group/other write so the runtime user cannot modify installed code.
RUN --mount=from=uv,source=/uv,target=/bin/uv \
    uv sync --locked --no-dev --no-build \
    && chmod -R go-w /opt/venv

COPY . /app
COPY --from=protos /gen/ /app/

# Run as a non-root user. Application files stay root-owned and read-only.
RUN groupadd --gid 1000 app \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin app

USER app
EXPOSE 5000 5001
CMD ["python3", "-m", "envoy_authz"]
