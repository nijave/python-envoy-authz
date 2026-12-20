FROM python:3.15-slim

ARG GRPC_HEALTH_PROBE_VERSION=v0.4.37
ARG TARGETARCH

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    POETRY_VERSION=2.5.2 \
    POETRY_VIRTUALENVS_CREATE=false

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        build-essential \
    && curl -fsSLo /usr/local/bin/grpc_health_probe \
        "https://github.com/grpc-ecosystem/grpc-health-probe/releases/download/${GRPC_HEALTH_PROBE_VERSION}/grpc_health_probe-linux-${TARGETARCH}" \
    && chmod +x /usr/local/bin/grpc_health_probe \
    && rm -rf /var/lib/apt/lists/*

# Poetry is only needed at build time; install it to a system path so the
# runtime user never depends on /root/.local/bin/poetry.
RUN curl -sSL https://install.python-poetry.org | POETRY_HOME=/usr/local/poetry python3 - \
    && ln -s /usr/local/poetry/bin/poetry /usr/local/bin/poetry

WORKDIR /app

COPY pyproject.toml poetry.lock README.md /app/
RUN poetry install --no-root --only main

COPY . /app

# Run as a non-root user. Dependencies land in system site-packages (world
# readable) via POETRY_VIRTUALENVS_CREATE=false, and /app is chowned to app.
RUN groupadd --gid 1000 app \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin app \
    && chown -R app:app /app

USER app
EXPOSE 5000 5001
CMD ["python3", "-m", "envoy_authz"]
