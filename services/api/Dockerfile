# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f services/api/Dockerfile -t tbibe-vault-api .

FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH
WORKDIR /src
COPY pyproject.toml ./
COPY tbibe tbibe
COPY services services
COPY client client
RUN pip install ".[api]"

FROM python:3.12-slim
# The base image is rebuilt only every few weeks, and the image scan (#61)
# fails on any Debian fix released in between: take those fixes now.
# Changes once a day in CI (images.yml), so the build cache cannot keep
# this upgrade, and its stale packages, forever.
ARG UPGRADE_DATE
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8000 9100
# /readyz, not /healthz: compose starts the proxy only once the API can
# reach the storage, and the first check creates the bucket.
HEALTHCHECK --interval=5s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=2)"]
CMD ["uvicorn", "services.api.app:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
