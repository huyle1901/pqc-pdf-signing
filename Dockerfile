# Reproducible Linux environment for pqc-pdf-signing (design spec S5).
# Official benchmark numbers come from native macOS runs; this image is for reproducibility only.
#
#   docker build -t pqc-pdf-signing .
#   docker run --rm pqc-pdf-signing algorithms
#   docker run --rm pqc-pdf-signing bench --profile quick --out /tmp/results
#   docker run --rm -p 8765:8765 pqc-pdf-signing ui --host 0.0.0.0 --no-open
#   docker run --rm --entrypoint bash pqc-pdf-signing scripts/demo.sh --auto

FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake git ca-certificates libssl-dev openssl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir uv==0.11.7

WORKDIR /app

# 1) liboqs 0.16.0 with the same pinned CMake flags as on macOS
COPY scripts/build_liboqs.sh scripts/build_liboqs.sh
RUN bash scripts/build_liboqs.sh && rm -rf third_party/liboqs-src

# 2) Python environment from the lock file (no dev tools)
COPY pyproject.toml uv.lock README.md ./
COPY src src
RUN uv sync --frozen --no-dev

COPY scripts scripts

ENV OQS_INSTALL_PATH=/app/third_party/liboqs-install \
    PATH=/app/.venv/bin:$PATH \
    UV_NO_SYNC=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8765
ENTRYPOINT ["pqc-pdf"]
CMD ["--help"]
