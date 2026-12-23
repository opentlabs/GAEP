FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY pyproject.toml README.md ./
COPY gaep ./gaep
COPY gaep_cli.py ./gaep_cli.py
COPY scripts ./scripts

RUN python -m pip install --upgrade pip \
    && pip install .

RUN useradd --create-home --shell /usr/sbin/nologin gaep \
    && chown -R gaep:gaep /app

USER gaep

EXPOSE 8000

CMD ["uvicorn", "gaep.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
