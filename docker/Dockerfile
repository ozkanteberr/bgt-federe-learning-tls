FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends tcpdump \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.lock .
RUN pip install torch==2.9.1 --index-url https://download.pytorch.org/whl/cpu \
    && grep -v '^torch==' requirements.lock > /tmp/requirements.txt \
    && pip install -r /tmp/requirements.txt

COPY pyproject.toml README.md* ./
COPY fedids ./fedids
RUN pip install --no-deps .

RUN useradd --create-home --uid 1000 flwr && mkdir -p /app/state && chown -R flwr /app
USER flwr
