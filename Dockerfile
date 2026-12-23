FROM python:3.12.16-slim-trixie

# Apply available Debian fixes before installing the application.
RUN apt-get -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends upgrade \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml requirements-runtime.lock ./
RUN pip install --no-cache-dir --requirement requirements-runtime.lock
COPY src ./src
COPY scripts ./scripts
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
RUN useradd --create-home --uid 10001 appuser
USER appuser
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
