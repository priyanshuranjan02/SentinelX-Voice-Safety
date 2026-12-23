FROM python:3.12.16-alpine3.25

RUN apk --no-cache upgrade

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml requirements-runtime.lock ./
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: --requirement requirements-runtime.lock
COPY src ./src
COPY scripts ./scripts
COPY alembic.ini ./alembic.ini
COPY migrations ./migrations
RUN adduser -D -u 10001 appuser
USER appuser
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
