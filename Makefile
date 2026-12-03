.PHONY: run test lint

run:
	docker compose up --build

test:
	python -m pytest

lint:
	ruff check src tests
