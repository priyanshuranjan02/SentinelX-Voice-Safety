.PHONY: run demo test lint consume

run:
	@test -f .env || cp .env.example .env
	@python3 scripts/check_local_setup.py
	docker compose up --build

demo:
	python3 scripts/submission_demo.py

test:
	python3 -m pytest

lint:
	python3 -m ruff check src tests

consume:
	python3 -m src.workers.event_consumer
