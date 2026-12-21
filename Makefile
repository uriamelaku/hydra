.PHONY: setup test lint demo run dashboard

setup:
	python3 -m venv .venv
	.venv/bin/pip install -r requirements.txt types-PyYAML

test:
	pytest -q

lint:
	ruff format . && ruff check . && mypy hydra

demo:
	uvicorn demo.vulnerable_app:app --port 3000

run:
	python -m hydra.main --target http://localhost:3000

dashboard:
	python -m hydra.main --target http://localhost:3000 --dashboard
