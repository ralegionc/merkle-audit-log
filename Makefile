.PHONY: install install-dev test cov lint fmt run audit demo docker-up docker-down clean

install: ; pip install -r requirements.txt
install-dev: ; pip install -r requirements-dev.txt
test: ; pytest -q
cov: ; pytest -q --cov=merkle_log --cov=auditor --cov-report=term-missing
lint: ; ruff check merkle_log auditor tests
fmt: ; ruff format merkle_log auditor tests
run: ; uvicorn --factory merkle_log.api:build_default_app --reload
audit: ; python -m auditor.auditor --url http://localhost:8000
demo: ; python demo.py
docker-up: ; docker compose up --build
docker-down: ; docker compose down -v
clean: ; rm -f audit.db signer.key .coverage .coverage.* audit.db-wal audit.db-shm; rm -rf .pytest_cache **/__pycache__ *.egg-info
