.PHONY: install init migrate dev-api dev-web test build up down logs health
install:
	uv sync --frozen
	cd frontend && bun install --frozen-lockfile
init:
	python3 scripts/prepare_env.py
	set -a; . ./.env; set +a; PYTHONPATH=backend .venv/bin/python scripts/init_pki.py
migrate:
	set -a; . ./.env; set +a; PYTHONPATH=backend .venv/bin/alembic -c backend/alembic.ini upgrade head
dev-api:
	set -a; . ./.env; set +a; PYTHONPATH=backend .venv/bin/uvicorn khata.main:app --host 127.0.0.1 --port 8000 --no-access-log
dev-web:
	cd frontend && bun run dev --host 127.0.0.1
test:
	uv run pytest backend/tests tests -q
	cd frontend && bun run test
build:
	cd frontend && bun run build
up:
	docker compose up -d --build
down:
	docker compose down
logs:
	docker compose logs --tail=100
health:
	docker compose ps
