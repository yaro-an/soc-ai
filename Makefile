.PHONY: install test lint build up down logs demo reset

install:
	python -m pip install -r requirements-dev.txt
	cd dashboard && npm install

test:
	pytest --cov=common --cov=parser --cov=engine --cov=llm_agent --cov=api

lint:
	ruff check common parser engine llm_agent api tests

build:
	cd dashboard && npm run build

docker-build:
	docker compose build

up:
	@test -f .env || cp .env.example .env
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

demo:
	curl -X POST http://localhost:8000/demo/seed

reset:
	curl -X DELETE http://localhost:8000/demo/reset
