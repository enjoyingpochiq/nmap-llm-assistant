# Makefile — atajos para desarrollo y despliegue
# Uso: make <target>

.PHONY: help up down build shell pull-model logs test lint format clean

# Modelo por defecto (se puede sobrescribir: make pull-model MODEL=llama3:70b)
MODEL ?= llama3:8b

help: ## Muestra esta ayuda
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

up: ## Levanta los contenedores (app + ollama) en segundo plano
	docker compose up -d

down: ## Detiene los contenedores
	docker compose down

build: ## Reconstruye la imagen de la aplicación
	docker compose build app

shell: ## Abre la CLI de la aplicación
	docker compose run --rm app

pull-model: ## Descarga el modelo en Ollama (por defecto llama3:8b)
	docker compose exec ollama ollama pull $(MODEL)

list-models: ## Lista los modelos descargados en Ollama
	docker compose exec ollama ollama list

logs: ## Muestra los logs de ambos contenedores
	docker compose logs -f

logs-app: ## Muestra los logs de la aplicación
	docker compose logs -f app

logs-ollama: ## Muestra los logs de Ollama
	docker compose logs -f ollama

# ─── Desarrollo local (fuera de Docker) ───────────────────────
install-dev: ## Instala el paquete en modo editable con dependencias de desarrollo
	pip install -e ".[dev]"

test: ## Ejecuta los tests unitarios
	pytest

test-cov: ## Ejecuta los tests con informe de cobertura
	pytest --cov=nmap_assistant --cov-report=term-missing

lint: ## Comprueba el código con ruff
	ruff check src tests

format: ## Formatea el código con ruff
	ruff format src tests
	ruff check --fix src tests

typecheck: ## Comprueba tipos con mypy
	mypy src

# ─── Limpieza ─────────────────────────────────────────────────
clean: ## Elimina ficheros generados por Python
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true

clean-all: clean down ## Limpieza completa (incluye contenedores y volúmenes)
	docker compose down -v
