# nmap-llm-assistant

Asistente en lenguaje natural para Nmap basado en LLMs locales (LLaMA vía Ollama).

Trabajo de Fin de Grado — Grado en Ingeniería Informática, Universidad de Málaga.

## Descripción

Este proyecto permite realizar análisis de red con Nmap mediante instrucciones
en lenguaje natural, delegando en un modelo de lenguaje local la generación de
comandos válidos, su ejecución controlada y la interpretación de los
resultados.

## Requisitos

- Docker y Docker Compose
- Sistema operativo Linux (probado en Kali)
- 8 GB de RAM como mínimo (el modelo LLaMA 3 8B cuantizado se ejecuta en CPU)

## Puesta en marcha

```bash
# Levantar los contenedores (app + Ollama)
make up

# Descargar el modelo (primera ejecución, requiere conexión)
make pull-model

# Acceder al CLI
make shell

# Detener los contenedores
make down
```

## Arquitectura

El sistema se organiza en los siguientes módulos:

- `cli/` — Interfaz de línea de comandos.
- `orchestrator/` — Coordinación del flujo de operación.
- `llm/` — Comunicación con Ollama para generación e interpretación.
- `validator/` — Validación sintáctica, de *flags* y de rangos de IP.
- `executor/` — Ejecución de Nmap mediante `python-nmap`.
- `history/` — Registro de operaciones de la sesión.
- `export/` — Exportación de resultados a texto o PDF.
- `config/` — Parámetros de seguridad configurables.

## Estado del desarrollo

Actualmente en iteración 1: esqueleto del proyecto e infraestructura de
despliegue.

## Licencia

MIT — véase [LICENSE](LICENSE).
