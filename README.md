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

# Acceder al CLI interactivo
make shell

# Detener los contenedores
make down
```

Una vez en el CLI, escribe instrucciones como:

```
> escanea los puertos comunes de 192.168.1.1
> detecta el sistema operativo del host 10.0.0.5
> escaneo sigiloso completo de 192.168.1.0/24
```

El sistema te mostrará el comando Nmap generado, te pedirá confirmación y
ejecutará el escaneo si lo apruebas.

## Arquitectura

El sistema se organiza en los siguientes módulos:

- `cli/` — Interfaz interactiva.
- `orchestrator/` — Coordinación del flujo de operación.
- `llm/` — Comunicación con Ollama para generación e interpretación.
- `validator/` — Validación sintáctica, de *flags* y de rangos de IP.
- `executor/` — Ejecución de Nmap.
- `history/` — Registro de operaciones (pendiente).
- `export/` — Exportación de resultados (pendiente).
- `config/` — Parámetros de seguridad configurables (pendiente).

## Estado del desarrollo

- [x] **Iteración 1:** Esqueleto e infraestructura Docker.
- [x] **Iteración 2:** Núcleo funcional (generación → validación → ejecución).
- [ ] **Iteración 3:** Validador completo (lista blanca, rangos, riesgo).
- [ ] **Iteración 4:** Interpretación de resultados y sugerencias.
- [ ] **Iteración 5:** Historial y contexto conversacional.
- [ ] **Iteración 6:** Aviso legal, configuración, dry-run, exportación.
- [ ] **Iteración 7:** Rate limiting, enmascaramiento de logs, pruebas finales.

## Desarrollo

```bash
# Instalación local con dependencias de desarrollo
make install-dev

# Ejecutar los tests
make test

# Comprobar el código con ruff
make lint
```

## Licencia

MIT — véase [LICENSE](LICENSE).
