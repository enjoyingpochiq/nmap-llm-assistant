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
- 8 GB de RAM como mínimo (LLaMA 3 8B cuantizado se ejecuta en CPU)

## Puesta en marcha

```bash
make up                  # Levantar contenedores
make pull-model          # Descargar el modelo
make shell               # Acceder al CLI interactivo
make down                # Detener
```

## Configuración de seguridad

La primera vez que se arranca el sistema se genera un fichero
`config/security.yaml` con valores por defecto. Puedes editarlo para
personalizar:

- `extra_allowed_flags`: flags Nmap adicionales más allá de la whitelist
  por defecto.
- `extra_allowed_networks`: redes (CIDR) adicionales que se pueden
  escanear, además de RFC 1918 + loopback + link-local.
- `allow_public_targets`: permitir IPs públicas sin confirmación
  adicional (NO recomendado).
- `extra_allowed_nse_categories`: habilitar categorías NSE peligrosas
  (`intrusive`, `exploit`, `vuln`, `dos`, `brute`).
- `rate_limit_seconds`: intervalo mínimo entre escaneos consecutivos.
- `max_regeneration_attempts`: número de re-intentos cuando el
  validador rechaza un comando.

Tras editar el fichero, reinicia la aplicación.

## Arquitectura

- `cli/` — Interfaz interactiva con `rich`.
- `orchestrator/` — Coordinación, ciclo de re-generación y rate limiting.
- `llm/` — Comunicación con Ollama, generación e interpretación.
- `validator/` — Cuatro capas: sintáctica, lista blanca de flags,
  validación de objetivos, riesgo y privilegios.
- `executor/` — Ejecución de Nmap con `subprocess`.
- `config/` — Carga de configuración YAML con defaults.
- `history/` — Pendiente (iteración 5).
- `export/` — Pendiente (iteración 6).

## Estado del desarrollo

- [x] **Iteración 1:** Esqueleto e infraestructura Docker.
- [x] **Iteración 2:** Núcleo funcional (generación → validación → ejecución).
- [x] **Iteración 3:** Validador completo, ciclo de re-generación, rate limiting, configuración.
- [x] **Iteración 4:** Interpretación de resultados y sugerencias (RF-05, RF-06).
- [x] **Iteración 5:** Historial y contexto conversacional (RF-07, RF-10, RS-04, RNF-09).
- [x] **Iteración 6:** Aviso legal (CU-05), dry-run (CU-03), exportación (CU-04), configuración via CLI (CU-06).
- [ ] **Iteración 7:** Enmascaramiento de logs, pruebas finales.

## Desarrollo

```bash
make install-dev         # Instala el paquete con dependencias de desarrollo
make test                # Ejecuta los tests
make test-cov            # Tests con cobertura
make lint                # Comprueba el código con ruff
make format              # Formatea con ruff
```

## Licencia

MIT — véase [LICENSE](LICENSE).
