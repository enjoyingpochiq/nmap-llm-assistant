# nmap-llm-assistant

Asistente en lenguaje natural para Nmap basado en LLMs locales (LLaMA vía Ollama).

Trabajo de Fin de Grado — Grado en Ingeniería Informática, Universidad de Málaga.

## Descripción

Permite realizar análisis de red con Nmap mediante instrucciones en lenguaje
natural. El sistema delega en un modelo de lenguaje local:

- La generación de comandos Nmap a partir de instrucciones del usuario.
- La validación y filtrado de seguridad de cada comando antes de ejecutarlo.
- La interpretación de los resultados en lenguaje natural, con sugerencias.

Toda la inferencia ocurre **localmente**, sin enviar datos a servicios de
terceros, mediante Ollama y un modelo cuantizado.

## Requisitos

- Docker y Docker Compose.
- Sistema operativo Linux (probado en Kali).
- 8 GB de RAM como mínimo (LLaMA 3 8B cuantizado en CPU).
- Conexión a internet la primera vez (para descargar el modelo).

## Puesta en marcha

```bash
make up                  # Levantar contenedores (app + ollama)
make pull-model          # Descargar el modelo (~5 GB, primera vez)
make shell               # Acceder al CLI interactivo
make down                # Detener los contenedores
```

En la primera ejecución se mostrará un aviso legal que debe aceptarse
explícitamente para usar el sistema.

## Uso

Una vez en el CLI:

```
> escanea los puertos abiertos de localhost
> detecta el sistema operativo de 192.168.1.1
> ahora hazle detección de versiones a esos puertos
```

### Comandos especiales

- `:dry <instrucción>` — Genera y explica un comando sin ejecutarlo (CU-03).
- `:export [N] [txt|pdf]` — Exporta una entrada del historial (CU-04).
- `:history` — Muestra el historial de la sesión.
- `:clear` — Vacía el historial (no afecta al log de auditoría).
- `:config` — Muestra la configuración actual.
- `:config allow-flag <flag>` — Permite un flag adicional en la sesión.
- `:config allow-network <cidr>` — Permite una red adicional en la sesión.
- `:config set <key> <value>` — Modifica un parámetro escalar.
- `:feedback bad` — Marca el último comando generado como incorrecto.
- `:correct <comando>` — Aporta el comando correcto para la última instrucción.
- `:cache [stats|clear]` — Estadísticas o limpieza de la caché.
- `:debug-context` — Muestra el contexto que se enviaría al LLM (depuración).
- `:help` — Muestra la ayuda.
- `exit` — Finaliza la sesión.

## Configuración de seguridad

El primer arranque genera `config/security.yaml` con valores por defecto.
Edita ese fichero para personalizar:

- `extra_allowed_flags` — flags Nmap adicionales más allá de la whitelist.
- `extra_allowed_networks` — redes (CIDR) adicionales escaneables.
- `allow_public_targets` — permitir IPs públicas sin confirmación (no recomendado).
- `extra_allowed_nse_categories` — habilitar categorías NSE peligrosas (`intrusive`, `exploit`, `vuln`, `dos`, `brute`).
- `rate_limit_seconds` — intervalo mínimo entre escaneos consecutivos.
- `max_regeneration_attempts` — re-intentos cuando el validador rechaza.

Reinicia la aplicación tras editar el fichero.

### Variables de entorno

- `OLLAMA_HOST` — URL del servidor Ollama (por defecto `http://localhost:11434`).
- `NMAP_ASSISTANT_MODEL` — Modelo a utilizar (por defecto `llama3:8b`).
- `NMAP_ASSISTANT_PROFILE` — Perfil de despliegue: `cpu_only` o `gpu_accelerated`. Sobrescribe el valor del YAML.
- `NMAP_ASSISTANT_TIMEOUT` — Timeout de Nmap en segundos (defecto 600).
- `NMAP_ASSISTANT_LLM_TIMEOUT` — Timeout para generación (defecto 180).
- `NMAP_ASSISTANT_LLM_INTERP_TIMEOUT` — Timeout para interpretación (defecto 600).
- `NMAP_ASSISTANT_AUDIT_LOG` — Ruta del log JSONL (defecto `/app/logs/audit.jsonl`).
- `NMAP_ASSISTANT_EXPORT_DIR` — Directorio de exportaciones (defecto `/app/exports/`).
- `NMAP_ASSISTANT_STATE_DIR` — Directorio para caché y feedback persistentes (defecto `/app/state/`).

## Arquitectura

- `cli/` — Interfaz interactiva con `rich` y aviso legal.
- `orchestrator/` — Coordinación, ciclo de re-generación y rate limiting.
- `llm/` — Comunicación con Ollama, prompts, parser de interpretación, contexto.
- `validator/` — Cuatro capas: sintáctica, lista blanca de flags, validación
  de objetivos, riesgo y privilegios.
- `executor/` — Ejecución de Nmap con interrupción segura (RF-11) y parser.
- `history/` — Historial de sesión + log JSONL con redacción de credenciales.
- `export/` — Exportación de entradas a TXT y PDF.
- `config/` — Carga de configuración YAML con autogeneración por defecto.
- `cache/` — Caché exacta de generaciones (Iteración 8).
- `feedback/` — Bucle de retroalimentación con few-shot dinámico (Iteración 8).
- `rag/` — Recuperación semántica para few-shot (Fase 2, sólo perfil GPU).

## Perfiles de despliegue

El sistema soporta dos perfiles definidos en `security.yaml`:

- **`cpu_only`** (por defecto) — inferencia 100% en CPU, sin RAG semántico.
  Diseñado para hardware doméstico moderno. Modelo recomendado:
  `llama3.2:3b` con cuantización Q4.

- **`gpu_accelerated`** — asume GPU CUDA con VRAM suficiente para cargar
  simultáneamente el modelo de generación (recomendado `llama3.1:8b-instruct-q5_K_M`)
  y un modelo de embeddings (`nomic-embed-text`). Activa el RAG semántico
  sobre el feedback del usuario y reincorpora explicaciones enriquecidas
  en las interpretaciones.

El perfil se puede forzar también con la variable de entorno
`NMAP_ASSISTANT_PROFILE`, lo que facilita los benchmarks comparativos
sin tocar la configuración.

## Banco de pruebas

El script `scripts/benchmark.py` ejecuta una suite fija de instrucciones
representativas y mide la latencia de generación e interpretación. Genera
un informe JSON con métricas agregadas que constituye la evidencia
experimental del Capítulo 6 de la memoria:

```bash
NMAP_ASSISTANT_PROFILE=cpu_only python scripts/benchmark.py \
    --output results/bench_cpu.json
NMAP_ASSISTANT_PROFILE=gpu_accelerated python scripts/benchmark.py \
    --output results/bench_gpu.json
```

## Estado del desarrollo

- [x] **Iteración 1:** Esqueleto e infraestructura Docker.
- [x] **Iteración 2:** Núcleo funcional (generación → validación → ejecución).
- [x] **Iteración 3:** Validador completo, ciclo de re-generación, rate limiting, configuración.
- [x] **Iteración 4:** Interpretación de resultados y sugerencias (RF-05, RF-06).
- [x] **Iteración 5:** Historial y contexto conversacional (RF-07, RF-10, RS-04, RNF-09).
- [x] **Iteración 6:** Aviso legal (CU-05), dry-run (CU-03), exportación (CU-04), configuración via CLI (CU-06).
- [x] **Iteración 7:** Interrupción segura (RF-11), redacción reforzada, tests end-to-end.
- [x] **Iteración 8 (Fase 1):** Perfiles de despliegue, caché exacta, feedback loop con few-shot dinámico.
- [x] **Iteración 8 (Fase 2):** RAG semántico, modelos por perfil, interpretación enriquecida, benchmark experimental.

## Desarrollo

```bash
make install-dev         # Instala el paquete con dependencias de desarrollo
make test                # Ejecuta los tests
make test-cov            # Tests con cobertura
make lint                # Comprueba el código con ruff
make format              # Formatea con ruff
```

## Solución de problemas

**El modelo tarda mucho en responder.** Es esperado en CPU. La primera carga
del modelo en memoria puede tardar varios minutos; las llamadas posteriores
son más rápidas. Si los timeouts no son suficientes, ajústalos con las
variables de entorno indicadas arriba. Considera también modelos más
pequeños como `llama3.2:3b`.

**El comando se rechaza con "flag no permitido".** El validador aplica una
lista blanca por defecto. Si necesitas un flag concreto, añádelo a
`extra_allowed_flags` en `config/security.yaml` (permanente) o usa
`:config allow-flag <flag>` en la sesión actual.

**Quiero escanear una IP pública.** Por defecto se rechazan. Puedes activar
`allow_public_targets: true` en la configuración o aceptar la doble
confirmación cuando el sistema lo solicite.

**La interpretación falla por timeout.** Aumenta `NMAP_ASSISTANT_LLM_INTERP_TIMEOUT`
o reduce el ámbito del escaneo. Las salidas con muchos `Service Fingerprint`
sin reconocer se sanitizan automáticamente para reducir el coste, pero
algunos escaneos masivos pueden seguir excediendo el timeout.

**Backspace y flechas no funcionan en el CLI.** Verifica que has reconstruido
la imagen Docker tras la última actualización. La imagen incluye `libreadline`
y configura `TERM=xterm-256color`.

## Licencia

MIT — véase [LICENSE](LICENSE).
