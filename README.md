# ORCA — Organized Recon & Context Analyzer

ORCA es una herramienta de reconocimiento para auditorías de hacking ético, organizada por proyectos y manejada desde una aplicación web local. Lanza Nmap con detección de versiones y el script vulners, cruza cada CVE con copias locales de Exploit-DB, KEV de CISA y EPSS, y las prioriza en un ranking de 0 a 100 con su fase del ataque (MITRE ATT&CK, orientativa). Permite reevaluar el activo: reescaneos, comparación entre escaneos y estados y notas que se heredan de un escaneo al siguiente. Incluye un módulo de IA local opcional (Ollama). ORCA reconoce y sugiere; nunca explota.

## Requisitos

- Linux (probado en Ubuntu dentro de VirtualBox).
- Python 3 (probado con 3.14) con el paquete `venv`.
- Git.
- Nmap con el script NSE `vulners` (probado con Nmap 7.98, que ya lo incluye). ORCA usa escaneo TCP connect (`-sT`), así que no necesita `sudo`.
- Acceso a Internet: para descargar las fuentes de datos (Exploit-DB, KEV y EPSS) y para el script `vulners`, que consulta vulners.com durante el escaneo.
- Un navegador web.
- Opcional: [Ollama](https://ollama.com) para la IA local (ver [IA local](#ia-local-opcional) y sus requisitos de hardware).

## Instalación

En Ubuntu/Debian, instala primero las dependencias del sistema:

```bash
sudo apt install nmap git python3-venv
```

Después, clona el repositorio y crea el entorno virtual:

```bash
git clone https://github.com/Ferno15/orca.git
cd orca
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Ejecución

**Recomendado: acceso directo en el menú de aplicaciones.** Instálalo una vez desde la carpeta del repositorio (con el entorno virtual ya creado):

```bash
bash scripts/install_launcher.sh
```

El script crea el lanzador `~/.local/share/applications/orca.desktop` para el usuario actual (no necesita `sudo`). Este ejecuta `.venv/bin/python -m src.web` desde la carpeta del repositorio, con el icono de ORCA. Después, busca «ORCA» en el menú de aplicaciones; si no aparece enseguida, cierra la sesión y vuelve a entrar. Si mueves la carpeta del repositorio, vuelve a ejecutar el script.

**Alternativa: desde la terminal**, en la carpeta del repositorio. Es útil sin escritorio o para ver los mensajes del servidor:

```bash
.venv/bin/python -m src.web
```

Al arrancar:

- La aplicación escucha solo en `127.0.0.1` (nunca en la red), en el puerto `8765`; si está ocupado, usa uno libre que elige el sistema. La dirección se muestra en la terminal.
- Abre el navegador por defecto en la aplicación.
- Si ya hay una instancia en marcha, no arranca otra: abre el navegador en la existente.

Los datos se guardan en `~/.orca/`:

| Ruta | Contenido |
|---|---|
| `~/.orca/orca.db` | Base de datos SQLite (proyectos, escaneos, hallazgos, estados y notas) |
| `~/.orca/data/` | Copias locales de las fuentes (`files_exploits.csv`, `kev.json`, `epss.csv.gz`) |
| `~/.orca/scans/` | XML de Nmap de cada escaneo |

Para cerrar ORCA, usa el botón **Cerrar ORCA** de la cabecera: cerrar la pestaña del navegador no detiene el servidor (y los escaneos en curso se interrumpen al cerrarlo). Desde la terminal también vale `Ctrl+C`. Tras reiniciar ORCA, recarga las pestañas que tuvieras abiertas: el token de seguridad cambia en cada arranque y las pestañas antiguas no podrán enviar acciones.

## Primeros pasos

1. En **Fuentes de datos**, pulsa **Actualizar todas** para descargar Exploit-DB, KEV y EPSS (o **Actualizar** en cada una).
2. En **Proyectos**, pulsa **Nuevo proyecto**, rellena el nombre y el **Objetivo** y pulsa **Crear proyecto**.
3. Dentro del proyecto, pulsa **Nuevo escaneo**, elige **Nivel 2 · Barrido completo** (los 1.000 puertos más comunes o todos), marca la casilla «Confirmo que tengo autorización para escanear…» y pulsa **Lanzar escaneo**.
4. Cuando termine, revisa las pestañas **Resumen**, **Ranking**, **Reglas** y **Cambios**. En **Ranking**, pulsa una CVE para abrir su detalle y fijar su **Estado** (Pendiente, Verificado, Falso positivo o Descartado) y sus **Notas**, y pulsa **Guardar**.
5. Opcional, con la IA local: **Sugerir verificación** en el detalle de cada CVE y **Generar análisis** en la sección «Análisis del objetivo (IA)» de la pestaña **Resumen**.
6. Para reevaluar el activo, lanza un **Nivel 1 · Centinela** (reescanea los puertos abiertos del último escaneo; los estados y notas se heredan) o pulsa **Actualizar inteligencia** para volver a cruzar el escaneo con las copias locales de Exploit-DB, KEV y EPSS (actualízalas antes en **Fuentes de datos**; no reescanea). La pestaña **Cambios** muestra las diferencias con el escaneo anterior.

## IA local (opcional)

El panel de detalle de cada CVE puede pedir a un modelo local (con [Ollama](https://ollama.com)) una sugerencia de cómo verificarla, y cada escaneo puede pedir un análisis del objetivo (vectores de ataque y razonamiento). Todo se ejecuta en el propio equipo: los datos del objetivo no salen a internet. La IA es opcional: sin Ollama, ORCA funciona igual y las secciones de IA muestran el motivo por el que no está disponible.

```bash
curl -fsSL https://ollama.com/install.sh | sh   # instala Ollama (Linux)
ollama pull qwen2.5:7b                          # descarga el modelo por defecto
```

Se configura con variables de entorno (no desde la web):

| Variable | Por defecto | Uso |
|---|---|---|
| `ORCA_OLLAMA_URL` | `http://127.0.0.1:11434` | Dirección de la API de Ollama |
| `ORCA_OLLAMA_MODEL` | `qwen2.5:7b` | Modelo que se usa |
| `ORCA_OLLAMA_TIMEOUT` | `120` | Segundos máximos de espera por sugerencia de CVE (el análisis del objetivo usa su propio tiempo de espera, 180 s) |

El estado de Ollama aparece en la página "Fuentes de datos".

### Requisitos de hardware recomendados para la IA

Se indica qué está medido y qué es una estimación.

**Recomendado: `qwen2.5:7b`** (el modelo por defecto; descarga de unos 4,7 GB)

- 16 GB de RAM en total (el modelo necesita unos 6-8 GB libres) y 8 núcleos de CPU.
- Medido: en una VM Ubuntu de VirtualBox con 16 GB de RAM y 8 vCPU, solo con CPU, unos 11 tokens/s; el análisis del objetivo tarda menos de un minuto.
- Estimado (no probado): si hay una GPU compatible, Ollama la usa automáticamente y va más rápido.

**Alternativa ligera: `llama3.2:3b`** (unos 2 GB), para equipos con unos 8 GB de RAM:

```bash
ollama pull llama3.2:3b
export ORCA_OLLAMA_MODEL=llama3.2:3b
```

- Medido en el mismo equipo: unos 21 tokens/s, pero con peor calidad (en las pruebas malinterpretó cifras como el EPSS).

**Nota para VirtualBox en Windows:** si la VM va en modo lento (icono de la tortuga en la barra de estado), Windows está usando su propio hipervisor. Hay que desactivar Hyper-V, la Plataforma de máquina virtual y la seguridad basada en virtualización (incluida la integridad de memoria) y reiniciar el equipo.

## Pruebas

Desde la raíz del proyecto (no hace falta activar el entorno virtual):

```bash
.venv/bin/pytest -q
```

## Estructura del proyecto

- `src/web/`: aplicación web (FastAPI, plantillas Jinja y HTMX), arranque (`__main__.py`), escaneos en segundo plano (`jobs.py`) y bastionado (`security.py`).
- `src/scanning/`: validación de objetivos y construcción y ejecución segura de los comandos de Nmap.
- `src/parsers/`: parsers del XML de Nmap y de las CVE del script `vulners`.
- `src/enrichment/`: descarga y estado de las fuentes locales y enriquecimiento con Exploit-DB, KEV y EPSS.
- `src/analysis/`: ranking, fase del ataque (MITRE ATT&CK), resumen por servicio, comparación entre escaneos y estados y notas heredados.
- `src/rules/`: motor de reglas que genera hallazgos a partir de los servicios detectados.
- `src/ai/`: IA local con Ollama (cliente HTTP, construcción de los prompts y guardado de sugerencias y análisis).
- `src/db/`: esquema SQLite (`schema.sql`) y capa de acceso a la base de datos (`Database`).
- `src/pipeline.py`: procesado completo de un XML de Nmap (parser, reglas, enriquecimiento y estados).
- `scripts/install_launcher.sh`: instala el lanzador de escritorio.
- `tests/`: tests con pytest y datos de ejemplo en `tests/data/`.

## Aviso de uso

Usa ORCA solo contra objetivos propios o con autorización expresa de su propietario. La casilla de autorización del escaneo deja constancia, pero la responsabilidad es de quien lo lanza. ORCA no explota vulnerabilidades: reconoce, prioriza y sugiere cómo verificarlas.
