# ORCA — Organized Recon & Context Analyzer

ORCA es una herramienta de reconocimiento para pentesting que orquesta herramientas existentes (empezando por Nmap) y almacena sus resultados en una base de datos SQLite organizada por hosts, puertos, servicios y hallazgos. Además, aplica reglas propias para detectar servicios inseguros.

## Requisitos

- Python 3
- Nmap instalado en el sistema
- Opcional: [Ollama](https://ollama.com) para la IA local (ver [IA local](#ia-local-opcional) y sus requisitos de hardware)

## Instalación

```bash
git clone https://github.com/Ferno15/orca.git
cd orca
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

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

Desde la raíz del proyecto:

```bash
pytest
```

## Estructura del proyecto

- `src/db/`: esquema SQLite (`schema.sql`) y capa de acceso a la base de datos (`Database`).
- `src/parsers/`: parsers de la salida de las herramientas (por ahora, XML de Nmap).
- `src/ai/`: IA local con Ollama (cliente HTTP, construcción del prompt y guardado de sugerencias).
- `src/rules/`: motor de reglas que genera hallazgos a partir de los servicios detectados.
- `tests/`: tests con pytest y datos de ejemplo en `tests/data/`.
