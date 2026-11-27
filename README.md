# ORCA — Organized Recon & Context Analyzer

ORCA es una herramienta de reconocimiento para pentesting que orquesta herramientas existentes (empezando por Nmap) y almacena sus resultados en una base de datos SQLite organizada por hosts, puertos, servicios y hallazgos. Además, aplica reglas propias para detectar servicios inseguros.

## Requisitos

- Python 3
- Nmap instalado en el sistema

## Instalación

```bash
git clone https://github.com/Ferno15/orca.git
cd orca
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## IA local (opcional)

El panel de detalle de cada CVE puede pedir a un modelo local (con [Ollama](https://ollama.com)) una sugerencia de cómo verificarla. Todo se ejecuta en el propio equipo: los datos del objetivo no salen a internet. Sin Ollama, ORCA funciona igual y la sección muestra el motivo por el que no está disponible.

```bash
curl -fsSL https://ollama.com/install.sh | sh   # instala Ollama (Linux)
ollama pull llama3.2:3b                         # descarga el modelo por defecto
```

Se configura con variables de entorno (no desde la web):

| Variable | Por defecto | Uso |
|---|---|---|
| `ORCA_OLLAMA_URL` | `http://127.0.0.1:11434` | Dirección de la API de Ollama |
| `ORCA_OLLAMA_MODEL` | `llama3.2:3b` | Modelo que se usa |
| `ORCA_OLLAMA_TIMEOUT` | `120` | Segundos máximos de espera por sugerencia |

El estado de Ollama aparece en la página "Fuentes de datos".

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
