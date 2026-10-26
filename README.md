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

## Pruebas

Desde la raíz del proyecto:

```bash
pytest
```

## Estructura del proyecto

- `src/db/`: esquema SQLite (`schema.sql`) y capa de acceso a la base de datos (`Database`).
- `src/parsers/`: parsers de la salida de las herramientas (por ahora, XML de Nmap).
- `src/rules/`: motor de reglas que genera hallazgos a partir de los servicios detectados.
- `tests/`: tests con pytest y datos de ejemplo en `tests/data/`.
