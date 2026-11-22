#!/usr/bin/env bash
# Instala el lanzador de escritorio de ORCA para el usuario actual.
# Solo escribe en ~/.local/share/applications (no necesita sudo).
set -euo pipefail

# Carpeta absoluta del proyecto (la que contiene este script en scripts/)
PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$PROJECT_DIR/.venv/bin/python"
ICON="$PROJECT_DIR/src/web/static/img/orca-emblem.png"
APPS_DIR="$HOME/.local/share/applications"
DESKTOP_FILE="$APPS_DIR/orca.desktop"

if [ ! -x "$PYTHON" ]; then
    echo "Error: no se encuentra el entorno virtual en $PROJECT_DIR/.venv" >&2
    echo "Créalo antes de instalar el lanzador:" >&2
    echo "  cd \"$PROJECT_DIR\" && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
    exit 1
fi

if [ ! -f "$ICON" ]; then
    echo "Aviso: no se encuentra el icono en $ICON; el lanzador se instalará sin icono." >&2
fi

mkdir -p "$APPS_DIR"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=ORCA
Comment=Reconocimiento y priorización de vulnerabilidades para pentesting
Exec="$PYTHON" -m src.web
Path=$PROJECT_DIR
Icon=$ICON
Terminal=false
Categories=Security;Network;
EOF

chmod 644 "$DESKTOP_FILE"

# Refresca la caché de lanzadores de esa carpeta, si la herramienta está disponible
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi

echo "Lanzador instalado en: $DESKTOP_FILE"
echo "Búscalo en el menú de aplicaciones escribiendo «ORCA» (categorías Seguridad / Red)."
echo "Si no aparece enseguida, cierra la sesión y vuelve a entrar."
