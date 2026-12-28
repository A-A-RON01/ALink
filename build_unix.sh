#!/usr/bin/env bash
# Build native OmniLink executables on macOS or Linux (must run on the target OS).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

PY="${PYTHON:-python3}"
OS_NAME="$(uname -s)"

case "$OS_NAME" in
  Darwin)
    echo "[build_unix] Building on macOS ($(uname -m))"
    ;;
  Linux)
    echo "[build_unix] Building on Linux ($(uname -m))"
    if ! "$PY" -c "import tkinter" 2>/dev/null; then
      echo "[build_unix] Missing tkinter for the GUI. Install python3-tk first, e.g.:"
      echo "  sudo apt-get install python3-tk"
      echo "Or build headless entries only: python build_exe.py --only mcp"
      exit 1
    fi
    ;;
  *)
    echo "Unsupported platform: $OS_NAME"
    exit 1
    ;;
esac

VENV="$ROOT/.venv-build"
if [ ! -x "$VENV/bin/python" ]; then
  "$PY" -m venv "$VENV"
fi
source "$VENV/bin/activate"

python -m pip install --upgrade pip
python -m pip install -e . pyinstaller
python build_exe.py

echo ""
echo "[build_unix] Done. Outputs in $ROOT/dist:"
ls -lh "$ROOT/dist"
echo "[build_unix] On macOS, GUI app bundle is dist/OmniLinkGUI.app if windowed bundle mode was used;"
echo "            also see dist/OmniLinkGUI binary for CLI/direct launch."
