#!/usr/bin/env bash
# run_demo.sh
# NetWatch — One-command demo launcher.
# Starts a Python HTTP server and opens the dashboard in the browser.

set -e

PORT=8080
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "╔══════════════════════════════════════════╗"
echo "║   NetWatch — Network Security Analyzer   ║"
echo "╚══════════════════════════════════════════╝"
echo ""

# ── Check Python ──────────────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    echo "❌  Python 3 is required but not found. Please install it first."
    exit 1
fi

# ── Check if port is free ─────────────────────────────────────────────────────
if lsof -Pi :$PORT -sTCP:LISTEN -t &>/dev/null; then
    echo "⚠️   Port $PORT is already in use. Trying $((PORT+1))..."
    PORT=$((PORT+1))
fi

echo "🚀  Starting HTTP server on http://localhost:$PORT"
echo "📁  Serving from: $ROOT"
echo ""
echo "    Open http://localhost:$PORT in your browser."
echo "    Press Ctrl+C to stop."
echo ""

# ── Open browser (best-effort) ────────────────────────────────────────────────
open_browser() {
    local url="http://localhost:$PORT"
    if command -v xdg-open &>/dev/null; then
        xdg-open "$url" &
    elif command -v open &>/dev/null; then
        open "$url" &
    elif command -v start &>/dev/null; then
        start "$url" &
    fi
}

# Give the server a moment to start
(sleep 1 && open_browser) &

# ── Start server ──────────────────────────────────────────────────────────────
cd "$ROOT"
python3 -m http.server $PORT
