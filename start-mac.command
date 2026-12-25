#!/bin/bash
# One-click launcher for macOS. Double-click this file.
# First time only: make it runnable with  chmod +x start-mac.command
cd "$(dirname "$0")"
# -I (isolated mode): ignore PYTHON* environment variables and user site-packages
python3 -I menu.py
