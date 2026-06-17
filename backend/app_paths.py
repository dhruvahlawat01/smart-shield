"""
Resolve writable directories for logs and SQLite.

When packaged with PyInstaller (--onefile), bundled code lives under a
temporary _MEIPASS folder; data must live next to the .exe instead.
"""

from __future__ import annotations

import os
import sys


def is_frozen() -> bool:
    return getattr(sys, "frozen", False) and hasattr(sys, "executable")


def base_dir() -> str:
    """
    Directory used for logs/ and data/:
    - Frozen: folder containing the .exe (persistent, writable).
    - Dev: folder containing main.py (the backend/ directory).
    """
    if is_frozen():
        return os.path.dirname(os.path.abspath(sys.executable))
    # backend/app_paths.py -> backend/
    return os.path.dirname(os.path.abspath(__file__))


def log_dir() -> str:
    return os.path.join(base_dir(), "logs")


def data_dir() -> str:
    return os.path.join(base_dir(), "data")
