# -*- coding: utf-8 -*-
"""Create extension icons and Windows application icon from the design logo."""

from __future__ import annotations

import os
from PIL import Image

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGO = os.path.join(os.path.dirname(BASE), "download-guard-design", "assets", "logo.png")
ICON_DIRS = [
    os.path.join(BASE, "extension", "chromium", "icons"),
    os.path.join(BASE, "extension", "firefox", "icons"),
]

if not os.path.exists(LOGO):
    raise SystemExit("logo not found: " + LOGO)

src = Image.open(LOGO).convert("RGBA")
for directory in ICON_DIRS:
    os.makedirs(directory, exist_ok=True)
    for size in (16, 32, 48, 128):
        img = src.resize((size, size), Image.LANCZOS)
        img.save(os.path.join(directory, "icon%d.png" % size), "PNG")

# Multi-resolution ICO for Agent/NativeHost.
os.makedirs(os.path.join(BASE, "assets"), exist_ok=True)
src.save(
    os.path.join(BASE, "assets", "dlguard.ico"),
    format="ICO",
    sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
)
print("icons created")
