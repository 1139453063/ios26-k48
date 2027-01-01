#!/usr/bin/env python3
"""0264: deepen fast sampler frame walk from 6 to 14 frames."""
from pathlib import Path
p = Path("osfmk/kern/exception.c")
s = p.read_text()
old = "for (int i = 0; i < 6 && fp != 0 && (fp & 7) == 0; i++) {"
new = "for (int i = 0; i < 14 && fp != 0 && (fp & 7) == 0; i++) {"
if old not in s:
    print("0264: anchor not found (already patched?)"); raise SystemExit(0)
p.write_text(s.replace(old, new, 1))
print("0264: depth 14")
