#!/usr/bin/env python3
"""Move VERSION to the next CalVer number: YEAR.MONTH.MINOR.

Within the same month the minor is incremented; a new month resets it to 0.
Run it, commit, then tag with exactly the value in VERSION.
"""
import datetime, pathlib, re, sys

f = pathlib.Path(__file__).resolve().parent.parent / "VERSION"
now = datetime.date.today()
prefix = f"{now.year}.{now.month:02d}"

cur = f.read_text().strip() if f.exists() else ""
m = re.fullmatch(r"(\d{4})\.(\d{2})\.(\d+)", cur)
minor = int(m.group(3)) + 1 if m and f"{m.group(1)}.{m.group(2)}" == prefix else 0

new = f"{prefix}.{minor}"
f.write_text(new + "\n")
print(f"{cur or '(none)'} -> {new}")
print(f"next: git commit -am 'release {new}' && git tag {new}")
