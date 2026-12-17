"""Regenerate slmguard/taxonomy/atlas_snapshot.json from the official ATLAS data.

Usage: python scripts/update_atlas_snapshot.py [path-or-url-to-ATLAS.yaml]
"""

import json
import sys
import urllib.request
from pathlib import Path

import yaml

URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml"
src = sys.argv[1] if len(sys.argv) > 1 else URL
raw = urllib.request.urlopen(src).read() if src.startswith("http") else Path(src).read_bytes()  # noqa: S310
data = yaml.safe_load(raw)
out = {"source": "https://github.com/mitre-atlas/atlas-data (dist/ATLAS.yaml)",
       "atlas_version": str(data["version"]), "techniques": {}, "tactics": {}}
for matrix in data["matrices"]:
    out["techniques"].update({t["id"]: t["name"] for t in matrix["techniques"]})
    out["tactics"].update({t["id"]: t["name"] for t in matrix.get("tactics", [])})
dest = Path(__file__).resolve().parents[1] / "slmguard" / "taxonomy" / "atlas_snapshot.json"
dest.write_text(json.dumps(out, indent=1, sort_keys=True))
print(f"wrote {len(out['techniques'])} techniques (ATLAS {out['atlas_version']}) to {dest}")
