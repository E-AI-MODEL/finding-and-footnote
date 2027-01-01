"""Offline update check. Pass two complete GitHub recursive git tree JSON files
(pinned commit, candidate commit). Exit 1 for changed manifest inputs, 2 for
invalid evidence. This does not update the pin or verify a deployment.
"""
import json
import re
import sys
from pathlib import Path


def check(manifest, old, new):
    def index(tree):
        if tree["truncated"] is not False or not re.fullmatch("[a-f0-9]{40}", tree["sha"]):
            raise ValueError("Incomplete tree")
        rows = tree["tree"]
        result = {x["path"]: (x["type"], x["mode"], x["sha"]) for x in rows}
        if len(result) != len(rows):
            raise ValueError("Duplicate path")
        return result

    a, b = index(old), index(new)
    if old["sha"] != manifest["commit"]:
        raise ValueError("Use the pinned commit as first tree")
    paths = {x["path"] for group in ("engine", "history") for x in manifest[group]}
    if not paths or any(a[p][0] != "blob" for p in paths):
        raise ValueError("Missing inputs")
    return dict(candidate=new["sha"], checked=len(paths),
                changed=sorted(p for p in paths if a[p] != b.get(p)))


if __name__ == "__main__":
    try:
        path = Path(__file__).resolve().parents[2] / "src/lib/engine/manifest.ts"
        data = json.loads(path.read_text().split("export const manifest: EngineManifest = ", 1)[1].strip().removesuffix(";"))
        result = check(data, *(json.loads(Path(p).read_text()) for p in sys.argv[1:]))
    except (ValueError, KeyError, TypeError, OSError, IndexError) as error:
        print(error, file=sys.stderr)
        sys.exit(2)
    print(json.dumps(result, sort_keys=True))
    sys.exit(int(bool(result["changed"])))
