#!/usr/bin/env python3
"""Writes NOTICES.txt: the licence of every crate in the binaries that the
SDK's own notices don't cover. Run it after a change of dependencies."""
import json, pathlib, subprocess

TARGET = "aarch64-unknown-linux-musl"
root = pathlib.Path(__file__).resolve().parent.parent


def cargo(*args):
    return subprocess.run(["cargo", *args], cwd=root, check=True, capture_output=True, text=True).stdout


def tree(package):
    lines = cargo("tree", "-p", package, "--target", TARGET, "-e", "normal", "--prefix", "none")
    return {tuple(l.split()[:2]) for l in lines.splitlines() if l}


mine = tree("cardputer-honeypot") - tree("gh0st-app")
out = ["The crates in Honeypot beside SDK v1, whose own notices are in", "gh0st-app-NOTICES.txt.", ""]
for p in sorted(json.loads(cargo("metadata", "--format-version", "1"))["packages"], key=lambda p: p["name"]):
    if (p["name"], "v" + p["version"]) not in mine or p["name"] == "cardputer-honeypot":
        continue
    out += ["=" * 72, f"{p['name']} {p['version']}: {p['license']}", p.get("repository") or "", ""]
    files = sorted(f for f in pathlib.Path(p["manifest_path"]).parent.iterdir()
                   if f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT")) and f.is_file())
    # Of a choice, the shorter text is enough.
    if " OR " in (p["license"] or "") and len(files) > 1:
        files = [f for f in files if "MIT" in f.name.upper()] or files[:1]
    if not files:
        print("no licence file:", p["name"], p["license"])
    out += [f.read_text(errors="replace").strip() + "\n" for f in files]
(root / "NOTICES.txt").write_text("\n".join(out) + "\n")
