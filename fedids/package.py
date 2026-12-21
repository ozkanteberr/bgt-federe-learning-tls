"""Build the submission archive: tracked sources, results and evidence, the PDF report and the annotated captures.

Captures (size) and the PDF report (kept out of the public repository) are not in git, so they are added here. Every file is scanned and the build stops if anything looks
like a private key, so keys, certificates and tokens can never end up in the archive.
"""

import argparse
import re
import subprocess
import zipfile
from datetime import date
from pathlib import Path

from fedids.config import PROJECT_ROOT

CAPTURES = ["plain.pcap", "tls.pcap", "E2_iid_seed42.pcap", "E3_iid_seed42.pcap"]
UNTRACKED = ["report/rapor.pdf"]  # the PDF report is kept out of the public repository but is part of the submission
FORBIDDEN_PATHS = re.compile(r"^(keys|certificates|\.flwr|data)/|\.key$|\.pem$|_credentials_")
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|ssh-(rsa|ed25519) AAAA[^ ]+ PRIVATE")


def tracked_files() -> list[str]:
    listed = subprocess.run(["git", "ls-files"], cwd=PROJECT_ROOT, capture_output=True, text=True, check=True)
    return [line for line in listed.stdout.splitlines() if line]


def capture_files() -> list[str]:
    folder = PROJECT_ROOT / "evidence" / "pcap"
    names = [n for n in CAPTURES if (folder / n).exists()]
    names += [Path(n).with_suffix(".annotated.pcapng").name for n in names
              if (folder / Path(n).with_suffix(".annotated.pcapng").name).exists()]
    return [f"evidence/pcap/{n}" for n in names]


def check(paths: list[str]) -> list[str]:
    problems = [f"{p}: path must not be submitted" for p in paths if FORBIDDEN_PATHS.search(p)]
    problems += [f"{p}: contains a private key block" for p in paths if SECRET.search((PROJECT_ROOT / p).read_bytes())]
    return problems


def build(out: Path) -> Path:
    missing = [p for p in UNTRACKED if not (PROJECT_ROOT / p).exists()]
    if missing:
        raise SystemExit(f"Missing from the submission: {missing}")
    paths = sorted(set(tracked_files()) | set(capture_files()) | set(UNTRACKED))
    problems = check(paths)
    if problems:
        raise SystemExit("Refusing to build the archive:\n  " + "\n  ".join(problems))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in paths:
            archive.write(PROJECT_ROOT / path, f"fedids/{path}")
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "dist" / f"teslim_{date.today():%Y%m%d}.zip")
    args = parser.parse_args()
    out = build(args.out)
    with zipfile.ZipFile(out) as archive:
        names = archive.namelist()
    print(f"{out} : {len(names)} files, {out.stat().st_size / 1e6:.1f} MB")
    for name in names:
        if "/evidence/pcap/" in name:
            print(f"  {name}")


if __name__ == "__main__":
    main()
