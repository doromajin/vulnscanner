"""Scan several repositories in a row and print one progress line per repository.

    python tools/batch_scan.py <out_dir> <repo_dir> [<repo_dir> ...]

Each result goes to <out_dir>/<repo name>.json. The line shows how many repositories are done,
the elapsed time and a remaining-time estimate from the repositories already finished (it is a
guess: repositories differ a lot in size). Nothing is added to the scan itself.
"""
import subprocess
import sys
import time
from pathlib import Path


def _fmt(sec: float) -> str:
    sec = int(sec)
    return f"{sec // 3600}h{sec % 3600 // 60:02d}m" if sec >= 3600 else f"{sec // 60}m{sec % 60:02d}s"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    out = Path(argv[0])
    out.mkdir(parents=True, exist_ok=True)
    repos = argv[1:]
    start = time.perf_counter()
    for i, repo in enumerate(repos, 1):
        name = Path(repo).name
        t0 = time.perf_counter()
        subprocess.run([sys.executable, "-m", "vulnscanner.cli", "scan", repo, "-o", str(out / f"{name}.json")],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elapsed = time.perf_counter() - start
        eta = elapsed / i * (len(repos) - i)
        print(f"[{i}/{len(repos)}] {name}  this {_fmt(time.perf_counter() - t0)}  "
              f"elapsed {_fmt(elapsed)}  remaining about {_fmt(eta)}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
