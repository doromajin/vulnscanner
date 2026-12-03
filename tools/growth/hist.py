import subprocess, json, datetime, re, sys

def git(*a, text=True):
    return subprocess.run(["git", *a], capture_output=True, text=text, encoding="utf-8" if text else None, errors="replace").stdout

commits = [l.split() for l in git("log", "--reverse", "--format=%H %ad", "--date=short").splitlines()]
first = datetime.date.fromisoformat(commits[0][1])
last = datetime.date.fromisoformat(commits[-1][1])

def commit_at(d):
    c = None
    for h, ds in commits:
        if ds <= d.isoformat():
            c = h
    return c

def snapshot(h):
    files = git("ls-tree", "-r", "--name-only", h).splitlines()
    py = [f for f in files if f.endswith(".py") and f.startswith("vulnscanner/")]
    tests = [f for f in files if f.endswith(".py") and f.startswith("tests/")]
    rules = 0
    def count(fs, pat):
        n = 0; loc = 0
        if not fs: return 0, 0
        p = subprocess.run(["git", "cat-file", "--batch"], input="".join(f"{h}:{f}\n" for f in fs).encode(),
                           capture_output=True)
        data = p.stdout
        i = 0
        while i < len(data):
            j = data.index(b"\n", i)
            hdr = data[i:j].split()
            if len(hdr) < 3: i = j + 1; continue
            size = int(hdr[2]); body = data[j + 1:j + 1 + size]
            i = j + 1 + size + 1
            t = body.decode("utf-8", "replace")
            loc += t.count("\n")
            if pat: n += len(re.findall(pat, t))
        return n, loc
    _, loc = count(py, None)
    t, tloc = count(tests, r"(?m)^\s*def test_")
    langs = len([f for f in py if re.search(r"/analyzers/ast_\w+\.py$", f)])
    return dict(loc=loc, test_funcs=t, test_loc=tloc, ast_analyzers=langs)

out = []
d = first
while d <= last + datetime.timedelta(days=13):
    dd = min(d, last)
    h = commit_at(dd)
    n = sum(1 for _, ds in commits if ds <= dd.isoformat())
    s = snapshot(h); s.update(date=dd.isoformat(), commits=n)
    out.append(s); print(s, file=sys.stderr)
    d += datetime.timedelta(days=14)
json.dump(out, open("hist.json", "w"))
