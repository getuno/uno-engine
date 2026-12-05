#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run every check of formal/REGISTRY.toml twice: as is (expect PASS) and on its mutant (expect FAIL).

Not for the dev machine: Kani, CBMC, TLC, Lean and Docker run here. Only on a temporary machine (project rule of 19.11).

    formal/run_mutants.py                      every check, green then red, in scratch worktrees of HEAD
    formal/run_mutants.py --tool cbmc          one tool (kani, cbmc, aeneas, tla, cpp-diff); --id <id> (repeatable)
    formal/run_mutants.py --green-only | --red-only
    formal/run_mutants.py --jobs 3             checks in parallel (one worktree and one cargo target per worker)
    formal/run_mutants.py --update             write the results back into formal/REGISTRY.toml (see below)
    formal/run_mutants.py --list               what would run, nothing is run

Green: `run` exits 0 and its log matches `green_expect` (if given). Red: the mutant is applied in the scratch
worktree (`patch`: git apply; `config`/`env`/`builtin`: the record's `red_run` says how), `red_run` (default
`run`) is run and its log must match `red_expect` and must not match `red_forbid` — the exit status does not
count (a red run fails by design; a build error does not match red_expect and is NOT red).
Memory: `ulimit -v` (default 9.5 GB, --mem-kib) for Kani and CBMC; TLC is bounded by its -Xmx; Lean and Docker
are not limited (they reserve address space). Logs (*.log.gz) and results.tsv: formal/mutant-runs/<UTC time>/.
--update: red seen -> red_seen = true and red_note; green PASS of a check that was not_run/did_not_fit ->
status = "proven" and green = "<date> run_mutants on <commit>". A green FAIL is printed as a finding and
changes nothing (properties are not weakened: report it). The reconciled commit is never set here: it
says a person compared the model with the code.
Tools from the environment: cargo kani; cbmc on PATH (or ~/opt/cbmc/usr/bin); formal/aeneas/env.sh
(AENEAS_HOME); JAVA and TLA2TOOLS (or java and ~/opt/tla2tools.jar); docker for cpp-diff. A tool that is
missing makes its checks SKIP, not FAIL. Python stdlib only.
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import gzip
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import tomllib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REGISTRY = os.path.join(ROOT, "formal", "REGISTRY.toml")
LIMITED = {"kani", "cbmc"}
lock = threading.Lock()


def sh(cmd, cwd, log, timeout, mem_kib, env):
    pre = f"ulimit -v {mem_kib}; " if mem_kib else ""
    with open(log, "w") as f:
        f.write(f"$ {cmd}\n")
        f.flush()
        # its own process group: on a timeout the whole group goes (19.11: killing bash alone left cbmc running for hours)
        p = subprocess.Popen(["bash", "-c", pre + cmd], cwd=cwd, stdout=f, stderr=subprocess.STDOUT, env=env,
                             start_new_session=True)
        try:
            rc = p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            rc = 124
            f.write(f"\n### TIMEOUT after {timeout} s\n")
    with open(log, errors="replace") as f:
        f.readline()  # the "$ command" line: not output (a regex must not match the command itself)
        return rc, f.read()


# a mutant run that ended this way says nothing about the mutant (it is not RED, whatever its last line says)
RED_INVALID = re.compile(r"Out of memory|ran out of memory|CBMC failed with status 6|std::bad_alloc|### TIMEOUT|Killed")


def red_log_is_verdict(logdir, cid, tool):
    """the mutant run in logdir ended in a counterexample, not in a resource failure (see RED_INVALID)"""
    def read(stem):
        for p in (os.path.join(logdir, stem + ".gz"), os.path.join(logdir, stem)):
            if os.path.exists(p):
                return (gzip.open(p, "rt", errors="replace") if p.endswith(".gz") else open(p, errors="replace")).read()
        return None
    text = read(f"{cid}.red.log")
    if text is not None and text.startswith("(same run as the green one)"):
        text = read(f"{cid}.green.log")
    if text is None:
        return False
    return not RED_INVALID.search(text) and (tool != "kani" or "Status: FAILURE" in text)


def tool_missing(tool, env):
    if tool == "kani":
        return None if subprocess.run(["bash", "-c", "cargo kani --version"], env=env, capture_output=True).returncode == 0 else "cargo kani not installed"
    if tool == "cbmc":
        return None if shutil.which("cbmc", path=env["PATH"]) else "cbmc not on PATH"
    if tool == "aeneas":
        return None if env.get("AENEAS_HOME") and os.path.isdir(env["AENEAS_HOME"]) else "AENEAS_HOME not set"
    if tool == "tla":
        jar = env.get("TLA2TOOLS", os.path.expanduser("~/opt/tla2tools.jar"))
        java = env.get("JAVA", "java")
        return None if os.path.exists(jar) and shutil.which(java, path=env["PATH"]) else "java or tla2tools.jar missing"
    if tool == "cpp-diff":
        return None if shutil.which("docker", path=env["PATH"]) else "docker missing"
    return None


def prepare_worktree(path):
    if os.path.exists(path):
        subprocess.run(["git", "-C", ROOT, "worktree", "remove", "--force", path], capture_output=True)
    subprocess.run(["git", "-C", ROOT, "worktree", "add", "--detach", "--quiet", path, "HEAD"], check=True)
    # untracked inputs some checks need: the fetched vendor tree and the V13 libvmm build (symlinked, read-only use)
    for rel in ("vendor", os.path.join("build", "v13")):
        src = os.path.join(ROOT, rel)
        dst = os.path.join(path, rel)
        if os.path.isdir(src) and not os.path.exists(dst):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.symlink(src, dst)


def restore(path):
    subprocess.run(["git", "-C", path, "checkout", "--quiet", "--", "."], check=True)


def one(c, wt, logdir, a, env):
    cid, tool = c["id"], c["tool"]
    res = {"id": cid, "tool": tool, "green": "-", "red": "-", "secs": 0, "note": ""}
    miss = tool_missing(tool, env)
    if miss:
        res["green"] = res["red"] = "SKIP"
        res["note"] = miss
        return res
    mem = a.mem_kib if tool in LIMITED else 0
    t0 = dt.datetime.now()
    restore(wt)
    green_log_text = None
    if not a.red_only:
        log = os.path.join(logdir, f"{cid}.green.log")
        rc, text = sh(c["run"], wt, log, a.timeout, mem, env)
        ok = rc == 0 and (not c.get("green_expect") or re.search(c["green_expect"], text, re.M))
        res["green"] = "PASS" if ok else ("TIMEOUT" if rc == 124 else f"FAIL(rc={rc})")
        green_log_text = text
    if not a.green_only:
        kind = c["mutant_kind"]
        if kind == "none":
            res["red"] = "NO_MUTANT"
        else:
            log = os.path.join(logdir, f"{cid}.red.log")
            red_cmd = c.get("red_run") or c["run"]
            applied = True
            if kind == "patch":
                r = subprocess.run(["git", "-C", wt, "apply", os.path.join(wt, c["mutant"])], capture_output=True, text=True)
                applied = r.returncode == 0
                if not applied:
                    res["red"] = "PATCH_FAILED"
                    res["note"] = r.stderr.strip()[:200]
            if applied:
                if kind == "builtin" and red_cmd == c["run"] and green_log_text is not None:
                    text = green_log_text  # the run carries its own mutant runs (CBMC run.sh)
                    with open(log, "w") as f:
                        f.write("(same run as the green one)\n")
                else:
                    _, text = sh(red_cmd, wt, log, a.timeout, mem, env)
                red = re.search(c["red_expect"], text, re.M) and not (c.get("red_forbid") and re.search(c["red_forbid"], text, re.M))
                # 20.11: "VERIFICATION:- FAILED" also ends a Kani run whose solver ran out of memory — 16 checks had
                # red_seen from such runs. A red is a counterexample: no resource failure, and for Kani a failed check
                bad = RED_INVALID.search(text)
                if bad or (red and tool == "kani" and not re.search(r"Status: FAILURE", text)):
                    res["red"] = "RED_INVALID"
                    res["note"] = (res["note"] + " " if res["note"] else "") + "mutant run not a verdict: " + (bad.group(0) if bad else "no failed check (Status: FAILURE)")
                else:
                    res["red"] = "RED" if red else "NOT_RED"
            restore(wt)
    res["secs"] = int((dt.datetime.now() - t0).total_seconds())
    with lock:
        print(f"{cid:55} green {res['green']:12} red {res['red']:12} {res['secs']:6}s {res['note']}", flush=True)
        # each verdict at once (19.11: the temp machine rebooted after 7 h, results.tsv is written only at the end):
        # formal/run_mutants.py --from-partial <logdir> puts these into the registry
        with open(os.path.join(logdir, "results.partial.tsv"), "a") as f:
            f.write(f"{cid}\t{c['tool']}\t{res['green']}\t{res['red']}\t{res['secs']}\t{res['note']}\n")
    return res


def find_block(lines, cid):
    """[first, last] line of the [[check]] record with this id."""
    lo = hi = None
    for i, line in enumerate(lines):
        if line.startswith("[["):
            if lo is not None:
                return lo, hi
            start = i
        if line == f"id = {json_str(cid)}":
            lo = start
        if lo is not None and line.strip():
            hi = i
    return (lo, hi) if lo is not None else None


def setkey(lines, cid, key, value, after=None):
    lo, hi = find_block(lines, cid)
    for j in range(lo, hi + 1):
        if lines[j].startswith(f"{key} = "):
            lines[j] = f"{key} = {value}"
            return
    at = hi
    for j in range(lo, hi + 1):
        if after and lines[j].startswith(f"{after} = "):
            at = j
    lines.insert(at + 1, f"{key} = {value}")


def update_registry(results, commit, stamp):
    lines = open(REGISTRY, encoding="utf-8").read().split("\n")
    edits = []
    for r in results:
        if not find_block(lines, r["id"]):
            continue
        note = f"{stamp} run_mutants on {commit}: formal/mutant-runs/{stamp}/{r['id']}"
        if r["red"] == "RED":
            setkey(lines, r["id"], "red_seen", "true")
            setkey(lines, r["id"], "red_note", json_str(note + ".red.log.gz"), after="red_seen")
            edits.append(r["id"] + " red")
        if r["green"] == "PASS":
            lo, hi = find_block(lines, r["id"])
            if any(lines[j] in ('status = "not_run"', 'status = "did_not_fit"') for j in range(lo, hi + 1)):
                setkey(lines, r["id"], "status", '"proven"')
                setkey(lines, r["id"], "green", json_str(note + ".green.log.gz"), after="run")
                edits.append(r["id"] + " green")
    open(REGISTRY, "w", encoding="utf-8").write("\n".join(lines))
    return edits


def json_str(s):
    import json
    return json.dumps(s, ensure_ascii=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tool", action="append")
    ap.add_argument("--id", action="append")
    ap.add_argument("--green-only", action="store_true")
    ap.add_argument("--red-only", action="store_true")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--timeout", type=int, default=3600, help="seconds per run (default 3600)")
    ap.add_argument("--mem-kib", type=int, default=9_500_000, help="ulimit -v for Kani/CBMC (default 9.5 GB)")
    ap.add_argument("--work", default=os.environ.get("UNO_MUTANT_WORK", "/tmp/uno-mutants"), help="scratch worktrees and cargo targets")
    ap.add_argument("--update", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--from-partial", metavar="LOGDIR", help="put the verdicts of an unfinished run (LOGDIR/results.partial.tsv) into the registry")
    ap.add_argument("--registry", default=None, help=argparse.SUPPRESS)  # tests of this script
    a = ap.parse_args()
    global REGISTRY
    if a.registry:
        REGISTRY = os.path.abspath(a.registry)
    with open(REGISTRY, "rb") as f:
        reg = tomllib.load(f)
    checks = [c for c in reg["check"] if (not a.tool or c["tool"] in a.tool) and (not a.id or c["id"] in a.id)]
    if a.from_partial:  # the verdicts of an unfinished run (results.partial.tsv) into the registry
        d = a.from_partial.rstrip("/")
        commit = open(os.path.join(d, "commit")).read().strip() if os.path.exists(os.path.join(d, "commit")) else None
        if not commit:
            print(f"{d}/commit missing: the commit the run was on is unknown", file=sys.stderr)
            return 2
        rows = []
        for ln in open(os.path.join(d, "results.partial.tsv")):
            f = ln.rstrip("\n").split("\t")
            rows.append({"id": f[0], "tool": f[1], "green": f[2], "red": f[3], "secs": f[4], "note": f[5] if len(f) > 5 else ""})
        for r in rows:  # runs before 20.11 took an out-of-memory end for RED: each RED is checked against its log again
            if r["red"] == "RED" and not red_log_is_verdict(d, r["id"], r["tool"]):
                r["red"] = "RED_INVALID"
                print(f"{r['id']}: its mutant run is not a verdict (out of memory or no failed check): not counted")
        edits = update_registry(rows, commit, os.path.basename(d))
        print(f"REGISTRY.toml updated ({len(edits)}) from {len(rows)} verdicts of {d} on {commit}")
        return 0
    if a.list:
        for c in checks:
            print(f"{c['id']:55} {c['status']:12} mutant {c['mutant_kind']:8} red_seen {c['red_seen']}")
        return 0
    if subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True).stdout.strip():
        print("warning: the tree has uncommitted changes; the runs use HEAD (commit first)", file=sys.stderr)
    commit = subprocess.run(["git", "-C", ROOT, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H%MZ")
    os.makedirs(a.work, exist_ok=True)
    # one runner per work dir (19.11: a kani and a cbmc runner on the same /tmp/uno-mutants shared wt0/wt1 and one
    # stamp; the first to finish removed the worktrees and gzipped the other's open logs — every result void)
    import fcntl
    lockf = open(os.path.join(a.work, ".lock"), "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print(f"another run_mutants uses {a.work}: wait for it or give --work another dir", file=sys.stderr)
        return 2
    logdir = os.path.join(ROOT, "formal", "mutant-runs", stamp)
    while os.path.exists(logdir):  # a runner started the same minute (another --work): a log dir of its own
        logdir += "b"
    os.makedirs(logdir)
    stamp = os.path.basename(logdir)
    with open(os.path.join(logdir, "commit"), "w") as f:
        f.write(commit + "\n")
    jobs = max(1, a.jobs)
    wts = [os.path.join(a.work, f"wt{i}") for i in range(jobs)]
    for w in wts:
        prepare_worktree(w)
    free = list(range(jobs))
    flock = threading.Lock()

    def run(c):
        with flock:
            i = free.pop()
        env = dict(os.environ)
        env["PATH"] = os.path.expanduser("~/opt/cbmc/usr/bin") + os.pathsep + os.path.expanduser("~/.cargo/bin") + os.pathsep + env.get("PATH", "")
        env.setdefault("CARGO_TARGET_DIR", os.path.join(a.work, f"target{i}"))
        try:
            return one(c, wts[i], logdir, a, env)
        finally:
            with flock:
                free.append(i)

    print(f"{len(checks)} checks on {commit}, logs in {os.path.relpath(logdir, ROOT)}", flush=True)
    with cf.ThreadPoolExecutor(jobs) as ex:
        results = list(ex.map(run, checks))
    with open(os.path.join(logdir, "results.tsv"), "w") as f:
        f.write("id\ttool\tgreen\tred\tsecs\tnote\n")
        for r in results:
            f.write(f"{r['id']}\t{r['tool']}\t{r['green']}\t{r['red']}\t{r['secs']}\t{r['note']}\n")
    for w in wts:
        subprocess.run(["git", "-C", ROOT, "worktree", "remove", "--force", w], capture_output=True)
    import gzip
    for n in os.listdir(logdir):  # logs of CBMC/Kani runs are large: keep them gzipped (commit results.tsv + *.gz)
        if n.endswith(".log"):
            pth = os.path.join(logdir, n)
            with open(pth, "rb") as src, gzip.open(pth + ".gz", "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.remove(pth)
    was = {c["id"]: c for c in checks}
    broke = [r for r in results if r["green"].startswith("FAIL") and was[r["id"]]["status"] == "proven"]
    for r in broke:
        print(f"FINDING: {r['id']} was proven and now FAILS on {commit} — a finding, do not weaken the property; see its green log")
    notred = [r["id"] for r in results if r["red"] in ("NOT_RED", "PATCH_FAILED")]
    if notred:
        print(f"mutant not caught ({len(notred)}): {', '.join(notred)} — the check misses this breakage or the mutant is wrong")
    invalid = [r["id"] for r in results if r["red"] == "RED_INVALID"]
    if invalid:
        print(f"mutant run not a verdict ({len(invalid)}): {', '.join(invalid)} — out of memory or no failed check; rerun with more memory")
    if a.update:
        edits = update_registry(results, commit, stamp)
        print(f"REGISTRY.toml updated ({len(edits)}): then run formal/registry_check.py --write-table")
    bad = broke or notred or invalid or any(r["green"] not in ("PASS", "SKIP", "-") for r in results)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
