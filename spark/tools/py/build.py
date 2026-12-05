# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a Spark Python component and its bundle (docs/COMPONENTS.md):

    python3 -I tools/py/build.py <app_dir> <module> <out.wasm> [--files DIR]

1. A generated entry module imports the customer's module and exports `serve(module)` as the
   `wasi:http/incoming-handler`. componentize-py (CPython + component-init) imports everything
   at build time and snapshots the result: the customer's imports are initialized before the
   first request.
2. Modules first imported *at request time* (the stdlib does that a lot: `_strptime`,
   `encodings.*`, ...) are read from the filesystem, so `<out>.bundle/` gets what CPython saw at
   build time, at the same paths: the stdlib of the pinned componentize-py under `python/`
   (12 MiB, the same for every Python Spark: shared by the cell, not counted in the customer's
   bundle size), componentize-py's runtime helpers under `bundled/`, the entry, app and SDK under
   `0/`, `1/`, `2/`, and the customer's own files (`--files`) at the root. Every .py
   gets an unchecked-hash .pyc next to it (`__pycache__/*.cpython-314.pyc`): compiling `fractions`
   from source alone costs more than Free's 10 ms of CPU, loading its bytecode does not. Bytecode
   is compiled by this machine's CPython 3.14.x, which shares the 3.14 magic number with the
   component's 3.14.0 (checked below).
The AOT step is in the Makefile. Everything runs on the build machine only.

Shared runtime (docs/SHARED_RUNTIME.md), one interpreter artifact for every Python app of a system:

    python3 -I tools/py/build.py --runtime <out.wasm>
        the runtime: CPython + SDK + a loader entry (the common stdlib modules preloaded in the
        snapshot), and `<out>.bundle/` = its base bundle (stdlib, helpers, entry, SDK), shared by
        every Python app (overlaid under each app's bundle in the cell)
    python3 -I tools/py/build.py --shared <app_dir> <module> <out_dir> [--files DIR]
        the app: `<out_dir>/_spark/app/` (its .py + .pyc and `_spark_module`), its files
        (`--files`) at the root, as with the per-app build.
        The runtime imports it at the first request of each instance.
"""

import hashlib
import importlib.util
import io
import os
import py_compile
import shutil
import subprocess
import sys
import tarfile
import tempfile

from compression import zstd

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# The componentize-py venv: SPARK_PY_COMP (scripts/host.sh, set by the Makefile), default the macOS one.
VENV = os.environ.get("SPARK_PY_COMP") or os.path.join(ROOT, "vendor", "py-comp")
TOOL = os.path.join(VENV, "bin", "componentize-py")
NATIVE = os.path.join(VENV, "lib", "python3.14", "site-packages", "componentize_py", "componentize_py.abi3.so")
# The stdlib componentize-py 0.25.1 embeds (zstd tar inside its native module); pinned by hash,
# one per wheel: the tar is made on the wheel's build machine. Both hold the same 708 members with
# the same names, modes and bytes (compared when pinned); only member order, mtime and uid differ.
STDLIB_SHA256 = (
    "c830c2337233fa618ac1dc2442b2778337c79c8e60f66212a120353dc2af0877",  # macosx_11_0_arm64 wheel (macOS)
    "2198e963c7c29aa626347c1c2418e69ac5836250be00bebd240232968a353535",  # manylinux_2_28_x86_64 wheel (the build server)
)
STDLIB_DIR = "python"


def stdlib_tar():
    """Find the embedded stdlib archive: the zstd frame whose content has the pinned hash."""
    data = open(NATIVE, "rb").read()
    pos = 0
    while (i := data.find(b"\x28\xb5\x2f\xfd", pos)) >= 0:
        pos = i + 1
        try:
            out = zstd.ZstdDecompressor().decompress(data[i : i + 64_000_000], max_length=64_000_000)
        except zstd.ZstdError:
            continue
        if hashlib.sha256(out).hexdigest() in STDLIB_SHA256:
            return out
    sys.exit(f"stdlib with a pinned sha256 ({', '.join(h[:12] for h in STDLIB_SHA256)}) not found in {NATIVE} (componentize-py version changed?)")


def copy_sources(src, dst, skip_top=()):
    """Python packages as CPython sees them: everything but caches and bytecode (and the
    top-level folders in `skip_top`)."""
    for base, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__" and not d.startswith(".") and not (base == src and d in skip_top))
        for f in sorted(files):
            if f.endswith((".pyc", ".pyo")) or f.startswith("."):
                continue
            p = os.path.join(base, f)
            if os.path.islink(p):
                sys.exit(f"{p}: symlinks are not allowed in a bundle")
            rel = os.path.relpath(p, src)
            os.makedirs(os.path.join(dst, os.path.dirname(rel)), exist_ok=True)
            shutil.copyfile(p, os.path.join(dst, rel))


# CPython 3.14's bytecode magic: the component's interpreter (3.14.0) refuses any other.
MAGIC_314 = 3627


def compile_tree(root):
    """Unchecked-hash .pyc for every .py: valid whatever mtime the read-only bundle reports."""
    magic = int.from_bytes(importlib.util.MAGIC_NUMBER[:2], "little")
    if sys.implementation.cache_tag != "cpython-314" or magic != MAGIC_314:
        sys.exit(f"bytecode must come from CPython 3.14 (magic {MAGIC_314}); this is {sys.version} (magic {magic})")
    for base, _, files in os.walk(root):
        for f in files:
            if f.endswith(".py"):
                src = os.path.join(base, f)
                cfile = importlib.util.cache_from_source(src)
                try:
                    py_compile.compile(src, cfile=cfile, dfile="/" + os.path.relpath(src, root), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
                except py_compile.PyCompileError as e:
                    # Not importable anyway (e.g. test data in the stdlib): left as source only.
                    print(f"warning: {e.msg.splitlines()[-1]}", file=sys.stderr)


# Imported into the runtime's snapshot: what apps commonly import costs nothing per request
# (an app's own import of them is a dict lookup).
PRELOAD = (
    "abc", "argparse", "ast", "base64", "binascii", "bisect", "calendar", "collections", "collections.abc",
    "contextlib", "copy", "csv", "dataclasses", "datetime", "decimal", "difflib", "email.message",
    "email.utils", "enum", "fnmatch", "fractions", "functools", "gzip", "hashlib", "heapq", "hmac",
    "html", "html.parser", "http", "http.cookies", "inspect", "io", "ipaddress", "itertools", "json",
    "logging", "math", "mimetypes", "numbers", "operator", "os", "pathlib", "pprint", "random", "re",
    "secrets", "shlex", "statistics", "string", "struct", "sys", "tempfile", "textwrap", "time",
    "traceback", "types", "typing", "unicodedata", "urllib.parse", "uuid", "warnings", "weakref",
    "xml.etree.ElementTree", "zlib", "zoneinfo",
)

# Where an app lives in its bundle (the runtime adds it to sys.path) and which module it is.
APP_DIR = "_spark/app"
APP_MODULE_FILE = "_spark_module"

RUNTIME_ENTRY = f'''"""Spark Python shared runtime entry (tools/py/build.py --runtime)."""
import importlib
import sys

import spark
from wit_world import exports as _wit_exports
{"".join(f"import {m}  # noqa: F401" + chr(10) for m in PRELOAD)}
_app = None


def _load():
    global _app
    if _app is None:
        with open("/{APP_DIR}/{APP_MODULE_FILE}") as f:
            name = f.read().strip()
        if "/{APP_DIR}" not in sys.path:
            sys.path.insert(0, "/{APP_DIR}")
        _app = importlib.import_module(name)
        if not callable(getattr(_app, "fetch", None)):
            raise TypeError("the Spark module must define fetch(request, env)")
    return _app


def fetch(request, env):
    return _load().fetch(request, env)


class Loader(_wit_exports.Loader):
    """`uno:spark/loader`: the host calls it before the request (start-up, not the request's CPU)."""

    def load(self) -> None:
        _load()


IncomingHandler = spark.serve(sys.modules[__name__])
'''


def stage_base(tmp, env, bundle, mounts):
    """stdlib, componentize-py's helpers and the mounted dirs (/0, /1, ...) with bytecode."""
    with tarfile.open(fileobj=io.BytesIO(stdlib_tar())) as t:
        t.extractall(os.path.join(bundle, STDLIB_DIR), filter="data")
    gen = os.path.join(tmp, "bindings")
    subprocess.run([TOOL, "-d", os.path.join(ROOT, "wit"), "-w", "spark", "bindings", gen], check=True, env=env, cwd=tmp, stdout=subprocess.DEVNULL)
    shutil.rmtree(os.path.join(gen, "wit_world"))
    copy_sources(gen, os.path.join(bundle, "bundled"))
    for i, src in enumerate(mounts):
        copy_sources(src, os.path.join(bundle, str(i)))


def hermetic_env(tmp):
    venv = os.path.join(tmp, "venv")
    os.makedirs(os.path.join(venv, "lib", "python3.14", "site-packages"))
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    env["VIRTUAL_ENV"] = venv
    return env


def main_runtime(out):
    sdk = os.path.join(ROOT, "sdk", "python")
    bundle = os.path.splitext(out)[0] + ".bundle"
    with tempfile.TemporaryDirectory(prefix="spark-py-") as tmp:
        entry = os.path.join(tmp, "entry")
        os.makedirs(entry)
        with open(os.path.join(entry, "spark_main.py"), "w") as f:
            f.write(RUNTIME_ENTRY)
        env = hermetic_env(tmp)
        cmd = [TOOL, "-d", os.path.join(ROOT, "wit"), "-w", "spark-runtime", "componentize", "spark_main", "-p", entry, "-p", sdk, "-o", out]
        subprocess.run(cmd, check=True, env=env, cwd=tmp, stdout=subprocess.DEVNULL)
        shutil.rmtree(bundle, ignore_errors=True)
        os.makedirs(bundle)
        stage_base(tmp, env, bundle, (entry, sdk))
        compile_tree(bundle)
    n = sum(len(f) for _, _, f in os.walk(bundle))
    print(f"{out}: {os.path.getsize(out)} bytes; base bundle {bundle}: {n} files")


def main_shared(app_dir, module, out_dir, files):
    if module in sys.stdlib_module_names:
        sys.exit(f"module name {module!r} is a standard library module: rename the file")
    if os.path.exists(out_dir):
        shutil.rmtree(out_dir)
    if files:
        copy_sources(files, out_dir)
    if os.path.exists(os.path.join(out_dir, "_spark")):
        sys.exit("files/ has a top-level '_spark/': that name is reserved for the app's own code")
    app = os.path.join(out_dir, APP_DIR)
    # The app's files/ folder is in the bundle's root already (above), not again under the code.
    skip = ("files",) if files and os.path.abspath(files) == os.path.join(os.path.abspath(app_dir), "files") else ()
    copy_sources(app_dir, app, skip)
    with open(os.path.join(app, APP_MODULE_FILE), "w") as f:
        f.write(module + "\n")
    if not os.path.isfile(os.path.join(app, module + ".py")) and not os.path.isdir(os.path.join(app, module)):
        sys.exit(f"no module {module!r} in the app")
    # The app's own syntax errors at build time, as before (the runtime would only meet them at
    # the first request): compile_tree raises on them for the app (doraise).
    for base, _, fs in os.walk(app):
        for f in fs:
            if f.endswith(".py"):
                src = os.path.join(base, f)
                try:
                    py_compile.compile(src, cfile=importlib.util.cache_from_source(src), dfile="/" + os.path.relpath(src, out_dir), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
                except py_compile.PyCompileError as e:
                    sys.exit(e.msg)
    n = sum(len(f) for _, _, f in os.walk(out_dir))
    print(f"{out_dir}: shared-runtime app, {n} files")


def main():
    args = sys.argv[1:]
    if args[:1] == ["--runtime"]:
        if len(args) != 2:
            sys.exit("usage: python3 -I tools/py/build.py --runtime <out.wasm>")
        return main_runtime(os.path.abspath(args[1]))
    shared = "--shared" in args
    if shared:
        args.remove("--shared")
    files = None
    if "--files" in args:
        i = args.index("--files")
        files = os.path.abspath(args[i + 1])
        del args[i : i + 2]
    if len(args) != 3:
        sys.exit("usage: python3 -I tools/py/build.py <app_dir> <module> <out.wasm> [--files DIR]")
    app_dir, module, out = os.path.abspath(args[0]), args[1], os.path.abspath(args[2])
    if not module.isidentifier() or module in ("spark", "spark_main", "wit_world"):
        sys.exit(f"bad module name {module!r}")
    if shared:
        return main_shared(app_dir, module, out, files)
    sdk = os.path.join(ROOT, "sdk", "python")
    bundle = os.path.splitext(out)[0] + ".bundle"
    with tempfile.TemporaryDirectory(prefix="spark-py-") as tmp:
        entry = os.path.join(tmp, "entry")
        os.makedirs(entry)
        with open(os.path.join(entry, "spark_main.py"), "w") as f:
            f.write(f"import spark\nimport {module} as _app\n\nIncomingHandler = spark.serve(_app)\n")
        # Hermetic: an empty virtualenv, so componentize-py does not pick up this machine's
        # site-packages; only the entry, the app, the SDK and the stdlib go in.
        venv = os.path.join(tmp, "venv")
        os.makedirs(os.path.join(venv, "lib", "python3.14", "site-packages"))
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
        env["VIRTUAL_ENV"] = venv
        cmd = [TOOL, "-d", os.path.join(ROOT, "wit"), "-w", "spark", "componentize", "spark_main", "-p", entry, "-p", app_dir, "-p", sdk, "-o", out]
        subprocess.run(cmd, check=True, env=env, cwd=tmp, stdout=subprocess.DEVNULL)

        shutil.rmtree(bundle, ignore_errors=True)
        os.makedirs(bundle)
        with tarfile.open(fileobj=io.BytesIO(stdlib_tar())) as t:
            t.extractall(os.path.join(bundle, STDLIB_DIR), filter="data")
        # componentize-py's runtime helpers (`componentize_py_types`, `poll_loop`, ...) are mounted
        # as /bundled. The `wit_world` package (/world) is NOT shipped: the files `bindings` writes
        # are type stubs (`raise NotImplementedError`); the real modules exist only in the
        # snapshot, which is why the SDK imports every one of them at build time.
        gen = os.path.join(tmp, "bindings")
        subprocess.run([TOOL, "-d", os.path.join(ROOT, "wit"), "-w", "spark", "bindings", gen], check=True, env=env, cwd=tmp, stdout=subprocess.DEVNULL)
        shutil.rmtree(os.path.join(gen, "wit_world"))
        copy_sources(gen, os.path.join(bundle, "bundled"))
        # Same order as the -p options above: componentize-py mounts them as /0, /1, /2.
        for i, src in enumerate((entry, app_dir, sdk)):
            copy_sources(src, os.path.join(bundle, str(i)))
        compile_tree(bundle)
        if files:
            copy_sources(files, bundle)
    n = sum(len(f) for _, _, f in os.walk(bundle))
    print(f"{out}: {os.path.getsize(out)} bytes; {bundle}: {n} files")


if __name__ == "__main__":
    main()
