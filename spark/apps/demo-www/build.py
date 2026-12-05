#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Uno
# SPDX-License-Identifier: MIT
"""Builds the `www` app (docs/DEMO_APPS.md §5): page.html + the examples + the Lean/Verus sources and proof
logs → one file, app.js, that the node serves from a cell. Nothing is fetched from anywhere else.

    python3 -I apps/demo-www/build.py --proofs DIR     DIR/lean/<id>.wasm.log, DIR/verus/<id>.wasm.log
                                                        (the logs of apps/demo-lean/build.sh, demo-verus/build.sh)
"""
import argparse, ast, base64, json, os, re, subprocess

# The entry's limits the page checks before sending (edge/core/src/demo.rs `Limits::default()` on demo/node:
# code_max, input_max, body_max). build.py compares them with that file when the branch is at hand.
LIMITS = {"code_max": 65536, "input_max": 4096, "body_max": 96 << 10}

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.dirname(HERE)

EXTRA = {
    "js": [
        {"id": "error", "title": "An error on line 3", "code":
         'const items = ["a", "b", "c"];\nconsole.log("items:", items.length);\nconst first = items.frist.toUpperCase();\nreturn first;'},
        {"id": "loop", "title": "An endless loop (the CPU limit stops it)", "code":
         'let n = 0;\nwhile (true) n++;\n'},
    ],
    "python": [
        {"id": "error", "title": "An error on line 3", "code":
         'prices = {"tea": 3, "coffee": 4}\nprint("menu:", ", ".join(prices))\nprint("cake costs", prices["cake"])\n'},
        {"id": "loop", "title": "An endless loop (the CPU limit stops it)", "code": 'n = 0\nwhile True:\n    n += 1\n'},
    ],
}

LEAN = [
    {"id": "sort", "file": "Sort.lean", "title": "Insertion sort, proven sorted and a permutation",
     "input": "42 7 19 3 100 0", "inputHint": "numbers to sort",
     "claim": "Theorems: the output is in order, and it has exactly the input's elements."},
    {"id": "fastfib", "file": "FastFib.lean", "title": "Fast Fibonacci, proven equal to the definition",
     "input": "", "inputHint": "(no input)",
     "claim": "Theorem: the linear-time fastFib n equals the textbook fib n for every n."},
    {"id": "primes", "file": "Primes.lean", "title": "Primes, with facts checked by the kernel",
     "input": "", "inputHint": "(no input)",
     "claim": "Theorems checked by computation: 25 primes below 100, 91 is not prime, Goldbach up to 100."},
]
VERUS = [
    {"id": "search", "file": "src/lib.rs", "title": "Binary search, proven correct and overflow-free",
     "input": "3 1 4 1 5 9 2 6 find 5", "inputHint": "numbers, then find K",
     "claim": "Proven for every input: a found index holds K, \"not found\" means K is absent, no overflow, no out-of-bounds read."},
]


def js_examples():
    src = open(os.path.join(APPS, "demo-run-js", "app.js"), encoding="utf-8").read()
    block = re.search(r"^const EXAMPLES = (\[.*?^\]);", src, re.S | re.M).group(1)
    out = subprocess.run(["node", "-e", f"process.stdout.write(JSON.stringify({block}))"], capture_output=True, text=True, check=True)
    return [{"id": e["id"], "title": e["title"], "code": e["code"]} for e in json.loads(out.stdout)]


def py_examples():
    tree = ast.parse(open(os.path.join(APPS, "demo-run-python", "app.py"), encoding="utf-8").read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "EXAMPLES" for t in node.targets):
            return [{"id": e["id"], "title": e["title"], "code": e["code"]} for e in ast.literal_eval(node.value)]
    raise SystemExit("EXAMPLES not found in demo-run-python/app.py")


# the licence tags, spelled in two pieces so that licence scanners do not take these lines for tags of this file
SPDX_ID, SPDX_COPY = "SPDX-" "License-Identifier", "SPDX-" "FileCopyrightText"


def strip_spdx(text):
    return re.sub(r"\A(//|--) " + SPDX_ID + r": [^\n]*\n", "", text)


# Draw together (/draw/) is served by the node: True since the release that ships it (image DR, 4.12)
DRAW_LIVE = True

# The page's fonts, served at /fonts/<file> by this app (no web-font service; fonts/NOTICE)
FONT_FILES = ("inter.woff2", "mono.woff2")
FONT_FACES = ("@font-face{font-family:Inter;src:url(/fonts/inter.woff2) format('woff2');font-weight:100 900;font-display:swap}\n"
              "@font-face{font-family:'JetBrains Mono';src:url(/fonts/mono.woff2) format('woff2');font-weight:400;font-display:swap}\n")


def baked(items, folder, kind, checker, proofs):
    out = []
    for x in items:
        log = os.path.join(proofs, kind, f"{x['id']}.wasm.log")
        if not os.path.exists(log):
            raise SystemExit(f"{log}: missing (build the {kind} examples first)")
        proof = open(log, encoding="utf-8").read()
        if "\nOK:" not in proof.split("\n\n")[0] + "\n":
            raise SystemExit(f"{log}: not an OK proof log")
        source = strip_spdx(open(os.path.join(APPS, folder, x["file"]), encoding="utf-8").read())
        out.append({**{k: v for k, v in x.items() if k != "file"}, "source": source, "proof": proof, "checker": checker})
    return out


def check_limits(ref):
    """LIMITS against the entry's Limits::default() in `ref` (git); a note if the branch is not here."""
    try:
        src = subprocess.run(["git", "-C", HERE, "show", f"{ref}:edge/core/src/demo.rs"], capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        print(f"note: {ref} not here; LIMITS not compared with the entry's")
        return
    at = src.find("fn default() -> Limits")
    if at < 0:
        raise SystemExit(f"{ref}: Limits::default() not found in edge/core/src/demo.rs")
    body = src[at:src.find("\n    }", at)]
    for k, v in LIMITS.items():
        m = re.search(rf"\b{k}:\s*([0-9_]+)(?:\s*<<\s*(\d+))?", body)
        t = int(m.group(1).replace("_", "")) << int(m.group(2) or 0) if m else None
        if t != v:
            raise SystemExit(f"LIMITS[{k}] = {v}, the entry has {t} ({ref})")
    print(f"limits as the entry's ({ref}): " + ", ".join(f"{k} {v}" for k, v in LIMITS.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proofs", required=True)
    ap.add_argument("--node", default="github/demo/node", help="git ref of the entry's code (limits are compared)")
    a = ap.parse_args()
    check_limits(a.node)
    data = {"examples": {
        "js": js_examples() + EXTRA["js"],
        "python": py_examples() + EXTRA["python"],
        "lean": baked(LEAN, "demo-lean/examples", "lean", "Lean 4.35", a.proofs),
        "verus": baked(VERUS, "demo-verus", "verus", "Verus", a.proofs),
    }}
    page = open(os.path.join(HERE, "page.html"), encoding="utf-8").read()
    page = re.sub(r"<!-- (" + SPDX_COPY + "|" + SPDX_ID + r"): [^\n]*-->\n", "", page)
    # The page's own data, then the texts served at /<lang>/<id>/proof|source.
    page_data = {"examples": {k: [{kk: vv for kk, vv in e.items() if kk != "proof"} for e in v] for k, v in data["examples"].items()}}
    page = page.replace("__DATA__", json.dumps(page_data, ensure_ascii=False).replace("</", "<\\/"))
    page = page.replace("__LIMITS__", json.dumps(LIMITS))
    # the preview's recorded answers (mock.json) are not shipped: on the node the page runs live
    page = page.replace("__MOCK__", "null")
    # the fonts are served by this app (CSP default-src 'self' covers them; fonts/NOTICE: OFL 1.1, unmodified)
    page = page.replace("<style>\n", "<style>\n" + FONT_FACES, 1)
    # /draw/ is not in this release: its links say "opens soon" at once, without a HEAD /draw/ whose 404 a browser
    # logs as a console error; the release that ships /draw/ sets DRAW_LIVE and the page probes again
    if not DRAW_LIVE:
        probe = "if(!MOCK)fetch('/draw/',{method:'HEAD',cache:'no-store'}).then(function(r){if(r.status===404)drawSoon()}).catch(function(){});"
        assert page.count(probe) == 1, "the page's /draw/ probe changed: update build.py"
        page = page.replace(probe, "drawSoon();")
    for k in ("__DATA__", "__LIMITS__", "__MOCK__"):
        assert k not in page, k
    texts = {f"/{kind}/{e['id']}/{what}": e[what] for kind in ("lean", "verus")
             for e in data["examples"][kind] for what in ("proof", "source")}
    fonts = {f"/fonts/{f}": base64.b64encode(open(os.path.join(HERE, "fonts", f), "rb").read()).decode() for f in FONT_FILES}
    app = f"""// {SPDX_COPY}: 2026 Uno
// {SPDX_ID}: MIT
// Spark on seL4 — the demo's main page `www` (docs/DEMO_APPS.md §5). GENERATED by apps/demo-www/build.py from
// page.html, the runners' examples and the Lean/Verus sources and proof logs: edit those, then rebuild.
// Serves everything itself (no CDN, no font service): GET / — the page; GET /fonts/*.woff2 — its fonts; GET /lean|verus/<id>/proof|source — the
// proof log and the source of a baked example (the same texts are inside the example's own module). No other
// site may frame the page (frame-ancestors, X-Frame-Options); nothing is sniffed.

const SAFE = {{ 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer' }};
const CSP = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; " +
  "frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

const PAGE = {json.dumps(page, ensure_ascii=False)};
const TEXTS = {json.dumps(texts, ensure_ascii=False, indent=0)};
// the page's two fonts (fonts/NOTICE: SIL OFL 1.1), base64; decoded only when one is asked for
const FONTS = {json.dumps(fonts)};
function bytes(b64) {{
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/', t = new Uint8Array(128);
  for (let i = 0; i < 64; i++) t[A.charCodeAt(i)] = i;
  const n = b64.length, pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0, out = new Uint8Array(n / 4 * 3 - pad);
  for (let i = 0, o = 0; i < n; i += 4) {{
    const v = (t[b64.charCodeAt(i)] << 18) | (t[b64.charCodeAt(i + 1)] << 12) | (t[b64.charCodeAt(i + 2)] << 6) | t[b64.charCodeAt(i + 3)];
    if (o < out.length) out[o++] = v >> 16 & 255;
    if (o < out.length) out[o++] = v >> 8 & 255;
    if (o < out.length) out[o++] = v & 255;
  }}
  return out;
}}

export default {{
  async fetch(request) {{
    const path = new URL(request.url).pathname;
    if (request.method !== 'GET' && request.method !== 'HEAD') {{
      return new Response('Not here.\\n', {{ status: 405, headers: {{ 'content-type': 'text/plain', ...SAFE }} }});
    }}
    if (path === '/' || path === '/index.html') {{
      return new Response(PAGE, {{ headers: {{ 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache',
        'content-security-policy': CSP, ...SAFE }} }});
    }}
    if (Object.prototype.hasOwnProperty.call(TEXTS, path)) {{
      return new Response(TEXTS[path], {{ headers: {{ 'content-type': 'text/plain; charset=utf-8', ...SAFE }} }});
    }}
    if (Object.prototype.hasOwnProperty.call(FONTS, path)) {{
      // the runtime's own decoder: ~1 ms for 92 KB against ~136 ms of CPU for the JS loop [hardware]
      return new Response(typeof Uint8Array.fromBase64 === 'function' ? Uint8Array.fromBase64(FONTS[path]) : bytes(FONTS[path]), {{ headers: {{ 'content-type': 'font/woff2',
        'cache-control': 'public, max-age=86400', ...SAFE }} }});
    }}
    if (path === '/favicon.ico') return new Response(null, {{ status: 204, headers: SAFE }});
    return new Response('Nothing here. The demo is at /\\n', {{ status: 404, headers: {{ 'content-type': 'text/plain', ...SAFE }} }});
  }},
}};
"""
    open(os.path.join(HERE, "app.js"), "w", encoding="utf-8").write(app)
    print(f"app.js: {len(app.encode())} bytes; examples: " + ", ".join(f"{k} {len(v)}" for k, v in data["examples"].items()))


if __name__ == "__main__":
    main()
