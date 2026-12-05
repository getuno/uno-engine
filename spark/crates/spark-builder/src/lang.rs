// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! The language step: `tools/js/build.mjs` (esbuild + componentize-js) or `tools/py/build.py`
//! (componentize-py) in a jail ([`crate::sandbox`]), and what their failure means for the
//! participant — their error in their terms, without the builder's paths and stack frames.
use crate::sandbox::{self, Jail, Killed};
use crate::{BuildError, BuilderConfig, SourceKind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub struct LangOut {
    pub wasm: PathBuf,
    /// Python: `<out>/app.bundle` (stdlib, helpers, the app, its `files/`).
    pub bundle: Option<PathBuf>,
    pub cpu: Duration,
    pub warnings: String,
}

/// Longest participant-facing message.
const MAX_MSG: usize = 4000;

/// A clean environment: nothing of the builder's (keys, tokens, proxies) reaches the toolchain.
pub(crate) fn base_cmd(prog: &Path, cfg: &BuilderConfig, job: &Path, cwd: &Path) -> Result<Command, BuildError> {
    let home = job.join("home");
    let tmp = job.join("tmp");
    for d in [&home, &tmp] {
        std::fs::create_dir_all(d).map_err(|e| BuildError::Internal(format!("{}: {e}", d.display())))?;
    }
    let mut path = String::new();
    if let Some(d) = cfg.node.parent().filter(|d| !d.as_os_str().is_empty()) {
        path.push_str(&d.to_string_lossy());
        path.push(':');
    }
    path.push_str("/usr/local/bin:/usr/bin:/bin");
    let mut c = Command::new(prog);
    c.env_clear()
        .env("PATH", path)
        .env("HOME", &home)
        .env("TMPDIR", &tmp)
        .env("LANG", "C.UTF-8")
        .env("NO_COLOR", "1")
        .env("NODE_OPTIONS", "--max-old-space-size=1536")
        .current_dir(cwd);
    Ok(c)
}

pub fn jail(cfg: &BuilderConfig) -> Jail {
    let l = &cfg.limits;
    Jail {
        wall: l.lang_wall,
        cpu_secs: l.lang_cpu_secs,
        data_bytes: l.lang_data_bytes,
        rss_bytes: l.lang_rss_bytes,
        fsize_bytes: l.max_file_bytes,
        deny_network: cfg.deny_network,
        hide: cfg.hide_paths.iter().filter_map(|p| sandbox::Hidden::new(p).ok()).collect(),
        nice: 10,
    }
}

pub fn run(cfg: &BuilderConfig, job: &Path, src: &Path, entry: &Path, kind: SourceKind, files: Option<&Path>, out: &Path) -> Result<LangOut, BuildError> {
    let wasm = out.join("app.wasm");
    let cmd = match kind {
        SourceKind::Js => {
            let mut c = base_cmd(&cfg.node, cfg, job, src)?;
            c.arg(cfg.tools_root.join("tools/js/build.mjs")).arg(entry).arg(&wasm);
            c
        }
        SourceKind::Python => {
            let app_dir = entry.parent().unwrap_or(src);
            let module = entry.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
            let mut c = base_cmd(&cfg.python314, cfg, job, src)?;
            c.env("SPARK_PY_COMP", &cfg.py_comp).arg("-I").arg(cfg.tools_root.join("tools/py/build.py")).arg(app_dir).arg(module).arg(&wasm);
            if let Some(f) = files {
                c.arg("--files").arg(f);
            }
            c
        }
        SourceKind::Wasm => unreachable!("a .wasm has no language step"),
    };
    let (cpu, stderr) = run_cmd(cmd, cfg, job, kind, &wasm)?;
    let warnings = if kind == SourceKind::Js { js_warnings(&stderr, cfg, job) } else { String::new() };
    let bundle = (kind == SourceKind::Python).then(|| out.join("app.bundle")).filter(|b| b.is_dir());
    Ok(LangOut { wasm, bundle, cpu, warnings })
}

/// Run one language-toolchain command in the jail; `expect` is the file it must leave behind.
/// The participant's error (their code) or a limit, in their terms.
pub(crate) fn run_cmd(cmd: Command, cfg: &BuilderConfig, job: &Path, kind: SourceKind, expect: &Path) -> Result<(Duration, String), BuildError> {
    let wasm = expect;
    let j = jail(cfg);
    let ran = sandbox::run(cmd, &j).map_err(|e| BuildError::Internal(format!("{} toolchain: {e}", kind.as_str())))?;
    let stderr = String::from_utf8_lossy(&ran.stderr).into_owned();
    let what = match kind {
        SourceKind::Js => "the JS build",
        _ => "the Python build",
    };
    if let Some(k) = ran.killed {
        return Err(BuildError::Limit(match k {
            Killed::Wall => format!("{what} took longer than {} s", j.wall.as_secs()),
            Killed::Memory => format!("{what} used more than {} MiB of memory", j.rss_bytes >> 20),
        }));
    }
    match ran.signal {
        Some(s) if s == libc::SIGXCPU || (s == libc::SIGKILL && ran.cpu.as_secs() + 1 >= j.cpu_secs) => {
            return Err(BuildError::Limit(format!("{what} used more than {} s of CPU", j.cpu_secs)));
        }
        Some(s) if s == libc::SIGXFSZ => return Err(BuildError::Limit(format!("{what} wrote a file larger than {} MiB", j.fsize_bytes >> 20))),
        _ => {}
    }
    if looks_out_of_memory(&stderr) {
        return Err(BuildError::Limit(format!("{what} ran out of memory (limit {} MiB per process)", j.data_bytes >> 20)));
    }
    if !ran.ok() || !wasm.is_file() {
        let msg = match kind {
            SourceKind::Js => js_error(&stderr, cfg, job),
            _ => py_error(&stderr, cfg, job),
        };
        if msg.trim().is_empty() {
            return Err(BuildError::Internal(format!("{what} failed (code {:?}, signal {:?}) without a message: {}", ran.code, ran.signal, tail(&stderr, 2000))));
        }
        return Err(BuildError::Code(msg));
    }
    Ok((ran.cpu, stderr))
}

fn looks_out_of_memory(s: &str) -> bool {
    s.contains("memory allocation of ") || s.contains("Fatal process out of memory") || s.contains("JavaScript heap out of memory") || s.contains("\nMemoryError") || s.contains("Cannot allocate memory") || s.contains("cannot allocate memory")
}

fn tail(s: &str, n: usize) -> String {
    let start = s.len().saturating_sub(n);
    let start = (start..s.len()).find(|&i| s.is_char_boundary(i)).unwrap_or(s.len());
    s[start..].to_string()
}

/// The builder's paths out of a toolchain's words.
pub fn scrub(s: &str, cfg: &BuilderConfig, job: &Path) -> String {
    let mut s = s.to_string();
    let src = format!("{}/", job.join("src").display());
    s = s.replace(&src, "");
    s = s.replace(&format!("file://{src}"), "");
    s = s.replace(&job.display().to_string(), "<build>");
    // A toolchain names its files by their real paths: `tools/js/node_modules` may be a link
    // elsewhere (a shared install), and then it is under neither form of `tools_root`.
    let nm = cfg.tools_root.join("tools/js/node_modules");
    if let Ok(real) = nm.canonicalize() {
        if real != nm {
            s = s.replace(&real.display().to_string(), "<builder>/tools/js/node_modules");
        }
    }
    s = s.replace(&cfg.tools_root.display().to_string(), "<builder>");
    if let Ok(t) = cfg.tools_root.canonicalize() {
        s = s.replace(&t.display().to_string(), "<builder>");
    }
    for p in [&cfg.node, &cfg.python314, &cfg.py_comp, &cfg.wasmtime_cli, &cfg.work_dir] {
        if p.is_absolute() {
            s = s.replace(&p.display().to_string(), "<builder>");
        }
    }
    if let Some(h) = std::env::var_os("HOME").filter(|h| h.len() > 1) {
        s = s.replace(&h.to_string_lossy().to_string(), "~");
    }
    // componentize-py mounts the app folder as /1 (the entry is /0, the SDK /2).
    s = s.replace("\"/1/", "\"");
    // A shared-runtime app's code is `/_spark/app/` in its bundle (tools/py/build.py --shared).
    s = s.replace("\"/_spark/app/", "\"");
    s
}

fn clip(s: String) -> String {
    let s = s.trim().to_string();
    if s.len() <= MAX_MSG {
        return s;
    }
    let mut end = MAX_MSG;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n…", &s[..end])
}

fn internal_line(l: &str) -> bool {
    let t = l.trim_start();
    t.starts_with("at ") || l.contains("<builder>") || l.contains("node_modules/") || t.starts_with("Node.js v") || t.starts_with("file://") || t == "^" || t.starts_with("throw new Error(err)")
}

/// esbuild's error blocks, or what was thrown while the code was loaded at build time (Wizer
/// snapshot), or else the cleaned-up output.
pub fn js_error(stderr: &str, cfg: &BuilderConfig, job: &Path) -> String {
    let s = scrub(stderr, cfg, job);
    let lines: Vec<&str> = s.lines().collect();
    // 1. esbuild: "✘ [ERROR] …" blocks, each with the source excerpt, up to the node trace.
    if let Some(first) = lines.iter().position(|l| l.contains("[ERROR]")) {
        let mut out = Vec::new();
        for l in &lines[first..] {
            // The node trace after the blocks: esbuild's own file (wherever it lives), then the throw.
            if l.starts_with('/') || l.starts_with("~/") || l.starts_with("<builder>") || l.starts_with("file://") || l.starts_with("Error: Build failed") || l.contains("node_modules/esbuild/") {
                break;
            }
            // Excerpt lines (`1 │ …`) are the participant's code, whatever they say.
            if !l.contains('│') && (internal_line(l) || l.trim_start().starts_with("let error = new Error(")) {
                continue;
            }
            out.push(l.replace("✘ [ERROR] ", "error: "));
        }
        return clip(out.join("\n"));
    }
    // 2. componentize-js: the top level threw while it was evaluated (at build time).
    if let Some(i) = lines.iter().position(|l| l.contains("Exception while evaluating top-level script")) {
        let mut out = vec!["the module threw while it was loaded (top-level code runs at build time):".to_string()];
        for l in &lines[i + 1..] {
            if l.trim_start().starts_with("at componentize") || l.trim_start().starts_with("at async") || l.starts_with("Node.js v") {
                break;
            }
            if !internal_line(l) {
                out.push(l.to_string());
            }
        }
        return clip(out.join("\n"));
    }
    // 3. anything else componentize-js says (`Error: …` lines), without stack frames.
    let kept: Vec<&str> = lines.iter().copied().filter(|l| !internal_line(l)).collect();
    clip(kept.join("\n"))
}

pub fn js_warnings(stderr: &str, cfg: &BuilderConfig, job: &Path) -> String {
    let s = scrub(stderr, cfg, job);
    if !s.contains("[WARNING]") {
        return String::new();
    }
    let kept: Vec<String> = s.lines().filter(|l| !internal_line(l) && !l.ends_with(" bytes")).map(|l| l.replace("▲ [WARNING] ", "warning: ")).collect();
    clip(kept.join("\n"))
}

/// componentize-py's report (the app's traceback while it was imported at build time), without
/// the traceback of `build.py` itself.
pub fn py_error(stderr: &str, cfg: &BuilderConfig, job: &Path) -> String {
    let s = scrub(stderr, cfg, job);
    // build.py's own traceback (subprocess.CalledProcessError) starts at its last "Traceback".
    let ours = s.rfind("Traceback (most recent call last):").filter(|&i| s[i..].contains("<builder>/tools/py/build.py"));
    let mine = match ours {
        Some(i) => &s[..i],
        None => &s[..],
    };
    // componentize-py wraps the app's traceback (raised while it imported the app at build time)
    // into its own: "AssertionError: Traceback …". The app's part is what matters.
    let (mine, wrapped) = match mine.find("AssertionError: Traceback (most recent call last):") {
        Some(i) => (&mine[i + "AssertionError: ".len()..], true),
        None => (mine, false),
    };
    let mine = mine.find("\n\nCaused by:").map_or(mine, |i| &mine[..i]);
    let mut kept: Vec<String> = Vec::new();
    let mut skip_code = false;
    for l in mine.lines() {
        if skip_code {
            skip_code = false;
            if l.starts_with("    ") && !l.trim_start().starts_with("File ") {
                continue;
            }
        }
        // The generated entry (`/0/spark_main.py`: `import app`) is ours: drop its frame.
        if l.contains("File \"/0/") {
            skip_code = true;
            continue;
        }
        if l.contains("<builder>") || l.starts_with("warning: ") || (!wrapped && l.trim_start().starts_with("~")) {
            continue;
        }
        kept.push(l.replace("File \"/2/", "File \"<sdk>/"));
    }
    let text = kept.join("\n");
    let text = text.trim();
    if text.is_empty() && ours.is_some() {
        // Only build.py's own words (e.g. `sys.exit("bad module name …")`).
        return clip(s.lines().filter(|l| !l.contains("<builder>")).last().unwrap_or_default().to_string());
    }
    clip(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> BuilderConfig {
        let mut c = BuilderConfig::from_env();
        c.tools_root = "/usr/local/builder".into();
        c
    }

    #[test]
    fn esbuild_error_keeps_the_excerpt_and_drops_the_trace() {
        let job = Path::new("/w/job-1-0");
        let e = "✘ [ERROR] Expected \")\" but found \"}\"\n\n    /w/job-1-0/src/bad.js:1:52:\n      1 │ export default { fetch(r) { return new Response(\"x\" } };\n        ╵                                                     )\n\n/usr/local/builder/tools/js/node_modules/esbuild/lib/main.js:1752\n  let error = new Error(text);\n\nError: Build failed with 1 error:\nbad.js:1:52: ERROR\n    at failureErrorWithLog (/usr/local/builder/tools/js/node_modules/esbuild/lib/main.js:1752:15)\n\nNode.js v22.23.2\n";
        let m = js_error(e, &cfg(), job);
        assert!(m.starts_with("error: Expected \")\" but found \"}\""), "{m}");
        assert!(m.contains("bad.js:1:52"), "{m}");
        assert!(!m.contains("/usr/local/builder") && !m.contains("/w/") && !m.contains("node_modules") && !m.contains("Node.js"), "{m}");
    }

    /// `tools/js/node_modules` linked to a shared install: esbuild names its file by the real path,
    /// outside `tools_root`. Neither that path nor node's trace reaches the participant.
    #[test]
    fn esbuild_error_with_node_modules_linked_elsewhere_leaks_no_paths() {
        let d = std::env::temp_dir().join(format!("sb-nm-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let real = d.join("shared/node_modules");
        std::fs::create_dir_all(real.join("esbuild/lib")).unwrap();
        std::fs::create_dir_all(d.join("root/tools/js")).unwrap();
        std::os::unix::fs::symlink(&real, d.join("root/tools/js/node_modules")).unwrap();
        let mut c = cfg();
        c.tools_root = d.join("root");
        let real = real.canonicalize().unwrap();
        let job = Path::new("/w/job-1-0");
        let e = format!("✘ [ERROR] Expected \")\" but found \"}}\"\n\n    /w/job-1-0/src/bot.js:1:52:\n      1 │ export default {{ fetch(r) {{ return new Response(\"x\" }} }};\n        ╵                                                     )\n\n{r}/esbuild/lib/main.js:1752\n  let error = new Error(text);\n              ^\n\nError: Build failed with 1 error:\nbot.js:1:52: ERROR\n    at failureErrorWithLog ({r}/esbuild/lib/main.js:1752:15)\n\nNode.js v22.23.2\n", r = real.display());
        assert!(scrub(&e, &c, job).contains("<builder>/tools/js/node_modules/esbuild/lib/main.js:1752"));
        let m = js_error(&e, &c, job);
        assert!(m.starts_with("error: Expected \")\" but found \"}\"") && m.contains("bot.js:1:52") && m.contains("1 │ export default"), "{m}");
        for bad in [real.display().to_string().as_str(), "node_modules", "new Error", "main.js", "Node.js", "\n^", "<builder>"] {
            assert!(!m.contains(bad), "{bad:?} in {m}");
        }
        // Not even when the link is not resolved (the path left as is, under the home folder).
        let e = e.replace(&real.display().to_string(), "/elsewhere/node_modules");
        let m = js_error(&e, &c, job);
        assert!(!m.contains("node_modules") && !m.contains("new Error") && m.contains("bot.js:1:52"), "{m}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn exception_at_load_is_explained() {
        let e = "file:///usr/local/builder/tools/js/node_modules/@bytecodealliance/componentize-js/src/componentize.js:365\n    throw new Error(err);\n          ^\n\nError: Failed to initialize component (wizer (/usr/local/builder/tools/js/node_modules/@bytecodealliance/wizer-linux-x64/wizer)):\nException while evaluating top-level script\nbundle.js:15:1 ReferenceError: foo is not defined\nStack:\n  @bundle.js:15:1\n    at componentize (file:///usr/local/builder/tools/js/node_modules/x.js:365:11)\n\nNode.js v22.23.2\n";
        let m = js_error(e, &cfg(), Path::new("/w/j"));
        assert!(m.contains("ReferenceError: foo is not defined"), "{m}");
        assert!(!m.contains("/usr/local/builder") && !m.contains("componentize ("), "{m}");
    }

    #[test]
    fn python_syntax_error_without_build_py() {
        let e = "    import app as _app\n  File \"/1/app.py\", line 1\n    def fetch(request, env)\n                           ^\nSyntaxError: expected ':'\n\n\nCaused by:\n    SyntaxError: expected ':' (app.py, line 1)\nTraceback (most recent call last):\n  File \"/usr/local/builder/tools/py/build.py\", line 152, in <module>\n    main()\nsubprocess.CalledProcessError: Command '['/x/componentize-py', '-p', '/w/j/src']' returned non-zero exit status 1.\n";
        let m = py_error(e, &cfg(), Path::new("/w/j"));
        assert!(m.contains("File \"app.py\", line 1") && m.contains("SyntaxError: expected ':'"), "{m}");
        assert!(!m.contains("build.py") && !m.contains("CalledProcessError") && !m.contains("/w/j"), "{m}");
    }
}
