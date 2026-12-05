// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: GPL-3.0-or-later
//! Spark deploy front (docs/S1_DESIGN.md §2.3, §10; docs/DEPLOY_CHECK.md).
//!
//! A gateway and a cell only ever see compiled artifacts (`.cwasm`), and a compiled artifact no
//! longer says whether the module had a `start` function: Wasmtime 49 compiles it into the
//! module's start-up code. So the question "may this run on Spark at all" is answered here, on
//! the WebAssembly binary the customer uploaded, **before** it is compiled:
//!
//! * [`check_wasm`] — the check itself, a pure function over the bytes;
//! * [`Compiler::build`] — check, then compile exactly the checked bytes with the pinned Wasmtime
//!   and the engine flags of a cell. This is the only way this repository produces an artifact
//!   for a gateway. There is no switch that skips the check; the one test fixture that needs an
//!   unchecked artifact (an endless `start`, for the start-up allowance check) is compiled by the
//!   test build scripts with the bare compiler, never by this crate.
//!
//! What the check refuses and why: the creation of an instance is our overhead — it is outside
//! the tariff's CPU limit and is not charged (it has its own allowance,
//! `spark_proto::START_ALLOWANCE_US`). A WebAssembly `start` function is customer code that runs
//! inside that step, so with it a customer would get the whole allowance of CPU on every call
//! for free, and host calls before the invocation is metered. Without it, what runs while an
//! instance is created is the runtime's own work on what the binary declares: initial data,
//! table elements, globals, imports — once per instantiation of each core module. A component
//! can instantiate one module many times, so that work is counted here too ([`StartWork`]) and a
//! binary over [`START_BUDGET`] is refused; measurements and what is left: docs/DEPLOY_CHECK.md.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use wasmparser::{
    ComponentAlias, ComponentExternalKind, ComponentInstance, ComponentOuterAliasKind, ComponentTypeRef, DataKind, ElementItems, ElementKind, Encoding,
    Instance, Parser, Payload,
};

/// Components inside components deeper than this are refused (our toolchains produce depth 2).
pub const MAX_NESTING: usize = 8;

/// The cost of creating an instance, in units: one unit is about a nanosecond of one host CPU
/// (measured with the pinned Wasmtime and the cell's engine flags, docs/DEPLOY_CHECK.md). A byte
/// of initial data copied into a memory.
pub const COST_DATA_BYTE: u64 = 1;
/// An item of an active element segment (measured 86–97 ns when the table is imported; a
/// module's own table is laid out by the compiler and costs nothing, counted all the same).
pub const COST_ELEMENT: u64 = 100;
/// A global the module defines (measured 16 ns, 99 ns on the first instantiation).
pub const COST_GLOBAL: u64 = 100;
/// An import of the module (measured 180 ns per import per instantiation).
pub const COST_IMPORT: u64 = 200;
/// A slot of a table the module defines (8 bytes to allocate and clear).
pub const COST_TABLE_SLOT: u64 = 8;
/// The instance itself (measured 8 µs for an empty module).
pub const COST_INSTANCE: u64 = 10_000;
/// The most start-up work a deployed binary may declare: 32 MiB of units, about 34 ms of a host
/// CPU. Our largest guest (CPython: 12 MB of initial data, every module instantiated once) is at
/// 40% of it. The artifact's size is no bound here: the cell system takes artifacts up to
/// 512 MiB, and a small module instantiated 64 times is 64 times its work.
pub const START_BUDGET: u64 = 32 << 20;

/// What creating an instance does, as declared by the binary: for a core module, one
/// instantiation of it; for a component, everything its instantiation instantiates, each core
/// module as many times as the component (and the components nested in it) say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartWork {
    /// Core module instances created.
    pub instances: u64,
    /// Bytes of active data segments copied into memories.
    pub data_bytes: u64,
    /// Items of active element segments written into tables.
    pub elements: u64,
    /// Globals initialised.
    pub globals: u64,
    /// Imports resolved.
    pub imports: u64,
    /// Slots of the tables allocated (their initial sizes).
    pub table_slots: u64,
}

impl StartWork {
    /// The whole of it in units ([`START_BUDGET`]).
    pub fn units(&self) -> u64 {
        let m = |n: u64, cost: u64| n.saturating_mul(cost);
        m(self.instances, COST_INSTANCE)
            .saturating_add(m(self.data_bytes, COST_DATA_BYTE))
            .saturating_add(m(self.elements, COST_ELEMENT))
            .saturating_add(m(self.globals, COST_GLOBAL))
            .saturating_add(m(self.imports, COST_IMPORT))
            .saturating_add(m(self.table_slots, COST_TABLE_SLOT))
    }

    fn add(&mut self, o: &StartWork) {
        self.instances = self.instances.saturating_add(o.instances);
        self.data_bytes = self.data_bytes.saturating_add(o.data_bytes);
        self.elements = self.elements.saturating_add(o.elements);
        self.globals = self.globals.saturating_add(o.globals);
        self.imports = self.imports.saturating_add(o.imports);
        self.table_slots = self.table_slots.saturating_add(o.table_slots);
    }
}

impl fmt::Display for StartWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} module instance(s), {} bytes of data, {} table elements, {} globals, {} imports, {} table slots",
            self.instances, self.data_bytes, self.elements, self.globals, self.imports, self.table_slots
        )
    }
}

/// What the binary is at its top level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A core module (ABI `spark` v1 + WASI preview 1).
    Module,
    /// A component (WASI 0.2 + `uno:spark`).
    Component,
}

/// A binary that passed [`check_wasm`], with the figures that bound its start-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub kind: Kind,
    /// Core modules in the binary, at any depth (1 for a core module).
    pub core_modules: u32,
    /// Components nested inside the top-level one, at any depth.
    pub nested_components: u32,
    /// `instantiate` statements for core modules, as written (not expanded through nested
    /// components). The runtime's own count per invocation is capped by its resource limiter.
    pub core_instantiations: u32,
    /// Bytes of active data segments in the binary, each module counted once.
    pub active_data_bytes: u64,
    /// Items of active element segments in the binary, each module counted once.
    pub active_elements: u64,
    /// What creating an instance of the binary does, every instantiation counted: at most
    /// [`START_BUDGET`] units.
    pub start: StartWork,
}

impl fmt::Display for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            Kind::Module => write!(f, "core module")?,
            Kind::Component => write!(
                f,
                "component ({} core modules, {} instantiated, {} nested components)",
                self.core_modules, self.core_instantiations, self.nested_components
            )?,
        }
        write!(f, ", no start function; creating an instance: {} ({}% of the start-up budget)", self.start, self.start.units().saturating_mul(100) / START_BUDGET)
    }
}

/// Why a binary is not deployed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not a WebAssembly binary at all (text format, a `.cwasm`, anything else).
    NotWasm,
    /// The binary does not parse.
    Malformed { offset: u64, message: String },
    /// A core module with a `start` section. `location` says which one.
    StartFunction { location: String },
    /// A component with a component-level `start` section.
    ComponentStart { location: String },
    /// Components nested deeper than [`MAX_NESTING`].
    TooDeep,
    /// Creating an instance is more work than [`START_BUDGET`].
    StartTooHeavy { work: StartWork },
    /// The core modules the binary defines, each counted once whether instantiated or not, add
    /// up to more than [`START_BUDGET`]: the compiler builds every one of them, so a module that
    /// nothing instantiates still costs compile time and `.cwasm` size (DEPLOY_CHECK.md §4).
    DefinedTooHeavy { work: StartWork },
    /// A module or a component is instantiated that is not defined in the binary where the check
    /// can see it (imported, or taken out of an instance): its start-up work is unknown.
    StartUnknown { location: String },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NotWasm => write!(f, "not a WebAssembly binary (expected a core module or a component)"),
            Refusal::Malformed { offset, message } => write!(f, "malformed WebAssembly binary at offset {offset:#x}: {message}"),
            Refusal::StartFunction { location } => write!(
                f,
                "{location} has a start function (a `start` section): Spark does not run customer code while an instance is created. \
                 Remove it and do the work in the request handler, or in `_initialize` of a WASI reactor"
            ),
            Refusal::ComponentStart { location } => write!(f, "{location} has a component start function: not supported, Spark does not run customer code while an instance is created"),
            Refusal::TooDeep => write!(f, "components are nested deeper than {MAX_NESTING} levels"),
            Refusal::StartTooHeavy { work } => write!(
                f,
                "creating an instance of this binary is too much work to repeat on every call: {} units, the limit is {START_BUDGET} \
                 ({work}; a byte of data is {COST_DATA_BYTE} unit, a table element {COST_ELEMENT}, a global {COST_GLOBAL}, an import {COST_IMPORT}, \
                 a table slot {COST_TABLE_SLOT}, a module instance {COST_INSTANCE}; a module instantiated N times counts N times). \
                 Instantiate each module once, or build the tables and data in the request handler",
                work.units()
            ),
            Refusal::DefinedTooHeavy { work } => write!(
                f,
                "the core modules defined in this binary are too much to compile: {} units counting each module once, \
                 instantiated or not, the limit is {START_BUDGET} ({work}). Remove the modules nothing instantiates, \
                 or build the tables and data in the request handler",
                work.units()
            ),
            Refusal::StartUnknown { location } => write!(
                f,
                "{location} instantiates a module or a component that it imports or takes out of an instance: \
                 Spark cannot tell how much work creating an instance is. Define it in the component that instantiates it"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

struct Frame {
    component: bool,
    /// "the module", "the component", "core module #1 of the component", …
    name: String,
    modules: u32,
    components: u32,
    /// A core module: one instantiation of it. A component: what its instantiation instantiates.
    work: StartWork,
    /// A component's index spaces of core modules and of components: an index into `known`, or
    /// [`UNKNOWN`]. Definitions, imports, aliases and exports all add entries, in binary order.
    mods: Vec<u32>,
    comps: Vec<u32>,
}

/// An entry of an index space whose start-up work the check cannot see.
const UNKNOWN: u32 = u32::MAX;

/// The entry `index` of an index space of the component `count` levels up (0 is the current one).
fn outer(stack: &[Frame], count: u32, index: u32, comps: bool) -> u32 {
    let Some(f) = stack.len().checked_sub(1 + count as usize).and_then(|i| stack.get(i)) else { return UNKNOWN };
    let space = if comps { &f.comps } else { &f.mods };
    space.get(index as usize).copied().unwrap_or(UNKNOWN)
}

/// The deploy-time check of an uploaded WebAssembly binary (a core module or a component, binary
/// format only). Refuses a `start` section in any core module at any depth — also inside
/// components nested in components — and a component-level start. Everything else about the
/// module (imports, exports, its ABI) is checked when the artifact is linked
/// (`spark_core::host::Runner::prepare`); validity is the compiler's job and it refuses what
/// does not validate.
///
/// It also adds up what creating an instance does ([`StartWork`]): a component's instantiations
/// are followed through its index spaces, nested components included, so a module instantiated
/// sixty times counts sixty times. Over [`START_BUDGET`] the binary is refused; so is one that
/// instantiates something the walk cannot resolve to a definition in the binary.
///
/// The walk uses the same parser as the pinned compiler, over the same bytes, so there is no
/// second opinion about where a module's sections are. Anything that does not parse is refused.
pub fn check_wasm(wasm: &[u8]) -> Result<Checked, Refusal> {
    let kind = if Parser::is_core_wasm(wasm) {
        Kind::Module
    } else if Parser::is_component(wasm) {
        Kind::Component
    } else {
        return Err(Refusal::NotWasm);
    };
    let mut out = Checked { kind, core_modules: 0, nested_components: 0, core_instantiations: 0, active_data_bytes: 0, active_elements: 0, start: StartWork::default() };
    let mut stack: Vec<Frame> = Vec::new();
    // Start-up work of every module and component defined so far; index spaces point here.
    let mut known: Vec<StartWork> = Vec::new();
    // Every core module defined in the binary, each once: what the compiler has to build.
    let mut defined = StartWork::default();
    // Items of passive element segments, each module once: compiled, never part of start-up.
    let mut passive_elements: u64 = 0;
    let malformed = |e: wasmparser::BinaryReaderError| Refusal::Malformed { offset: e.offset() as u64, message: e.message().to_string() };
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.map_err(malformed)? {
            Payload::Version { encoding, .. } => {
                let component = encoding == Encoding::Component;
                let name = match stack.last_mut() {
                    None if component => "the component".to_string(),
                    None => "the module".to_string(),
                    Some(parent) if component => {
                        parent.components += 1;
                        format!("component #{} of {}", parent.components - 1, parent.name)
                    }
                    Some(parent) => {
                        parent.modules += 1;
                        format!("core module #{} of {}", parent.modules - 1, parent.name)
                    }
                };
                if component {
                    if stack.len() >= MAX_NESTING {
                        return Err(Refusal::TooDeep);
                    }
                    if !stack.is_empty() {
                        out.nested_components += 1;
                    }
                } else {
                    out.core_modules += 1;
                }
                let work = StartWork { instances: if component { 0 } else { 1 }, ..StartWork::default() };
                stack.push(Frame { component, name, modules: 0, components: 0, work, mods: Vec::new(), comps: Vec::new() });
            }
            Payload::End(_) => {
                let Some(done) = stack.pop() else { continue };
                if !done.component {
                    defined.add(&done.work);
                }
                match stack.last_mut() {
                    // A definition takes the next index of its parent's space.
                    Some(parent) => {
                        let id = known.len() as u32;
                        known.push(done.work);
                        if done.component { parent.comps.push(id) } else { parent.mods.push(id) }
                    }
                    None => out.start = done.work,
                }
            }
            // The parser hands out a nested module or component without checking that its
            // section fits in the file (the range is "unchecked") and ends it where the bytes
            // run out: a binary cut off inside one is refused here.
            Payload::ModuleSection { unchecked_range: r, .. } | Payload::ComponentSection { unchecked_range: r, .. } => {
                if r.end as u64 > wasm.len() as u64 {
                    return Err(Refusal::Malformed { offset: wasm.len() as u64, message: "unexpected end of the binary".into() });
                }
            }
            Payload::StartSection { .. } => {
                return Err(Refusal::StartFunction { location: location(&stack) });
            }
            Payload::ComponentStartSection { .. } => {
                return Err(Refusal::ComponentStart { location: location(&stack) });
            }
            // --- a component: who is in its index spaces, and what it instantiates
            Payload::ComponentImportSection(reader) => {
                for import in reader {
                    match import.map_err(malformed)?.ty {
                        ComponentTypeRef::Module(_) => top(&mut stack).mods.push(UNKNOWN),
                        ComponentTypeRef::Component(_) => top(&mut stack).comps.push(UNKNOWN),
                        _ => {}
                    }
                }
            }
            Payload::ComponentAliasSection(reader) => {
                for alias in reader {
                    match alias.map_err(malformed)? {
                        ComponentAlias::InstanceExport { kind: ComponentExternalKind::Module, .. } => top(&mut stack).mods.push(UNKNOWN),
                        ComponentAlias::InstanceExport { kind: ComponentExternalKind::Component, .. } => top(&mut stack).comps.push(UNKNOWN),
                        ComponentAlias::Outer { kind: ComponentOuterAliasKind::CoreModule, count, index } => {
                            let id = outer(&stack, count, index, false);
                            top(&mut stack).mods.push(id);
                        }
                        ComponentAlias::Outer { kind: ComponentOuterAliasKind::Component, count, index } => {
                            let id = outer(&stack, count, index, true);
                            top(&mut stack).comps.push(id);
                        }
                        _ => {}
                    }
                }
            }
            Payload::ComponentExportSection(reader) => {
                for export in reader {
                    // An export is also a new index for the item it exports.
                    let export = export.map_err(malformed)?;
                    match export.kind {
                        ComponentExternalKind::Module => {
                            let id = outer(&stack, 0, export.index, false);
                            top(&mut stack).mods.push(id);
                        }
                        ComponentExternalKind::Component => {
                            let id = outer(&stack, 0, export.index, true);
                            top(&mut stack).comps.push(id);
                        }
                        _ => {}
                    }
                }
            }
            Payload::InstanceSection(reader) => {
                for inst in reader {
                    if let Instance::Instantiate { module_index, .. } = inst.map_err(malformed)? {
                        out.core_instantiations += 1;
                        let id = outer(&stack, 0, module_index, false);
                        let Some(work) = known.get(id as usize) else { return Err(Refusal::StartUnknown { location: location(&stack) }) };
                        top(&mut stack).work.add(work);
                    }
                }
            }
            Payload::ComponentInstanceSection(reader) => {
                for inst in reader {
                    if let ComponentInstance::Instantiate { component_index, .. } = inst.map_err(malformed)? {
                        let id = outer(&stack, 0, component_index, true);
                        let Some(work) = known.get(id as usize) else { return Err(Refusal::StartUnknown { location: location(&stack) }) };
                        top(&mut stack).work.add(work);
                    }
                }
            }
            // --- a core module: what one instantiation of it does
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    import.map_err(malformed)?;
                    let w = &mut top(&mut stack).work;
                    w.imports = w.imports.saturating_add(1);
                }
            }
            Payload::GlobalSection(reader) => {
                let w = &mut top(&mut stack).work;
                w.globals = w.globals.saturating_add(reader.count() as u64);
            }
            Payload::TableSection(reader) => {
                for table in reader {
                    let slots = table.map_err(malformed)?.ty.initial;
                    let w = &mut top(&mut stack).work;
                    w.table_slots = w.table_slots.saturating_add(slots);
                }
            }
            Payload::DataSection(reader) => {
                for data in reader {
                    let data = data.map_err(malformed)?;
                    if let DataKind::Active { .. } = data.kind {
                        let n = data.data.len() as u64;
                        out.active_data_bytes = out.active_data_bytes.saturating_add(n);
                        let w = &mut top(&mut stack).work;
                        w.data_bytes = w.data_bytes.saturating_add(n);
                    }
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.map_err(malformed)?;
                    let n = match elem.items {
                        ElementItems::Functions(r) => r.count() as u64,
                        ElementItems::Expressions(_, r) => r.count() as u64,
                    };
                    match elem.kind {
                        ElementKind::Active { .. } => {
                            out.active_elements = out.active_elements.saturating_add(n);
                            let w = &mut top(&mut stack).work;
                            w.elements = w.elements.saturating_add(n);
                        }
                        // No start-up work, but the compiler builds them: 400,000 passive elements
                        // are 3.2 s and a 7.2 MB .cwasm out of a 400 KB .wasm (measured on a build host).
                        // Declared segments cost nothing to compile (10 KB .cwasm): not counted.
                        ElementKind::Passive => passive_elements = passive_elements.saturating_add(n),
                        ElementKind::Declared => {}
                    }
                }
            }
            _ => {}
        }
    }
    // `parse_all` ends every module and component it entered; anything else is a truncated file.
    if !stack.is_empty() {
        return Err(Refusal::Malformed { offset: wasm.len() as u64, message: "unexpected end of the binary".into() });
    }
    if out.start.units() > START_BUDGET {
        return Err(Refusal::StartTooHeavy { work: out.start });
    }
    defined.elements = defined.elements.saturating_add(passive_elements);
    if defined.units() > START_BUDGET {
        return Err(Refusal::DefinedTooHeavy { work: defined });
    }
    Ok(out)
}

fn top(stack: &mut [Frame]) -> &mut Frame {
    stack.last_mut().expect("a section belongs to a module or a component")
}

fn location(stack: &[Frame]) -> String {
    let f = stack.last().expect("a section belongs to a module or a component");
    debug_assert!(f.component || f.modules == 0);
    let mut s = f.name.clone();
    if let Some(first) = s.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    s
}

/// Engine flags of a cell, as `wasmtime compile` arguments. They must match
/// `spark_core::wt::config` + `Runner::build` (no signals, no virtual-memory tricks, epoch
/// interruption): an artifact compiled with other flags does not load. The component model is on
/// only for components, as before (a core artifact loads in either engine).
pub fn engine_flags(kind: Kind) -> Vec<&'static str> {
    let mut v = vec![
        "-O", "signals-based-traps=n",
        "-O", "memory-reservation=0",
        "-O", "memory-guard-size=0",
        "-O", "memory-reservation-for-growth=0",
        "-O", "memory-init-cow=n",
        "-W", "concurrency-support=n",
        "-W", "threads=n",
        "-W", "shared-everything-threads=n",
    ];
    v.extend(["-W", if kind == Kind::Component { "component-model=y" } else { "component-model=n" }]);
    v.extend(["-W", "gc-support=n", "-W", "gc=n", "-W", "function-references=n", "-W", "exceptions=n", "-W", "stack-switching=n", "-W", "epoch-interruption=y"]);
    v
}

/// CPU features the code for a cell target may use, as `wasmtime compile` arguments. x86_64 cells:
/// SSE3, SSSE3, SSE4.1, SSE4.2. This is correctness, not speed: the cell runtime is a soft-float
/// build (`x86_64-unknown-none`), and code compiled for plain x86_64 calls the runtime's helpers
/// for f32/f64 floor, ceil, trunc, nearest (no SSE4.1) and byte shuffles (no SSSE3) with the
/// operands in SSE registers, which such a build does not read: the "result" is the operand as it
/// was, silently. With these features there are no such calls (Wasmtime 49, the safety condition
/// of `Config::x86_float_abi_ok`; docs/X86_COMPONENTS.md). The cell's engine checks them against
/// CPUID when it loads the artifact.
pub fn cpu_flags(target: Option<&str>) -> &'static [&'static str] {
    match target {
        Some("x86_64-unknown-none") => &["-C", "cranelift-has-sse3", "-C", "cranelift-has-ssse3", "-C", "cranelift-has-sse41", "-C", "cranelift-has-sse42"],
        _ => &[],
    }
}

/// Why [`Compiler::build`] produced no artifact.
#[derive(Debug)]
pub enum BuildError {
    /// The deploy check said no: the customer's error, shown to the customer as is.
    Refused(Refusal),
    /// The compiler refused the binary (it does not validate, or uses a feature that is off).
    Compile(String),
    /// Our side: no compiler, no disk.
    Internal(String),
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::Refused(r) => write!(f, "deploy refused: {r}"),
            BuildError::Compile(e) => write!(f, "deploy refused: the compiler does not accept this binary: {e}"),
            BuildError::Internal(e) => write!(f, "deploy failed on our side: {e}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// The pinned Wasmtime CLI and the cell it compiles for.
#[derive(Clone, Debug)]
pub struct Compiler {
    /// `wasmtime` 49.0.2 (the same version as the runtime in the cell).
    pub wasmtime_cli: PathBuf,
    /// Target triple of the cell (`x86_64-unknown-none`, `aarch64-unknown-none`); `None` for an
    /// executor on this host (the in-process cell, `spark-cell-sim`).
    pub target: Option<String>,
}

impl Compiler {
    /// The compiler named by `SPARK_WASMTIME_CLI` (scripts/host.sh; the Makefiles export it).
    pub fn from_env(target: Option<&str>) -> Result<Compiler, BuildError> {
        match std::env::var_os("SPARK_WASMTIME_CLI") {
            Some(p) if !p.is_empty() => Ok(Compiler { wasmtime_cli: PathBuf::from(p), target: target.map(str::to_string) }),
            _ => Err(BuildError::Internal("SPARK_WASMTIME_CLI is not set (scripts/host.sh sets it; the Makefiles export it)".into())),
        }
    }

    /// The deploy path up to the artifact: check `wasm`, then compile exactly these bytes into
    /// `out`. On any error `out` does not exist.
    pub fn build(&self, wasm: &[u8], out: &Path) -> Result<Checked, BuildError> {
        let _ = std::fs::remove_file(out);
        let checked = check_wasm(wasm).map_err(BuildError::Refused)?;
        // The compiler reads a file: give it the bytes that were checked, not a path somebody
        // else could have rewritten in between.
        let mut tmp = out.as_os_str().to_owned();
        tmp.push(format!(".{}.checked.wasm", std::process::id()));
        let tmp = PathBuf::from(tmp);
        std::fs::write(&tmp, wasm).map_err(|e| BuildError::Internal(format!("{}: {e}", tmp.display())))?;
        let mut cmd = Command::new(&self.wasmtime_cli);
        cmd.arg("compile");
        if let Some(t) = &self.target {
            cmd.args(["--target", t]);
        }
        cmd.args(cpu_flags(self.target.as_deref())).args(engine_flags(checked.kind)).arg(&tmp).arg("-o").arg(out);
        let res = cmd.output();
        let _ = std::fs::remove_file(&tmp);
        let res = res.map_err(|e| BuildError::Internal(format!("{}: {e}", self.wasmtime_cli.display())))?;
        if !res.status.success() {
            let _ = std::fs::remove_file(out);
            let text = String::from_utf8_lossy(&res.stderr);
            // The temporary name means nothing to the customer.
            let text = text.replace(&tmp.display().to_string(), "<module>");
            return Err(BuildError::Compile(text.trim().to_string()));
        }
        if !out.is_file() {
            return Err(BuildError::Internal(format!("the compiler reported success but {} is missing", out.display())));
        }
        Ok(checked)
    }

    /// [`Compiler::build`] into memory (a temporary file in `dir`, removed afterwards).
    pub fn build_bytes(&self, wasm: &[u8], dir: &Path) -> Result<(Checked, Vec<u8>), BuildError> {
        std::fs::create_dir_all(dir).map_err(|e| BuildError::Internal(format!("{}: {e}", dir.display())))?;
        let out = dir.join(format!("spark-deploy-{}.cwasm", std::process::id()));
        let checked = self.build(wasm, &out)?;
        let bytes = std::fs::read(&out).map_err(|e| BuildError::Internal(format!("{}: {e}", out.display())));
        let _ = std::fs::remove_file(&out);
        Ok((checked, bytes?))
    }
}

#[cfg(all(test, feature = "wat"))]
mod tests {
    use super::*;

    fn wasm(text: &str) -> Vec<u8> {
        wat::parse_str(text).expect("fixture parses")
    }

    const PLAIN: &str = r#"(module
        (memory (export "memory") 1)
        (table 4 funcref)
        (func $f)
        (elem (i32.const 0) $f $f)
        (data (i32.const 8) "hello")
        (data "passive")
        (func (export "_initialize"))
        (func (export "spark_handle") (result i32) (i32.const 0)))"#;

    const START: &str = r#"(module
        (memory (export "memory") 1)
        (func $spin (loop $again (br $again)))
        (func (export "spark_handle") (result i32) (i32.const 0))
        (start $spin))"#;

    #[test]
    fn plain_module_passes_with_its_figures() {
        let c = check_wasm(&wasm(PLAIN)).unwrap();
        let start = StartWork { instances: 1, data_bytes: 5, elements: 2, globals: 0, imports: 0, table_slots: 4 };
        assert_eq!(c, Checked { kind: Kind::Module, core_modules: 1, nested_components: 0, core_instantiations: 0, active_data_bytes: 5, active_elements: 2, start });
        assert_eq!(start.units(), COST_INSTANCE + 5 + 2 * COST_ELEMENT + 4 * COST_TABLE_SLOT);
    }

    /// `PLAIN` with two globals and an import, as the body of a core module.
    fn busy() -> String {
        format!(r#"(import "env" "f" (func)) (global i32 (i32.const 1)) (global (mut i64) (i64.const 2)) {}"#, &PLAIN[7..PLAIN.len() - 1])
    }
    const BUSY: StartWork = StartWork { instances: 1, data_bytes: 5, elements: 2, globals: 2, imports: 1, table_slots: 4 };

    fn times(w: StartWork, n: u64) -> StartWork {
        StartWork { instances: w.instances * n, data_bytes: w.data_bytes * n, elements: w.elements * n, globals: w.globals * n, imports: w.imports * n, table_slots: w.table_slots * n }
    }

    #[test]
    fn every_instantiation_of_a_module_counts() {
        let env = r#"(core module $env (func (export "f"))) (core instance $e (instantiate $env))"#;
        let inst = r#"(core instance (instantiate $m (with "env" (instance $e))))"#;
        // Not instantiated: nothing to do at start-up, whatever the module holds.
        let c = check_wasm(&wasm(&format!("(component (core module $m {}))", busy()))).unwrap();
        assert_eq!(c.start, StartWork::default());
        // Three times, next to the instance of `$env` (one more instance, nothing else).
        let c = check_wasm(&wasm(&format!("(component {env} (core module $m {}) {inst} {inst} {inst})", busy()))).unwrap();
        let mut want = times(BUSY, 3);
        want.instances += 1;
        assert_eq!(c.start, want);
        assert_eq!((c.active_data_bytes, c.active_elements, c.core_instantiations), (5, 2, 4), "the binary's own figures count a module once");
    }

    #[test]
    fn instantiations_multiply_through_nested_components() {
        // The inner component instantiates the module twice (its own definition and through an
        // alias of the outer one); the outer component instantiates the inner one three times.
        let text = format!(
            r#"(component
                (core module $env (func (export "f")))
                (core module $m {})
                (component $inner
                    (alias outer 1 $env (core module $env))
                    (alias outer 1 $m (core module $outer_m))
                    (core module $own {})
                    (core instance $e (instantiate $env))
                    (core instance (instantiate $outer_m (with "env" (instance $e))))
                    (core instance (instantiate $own (with "env" (instance $e)))))
                (instance (instantiate $inner))
                (instance (instantiate $inner))
                (instance (instantiate $inner)))"#,
            busy(),
            busy()
        );
        let c = check_wasm(&wasm(&text)).unwrap();
        let mut want = times(BUSY, 6);
        want.instances += 3;
        assert_eq!(c.start, want);
    }

    #[test]
    fn an_export_takes_an_index_too() {
        // `$again` is index 1 of the module space (the export of `$m`), `$n` is index 2: a walk
        // that forgot the export would charge `$n`'s instantiation to the wrong module.
        let text = format!(
            r#"(component
                (core module $m {})
                (export $again "m" (core module $m))
                (core module $n (global i32 (i32.const 1)))
                (core instance (instantiate $n)))"#,
            &PLAIN[7..PLAIN.len() - 1]
        );
        let c = check_wasm(&wasm(&text)).unwrap();
        assert_eq!(c.start, StartWork { instances: 1, globals: 1, ..StartWork::default() });
    }

    #[test]
    fn too_much_start_up_work_is_refused() {
        // One instantiation of a table of 100,000 slots is fine; sixty are over the budget.
        let one = "(core instance (instantiate $t))";
        let text = |n: usize| format!("(component (core module $t (table 100000 funcref)) {})", one.repeat(n));
        let c = check_wasm(&wasm(&text(1))).unwrap();
        assert_eq!(c.start, StartWork { instances: 1, table_slots: 100_000, ..StartWork::default() });
        let r = check_wasm(&wasm(&text(60))).unwrap_err();
        assert_eq!(r, Refusal::StartTooHeavy { work: StartWork { instances: 60, table_slots: 6_000_000, ..StartWork::default() } });
        assert!(r.to_string().contains("too much work to repeat on every call: 48600000 units, the limit is 33554432"), "{r}");
        // The same through a nested component instantiated sixty times.
        let nested = format!("(component (component $c (core module $t (table 100000 funcref)) {one}) {})", "(instance (instantiate $c))".repeat(60));
        assert!(matches!(check_wasm(&wasm(&nested)), Err(Refusal::StartTooHeavy { .. })));
        // A plain module: 400,000 table elements.
        let elems = format!("(module (table 10 funcref) (func) (elem (i32.const 0) func{}))", " 0".repeat(400_000));
        assert!(matches!(check_wasm(&wasm(&elems)), Err(Refusal::StartTooHeavy { work }) if work.elements == 400_000));
    }

    #[test]
    fn modules_nothing_instantiates_still_count_once() {
        // A module that nothing instantiates adds no
        // start-up work, but the compiler still builds it — 400,000 elements is 40M units.
        let body = format!("(table 10 funcref) (func) (elem (i32.const 0) func{})", " 0".repeat(400_000));
        let r = check_wasm(&wasm(&format!("(component (core module $m {body}))"))).unwrap_err();
        assert!(matches!(&r, Refusal::DefinedTooHeavy { work } if work.elements == 400_000 && work.instances == 1), "{r:?}");
        assert!(r.to_string().contains("too much to compile"), "{r}");
        // Inside a nested component that is never instantiated, too.
        let r = check_wasm(&wasm(&format!("(component (component $c (core module $m {body})))"))).unwrap_err();
        assert!(matches!(r, Refusal::DefinedTooHeavy { .. }), "{r:?}");
        // Each definition counts once: a light module instantiated many times is the start budget's business only.
        let c = check_wasm(&wasm(&format!("(component (core module $m (global i32 (i32.const 1))) {})", "(core instance (instantiate $m))".repeat(10)))).unwrap();
        assert_eq!(c.start.instances, 10);
    }

    #[test]
    fn the_heavy_fixture_is_refused() {
        let text = include_str!("../../../guest/start-loop/heavy-start.wat");
        assert!(matches!(check_wasm(&wasm(text)), Err(Refusal::StartTooHeavy { work }) if work.instances == 60));
    }

    #[test]
    fn instantiating_what_the_binary_does_not_define_is_refused() {
        let r = check_wasm(&wasm(r#"(component (import "m" (core module $m)) (core instance (instantiate $m)))"#)).unwrap_err();
        assert_eq!(r, Refusal::StartUnknown { location: "The component".into() });
        let r = check_wasm(&wasm(r#"(component (component $in (import "c" (component $c)) (instance (instantiate $c))))"#)).unwrap_err();
        assert_eq!(r, Refusal::StartUnknown { location: "Component #0 of the component".into() });
        // Imported and left alone: nothing is instantiated, nothing to bound.
        assert!(check_wasm(&wasm(r#"(component (import "m" (core module $m)))"#)).is_ok());
    }

    #[test]
    fn start_in_a_core_module_is_refused() {
        let r = check_wasm(&wasm(START)).unwrap_err();
        assert_eq!(r, Refusal::StartFunction { location: "The module".into() });
        assert!(r.to_string().contains("has a start function"), "{r}");
    }

    #[test]
    fn the_repository_fixture_is_refused() {
        let text = include_str!("../../../guest/start-loop/start-loop.wat");
        assert!(matches!(check_wasm(&wasm(text)), Err(Refusal::StartFunction { .. })));
        let text = include_str!("../../../guest/start-loop/nested-start.wat");
        assert_eq!(
            check_wasm(&wasm(text)).unwrap_err(),
            Refusal::StartFunction { location: "Core module #1 of the component".into() }
        );
        let text = include_str!("../../../guest/start-loop/init-loop.wat");
        assert!(check_wasm(&wasm(text)).is_ok(), "an endless `_initialize` is guest code, not start-up: deploy accepts it");
    }

    #[test]
    fn start_in_a_nested_core_module_is_refused() {
        // The module that is never instantiated counts too: the rule is about what the binary
        // contains, not about what the component happens to do with it.
        let text = format!("(component (core module $ok {}) (core module $bad {}))", &PLAIN[7..PLAIN.len() - 1], &START[7..START.len() - 1]);
        let r = check_wasm(&wasm(&text)).unwrap_err();
        assert_eq!(r, Refusal::StartFunction { location: "Core module #1 of the component".into() });
    }

    #[test]
    fn start_deep_inside_nested_components_is_refused() {
        let inner = format!("(core module {})", &START[7..START.len() - 1]);
        let text = format!("(component (component (component {inner})))");
        let r = check_wasm(&wasm(&text)).unwrap_err();
        assert_eq!(r, Refusal::StartFunction { location: "Core module #0 of component #0 of component #0 of the component".into() });
    }

    #[test]
    fn component_without_start_passes() {
        let text = format!(
            "(component (core module $m {}) (core instance $a (instantiate $m)) (core instance $b (instantiate $m)) (component))",
            &PLAIN[7..PLAIN.len() - 1]
        );
        let c = check_wasm(&wasm(&text)).unwrap();
        assert_eq!((c.kind, c.core_modules, c.nested_components, c.core_instantiations), (Kind::Component, 1, 1, 2));
    }

    #[test]
    fn nesting_is_bounded() {
        let mut text = String::from("(component)");
        for _ in 0..MAX_NESTING {
            text = format!("(component {text})");
        }
        assert_eq!(check_wasm(&wasm(&text)), Err(Refusal::TooDeep));
    }

    #[test]
    fn a_start_section_hidden_in_a_custom_section_is_not_code() {
        // Bytes that look like a module with a start section, inside a custom section: not a
        // module of the binary, never instantiated, and the parser does not descend into it.
        let inner = wasm(START);
        let mut bytes = wasm("(module)");
        let name = b"x";
        let len = 1 + name.len() + inner.len();
        assert!(len < 128);
        bytes.push(0);
        bytes.push(len as u8);
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&inner);
        assert!(check_wasm(&bytes).is_ok());
    }

    #[test]
    fn garbage_is_refused() {
        assert_eq!(check_wasm(b""), Err(Refusal::NotWasm));
        assert_eq!(check_wasm(b"(module)"), Err(Refusal::NotWasm));
        assert_eq!(check_wasm(b"\x7fELF\x02\x01\x01\0"), Err(Refusal::NotWasm));
        // A truncated module and a section that runs past the end.
        let ok = wasm(PLAIN);
        assert!(matches!(check_wasm(&ok[..ok.len() - 1]), Err(Refusal::Malformed { .. })));
        let mut cut = wasm("(module)");
        cut.extend_from_slice(&[8, 5, 0]);
        assert!(matches!(check_wasm(&cut), Err(Refusal::Malformed { .. })));
    }

    /// Found by fuzzing (fuzz/, target `deploy`; docs/FUZZING.md): the parser hands out a nested
    /// module or component without checking that the section fits in the file, and ends it
    /// quietly where the bytes run out. A component cut off inside one must not pass.
    #[test]
    fn a_component_cut_off_inside_a_nested_module_or_component_is_refused() {
        // The fuzzer's input: a component whose module section claims 46 bytes; 16 follow.
        let found: [u8; 26] = [0, 0x61, 0x73, 0x6d, 0x0d, 0, 1, 0, 1, 0x2e, 0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 6, 1, 0x60, 1, 0x7f, 1, 0];
        assert!(matches!(check_wasm(&found), Err(Refusal::Malformed { .. })), "{:?}", check_wasm(&found));
        // No names in these: each binary is the preamble and one section that holds everything,
        // so every prefix longer than the preamble is a cut inside that section.
        for text in ["(component (core module (memory 1) (func) (data (i32.const 0) \"x\")))", "(component (component (core module (memory 1) (func))))", "(component (component (component)))"] {
            let whole = wasm(text);
            assert!(check_wasm(&whole).is_ok(), "{text}");
            assert!(check_wasm(&whole[..8]).is_ok(), "the preamble alone is the empty component");
            for n in 9..whole.len() {
                assert!(matches!(check_wasm(&whole[..n]), Err(Refusal::Malformed { .. })), "{text}: a prefix of {n} bytes of {} passed", whole.len());
            }
        }
    }

    #[test]
    fn no_prefix_that_contains_the_start_section_passes() {
        // A prefix that ends on a section boundary before `start` is a smaller module without a
        // start function (and that prefix is what would be compiled). Every prefix that includes
        // the start section, whole or cut, is refused.
        let bytes = wasm(START);
        let start_end = Parser::new(0)
            .parse_all(&bytes)
            .find_map(|p| match p.unwrap() {
                Payload::StartSection { range, .. } => Some(range.end as usize),
                _ => None,
            })
            .unwrap();
        assert!(start_end < bytes.len());
        for n in 0..bytes.len() {
            if check_wasm(&bytes[..n]).is_ok() {
                assert!(n < start_end - 2, "a prefix of {n} bytes passed, the start section ends at {start_end}");
            }
        }
        assert!(matches!(check_wasm(&bytes[..start_end]), Err(Refusal::StartFunction { .. })));
    }

    #[test]
    fn flags_follow_the_kind() {
        let m = engine_flags(Kind::Module).join(" ");
        let c = engine_flags(Kind::Component).join(" ");
        assert!(m.contains("component-model=n") && c.contains("component-model=y"));
        assert!(m.ends_with("epoch-interruption=y") && c.ends_with("epoch-interruption=y"));
        assert_eq!(m.replace("component-model=n", "component-model=y"), c);
    }

    #[test]
    fn only_x86_cells_get_cpu_flags() {
        let x = cpu_flags(Some("x86_64-unknown-none")).join(" ");
        assert_eq!(x, "-C cranelift-has-sse3 -C cranelift-has-ssse3 -C cranelift-has-sse41 -C cranelift-has-sse42");
        assert!(cpu_flags(Some("aarch64-unknown-none")).is_empty() && cpu_flags(None).is_empty());
    }
}
