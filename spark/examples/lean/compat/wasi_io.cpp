// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// The parts of the Lean runtime that a WASI cell has no use for (processes, signals, libuv,
// the stack-overflow signal handler): no-ops here instead of io.cpp/process.cpp/libuv.cpp/
// stack_overflow.cpp. io.cpp itself is compiled against compat/uv.h.
#include <lean/lean.h>
#include "runtime/stack_overflow.h"
namespace lean {
stack_guard::stack_guard() {}
stack_guard::~stack_guard() {}
void initialize_stack_overflow() {}
void finalize_stack_overflow() {}
void initialize_process() {}
void finalize_process() {}
void initialize_libuv() {}
}

#include <cstdio>
#include <cstdlib>
extern "C" LEAN_EXPORT char ** lean_setup_args(int, char ** argv) { return argv; }

// The standard streams Lean's IO uses (io.cpp, LEAN_STD_FILE): stdin/stdout/stderr unless the
// Spark driver (spark_lean.c) set its own for the call; and the uncaught error of `main`, which
// the driver puts into the answer instead of a line on stderr.
static FILE * g_std[3] = {nullptr, nullptr, nullptr};
static char g_error[4096];
static bool g_has_error = false;
extern "C" void lean_wasi_set_std_file(int fd, FILE * f) { if (fd >= 0 && fd < 3) g_std[fd] = f; }
extern "C" FILE * lean_wasi_std_file(int fd) {
    if (fd >= 0 && fd < 3 && g_std[fd]) return g_std[fd];
    return fd == 0 ? stdin : fd == 1 ? stdout : stderr;
}
extern "C" void lean_wasi_note_error(char const * msg) {
    snprintf(g_error, sizeof g_error, "%s", msg);
    g_has_error = true;
    FILE * e = lean_wasi_std_file(2);
    if (e == stderr) fprintf(stderr, "uncaught exception: %s\n", msg);
}
extern "C" char const * lean_wasi_error(void) { return g_has_error ? g_error : nullptr; }

// No wasm exception handling in the cell: a C++ throw in the runtime (stack overflow, out of
// memory, interrupt) ends the instance — a trap the host reports.
extern "C" void * __cxa_allocate_exception(size_t n) { return malloc(n); }
extern "C" [[noreturn]] void __cxa_throw(void *, void *, void (*)(void *)) {
    fputs("lean runtime: fatal error (C++ exception in a cell without exceptions)\n", stderr);
    fflush(stderr);
    __builtin_trap();
}
extern "C" int system(const char *) { return -1; }
extern "C" int getpid(void) { return 1; }
