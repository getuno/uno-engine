/* SPDX-FileCopyrightText: 2026 Uno */
/* SPDX-License-Identifier: MIT */
/*
 * Modules the deploy check must refuse (built by `make s1-langs-guests`, checked by `spark-gw langs`):
 *   -DUNKNOWN_WASI  imports a WASI name that does not exist in preview 1
 *   -DENV_IMPORT    leaves an unresolved symbol (linked with --allow-undefined → `env` import)
 *   -DCOMMAND       a command module (`_start`) instead of a reactor
 */
#include "spark.h"

#ifdef UNKNOWN_WASI
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_frobnicate"))) int fd_frobnicate(int fd);
#endif
#ifdef ENV_IMPORT
extern int missing_function(int x);
#endif

static int handle(void) {
    int x = 0;
#ifdef UNKNOWN_WASI
    x += fd_frobnicate(1);
#endif
#ifdef ENV_IMPORT
    x += missing_function(1);
#endif
    return spark_respond_text(200, "text/plain", "x", (size_t)(x & 1)) < 0;
}

SPARK_HANDLER(handle)

#ifdef COMMAND
int main(void) { return 0; }
#endif
