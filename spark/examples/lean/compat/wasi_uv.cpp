// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// libuv's filesystem calls for io.cpp on WASI: none (the cell has a read-only bundle at most).
#include <string.h>
#include "uv.h"
extern "C" {
const char * uv_strerror(int err) { return strerror(-err); }
int uv_translate_sys_error(int e) { return e <= 0 ? e : -e; }
void uv_fs_req_cleanup(uv_fs_t *) {}
int uv_os_tmpdir(char *, size_t *) { return UV_ENOSYS; }
int uv_fs_unlink(uv_loop_t *, uv_fs_t * r, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
int uv_fs_stat(uv_loop_t *, uv_fs_t * r, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
int uv_fs_lstat(uv_loop_t *, uv_fs_t * r, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
int uv_fs_mkstemp(uv_loop_t *, uv_fs_t * r, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
int uv_fs_mkdtemp(uv_loop_t *, uv_fs_t * r, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
int uv_fs_link(uv_loop_t *, uv_fs_t * r, const char *, const char *, uv_fs_cb) { r->result = UV_ENOSYS; return UV_ENOSYS; }
}
