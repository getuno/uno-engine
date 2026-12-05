// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
// Just enough of libuv's API for Lean's io.cpp on WASI: the filesystem calls answer UV_ENOSYS.
#pragma once
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#define UV_VERSION_HEX 0x013300
#ifdef E2BIG
#define UV_E2BIG (-E2BIG)
#else
#define UV_E2BIG (-4000)
#endif
#ifdef EACCES
#define UV_EACCES (-EACCES)
#else
#define UV_EACCES (-4000)
#endif
#ifdef EADDRINUSE
#define UV_EADDRINUSE (-EADDRINUSE)
#else
#define UV_EADDRINUSE (-4000)
#endif
#ifdef EADDRNOTAVAIL
#define UV_EADDRNOTAVAIL (-EADDRNOTAVAIL)
#else
#define UV_EADDRNOTAVAIL (-4000)
#endif
#ifdef EAFNOSUPPORT
#define UV_EAFNOSUPPORT (-EAFNOSUPPORT)
#else
#define UV_EAFNOSUPPORT (-4000)
#endif
#ifdef EAGAIN
#define UV_EAGAIN (-EAGAIN)
#else
#define UV_EAGAIN (-4000)
#endif
#ifdef EBADF
#define UV_EBADF (-EBADF)
#else
#define UV_EBADF (-4000)
#endif
#ifdef EBUSY
#define UV_EBUSY (-EBUSY)
#else
#define UV_EBUSY (-4000)
#endif
#ifdef ECONNABORTED
#define UV_ECONNABORTED (-ECONNABORTED)
#else
#define UV_ECONNABORTED (-4000)
#endif
#ifdef ECONNREFUSED
#define UV_ECONNREFUSED (-ECONNREFUSED)
#else
#define UV_ECONNREFUSED (-4000)
#endif
#ifdef ECONNRESET
#define UV_ECONNRESET (-ECONNRESET)
#else
#define UV_ECONNRESET (-4000)
#endif
#ifdef EDESTADDRREQ
#define UV_EDESTADDRREQ (-EDESTADDRREQ)
#else
#define UV_EDESTADDRREQ (-4000)
#endif
#ifdef EEXIST
#define UV_EEXIST (-EEXIST)
#else
#define UV_EEXIST (-4000)
#endif
#ifdef EFAULT
#define UV_EFAULT (-EFAULT)
#else
#define UV_EFAULT (-4000)
#endif
#ifdef EFBIG
#define UV_EFBIG (-EFBIG)
#else
#define UV_EFBIG (-4000)
#endif
#ifdef EHOSTUNREACH
#define UV_EHOSTUNREACH (-EHOSTUNREACH)
#else
#define UV_EHOSTUNREACH (-4000)
#endif
#ifdef EILSEQ
#define UV_EILSEQ (-EILSEQ)
#else
#define UV_EILSEQ (-4000)
#endif
#ifdef EINTR
#define UV_EINTR (-EINTR)
#else
#define UV_EINTR (-4000)
#endif
#ifdef EINVAL
#define UV_EINVAL (-EINVAL)
#else
#define UV_EINVAL (-4000)
#endif
#ifdef EIO
#define UV_EIO (-EIO)
#else
#define UV_EIO (-4000)
#endif
#ifdef EISCONN
#define UV_EISCONN (-EISCONN)
#else
#define UV_EISCONN (-4000)
#endif
#ifdef EISDIR
#define UV_EISDIR (-EISDIR)
#else
#define UV_EISDIR (-4000)
#endif
#ifdef ELOOP
#define UV_ELOOP (-ELOOP)
#else
#define UV_ELOOP (-4000)
#endif
#ifdef EMFILE
#define UV_EMFILE (-EMFILE)
#else
#define UV_EMFILE (-4000)
#endif
#ifdef EMLINK
#define UV_EMLINK (-EMLINK)
#else
#define UV_EMLINK (-4000)
#endif
#ifdef EMSGSIZE
#define UV_EMSGSIZE (-EMSGSIZE)
#else
#define UV_EMSGSIZE (-4000)
#endif
#ifdef ENAMETOOLONG
#define UV_ENAMETOOLONG (-ENAMETOOLONG)
#else
#define UV_ENAMETOOLONG (-4000)
#endif
#ifdef ENETDOWN
#define UV_ENETDOWN (-ENETDOWN)
#else
#define UV_ENETDOWN (-4000)
#endif
#ifdef ENETUNREACH
#define UV_ENETUNREACH (-ENETUNREACH)
#else
#define UV_ENETUNREACH (-4000)
#endif
#ifdef ENFILE
#define UV_ENFILE (-ENFILE)
#else
#define UV_ENFILE (-4000)
#endif
#ifdef ENOBUFS
#define UV_ENOBUFS (-ENOBUFS)
#else
#define UV_ENOBUFS (-4000)
#endif
#ifdef ENODATA
#define UV_ENODATA (-ENODATA)
#else
#define UV_ENODATA (-4000)
#endif
#ifdef ENODEV
#define UV_ENODEV (-ENODEV)
#else
#define UV_ENODEV (-4000)
#endif
#ifdef ENOENT
#define UV_ENOENT (-ENOENT)
#else
#define UV_ENOENT (-4000)
#endif
#ifdef ENOEXEC
#define UV_ENOEXEC (-ENOEXEC)
#else
#define UV_ENOEXEC (-4000)
#endif
#ifdef ENOMEM
#define UV_ENOMEM (-ENOMEM)
#else
#define UV_ENOMEM (-4000)
#endif
#ifdef ENOPROTOOPT
#define UV_ENOPROTOOPT (-ENOPROTOOPT)
#else
#define UV_ENOPROTOOPT (-4000)
#endif
#ifdef ENOSPC
#define UV_ENOSPC (-ENOSPC)
#else
#define UV_ENOSPC (-4000)
#endif
#ifdef ENOSYS
#define UV_ENOSYS (-ENOSYS)
#else
#define UV_ENOSYS (-4000)
#endif
#ifdef ENOTCONN
#define UV_ENOTCONN (-ENOTCONN)
#else
#define UV_ENOTCONN (-4000)
#endif
#ifdef ENOTDIR
#define UV_ENOTDIR (-ENOTDIR)
#else
#define UV_ENOTDIR (-4000)
#endif
#ifdef ENOTEMPTY
#define UV_ENOTEMPTY (-ENOTEMPTY)
#else
#define UV_ENOTEMPTY (-4000)
#endif
#ifdef ENOTSOCK
#define UV_ENOTSOCK (-ENOTSOCK)
#else
#define UV_ENOTSOCK (-4000)
#endif
#ifdef ENOTSUP
#define UV_ENOTSUP (-ENOTSUP)
#else
#define UV_ENOTSUP (-4000)
#endif
#ifdef ENOTTY
#define UV_ENOTTY (-ENOTTY)
#else
#define UV_ENOTTY (-4000)
#endif
#ifdef ENXIO
#define UV_ENXIO (-ENXIO)
#else
#define UV_ENXIO (-4000)
#endif
#ifdef EPERM
#define UV_EPERM (-EPERM)
#else
#define UV_EPERM (-4000)
#endif
#ifdef EPIPE
#define UV_EPIPE (-EPIPE)
#else
#define UV_EPIPE (-4000)
#endif
#ifdef EPROTO
#define UV_EPROTO (-EPROTO)
#else
#define UV_EPROTO (-4000)
#endif
#ifdef EPROTONOSUPPORT
#define UV_EPROTONOSUPPORT (-EPROTONOSUPPORT)
#else
#define UV_EPROTONOSUPPORT (-4000)
#endif
#ifdef EPROTOTYPE
#define UV_EPROTOTYPE (-EPROTOTYPE)
#else
#define UV_EPROTOTYPE (-4000)
#endif
#ifdef ERANGE
#define UV_ERANGE (-ERANGE)
#else
#define UV_ERANGE (-4000)
#endif
#ifdef EROFS
#define UV_EROFS (-EROFS)
#else
#define UV_EROFS (-4000)
#endif
#ifdef ESPIPE
#define UV_ESPIPE (-ESPIPE)
#else
#define UV_ESPIPE (-4000)
#endif
#ifdef ESRCH
#define UV_ESRCH (-ESRCH)
#else
#define UV_ESRCH (-4000)
#endif
#ifdef ETIMEDOUT
#define UV_ETIMEDOUT (-ETIMEDOUT)
#else
#define UV_ETIMEDOUT (-4000)
#endif
#ifdef ETXTBSY
#define UV_ETXTBSY (-ETXTBSY)
#else
#define UV_ETXTBSY (-4000)
#endif
#ifdef EXDEV
#define UV_EXDEV (-EXDEV)
#else
#define UV_EXDEV (-4000)
#endif
typedef struct { long tv_sec; long tv_nsec; } uv_timespec_t;
typedef struct { uint64_t st_dev, st_mode, st_nlink, st_uid, st_gid, st_rdev, st_ino, st_size, st_blksize, st_blocks, st_flags, st_gen;
  uv_timespec_t st_atim, st_mtim, st_ctim, st_birthtim; } uv_stat_t;
typedef struct uv_loop_s uv_loop_t;
typedef struct uv_fs_s { ssize_t result; void * ptr; const char * path; uv_stat_t statbuf; } uv_fs_t;
typedef void (*uv_fs_cb)(uv_fs_t *);
#ifdef __cplusplus
extern "C" {
#endif
const char * uv_strerror(int err);
int uv_translate_sys_error(int sys_errno);
void uv_fs_req_cleanup(uv_fs_t * req);
int uv_os_tmpdir(char * buffer, size_t * size);
int uv_fs_unlink(uv_loop_t *, uv_fs_t *, const char *, uv_fs_cb);
int uv_fs_stat(uv_loop_t *, uv_fs_t *, const char *, uv_fs_cb);
int uv_fs_lstat(uv_loop_t *, uv_fs_t *, const char *, uv_fs_cb);
int uv_fs_mkstemp(uv_loop_t *, uv_fs_t *, const char *, uv_fs_cb);
int uv_fs_mkdtemp(uv_loop_t *, uv_fs_t *, const char *, uv_fs_cb);
int uv_fs_link(uv_loop_t *, uv_fs_t *, const char *, const char *, uv_fs_cb);
#ifdef __cplusplus
}
#endif
