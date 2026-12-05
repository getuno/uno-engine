// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//go:build wasip1

package spark

import "unsafe"

// Raw imports of ABI `spark` v1 (docs/S1_DESIGN.md §4). Pointers and lengths are i32 in linear
// memory; results are i64: >= 0 success (length, number or host buffer handle), < 0 an Error.

//go:wasmimport spark log
func sysLog(level uint32, p unsafe.Pointer, n uint32)

//go:wasmimport spark buf_len
func sysBufLen(h uint32) int64

//go:wasmimport spark buf_read
func sysBufRead(h uint32, off uint32, p unsafe.Pointer, n uint32) int64

//go:wasmimport spark buf_drop
func sysBufDrop(h uint32)

//go:wasmimport spark req_head
func sysReqHead() int64

//go:wasmimport spark req_body
func sysReqBody() int64

//go:wasmimport spark respond
func sysRespond(hp unsafe.Pointer, hl uint32, bp unsafe.Pointer, bl uint32) int64

//go:wasmimport spark kv_get
func sysKVGet(np unsafe.Pointer, nl uint32, kp unsafe.Pointer, kl uint32) int64

//go:wasmimport spark kv_put
func sysKVPut(np unsafe.Pointer, nl uint32, kp unsafe.Pointer, kl uint32, vp unsafe.Pointer, vl uint32, op unsafe.Pointer, ol uint32) int64

//go:wasmimport spark kv_delete
func sysKVDelete(np unsafe.Pointer, nl uint32, kp unsafe.Pointer, kl uint32) int64

//go:wasmimport spark kv_list
func sysKVList(np unsafe.Pointer, nl uint32, op unsafe.Pointer, ol uint32) int64

//go:wasmimport spark kv_incr
func sysKVIncr(np unsafe.Pointer, nl uint32, kp unsafe.Pointer, kl uint32, delta int64, out unsafe.Pointer) int64

//go:wasmimport spark storage_get
func sysStorageGet(pp unsafe.Pointer, pl uint32) int64

//go:wasmimport spark storage_put
func sysStoragePut(pp unsafe.Pointer, pl uint32, dp unsafe.Pointer, dl uint32, cp unsafe.Pointer, cl uint32) int64

//go:wasmimport spark storage_delete
func sysStorageDelete(pp unsafe.Pointer, pl uint32) int64

//go:wasmimport spark storage_list
func sysStorageList(op unsafe.Pointer, ol uint32) int64

//go:wasmimport spark storage_url
func sysStorageURL(pp unsafe.Pointer, pl uint32, op unsafe.Pointer, ol uint32) int64

//go:wasmimport spark db_query
func sysDBQuery(dp unsafe.Pointer, dl uint32, sp unsafe.Pointer, sl uint32, pp unsafe.Pointer, pl uint32) int64

//go:wasmimport spark db_batch
func sysDBBatch(dp unsafe.Pointer, dl uint32, sp unsafe.Pointer, sl uint32) int64

//go:wasmimport spark ai_chat
func sysAIChat(rp unsafe.Pointer, rl uint32) int64

//go:wasmimport spark fetch
func sysFetch(hp unsafe.Pointer, hl uint32, bp unsafe.Pointer, bl uint32, bodyH unsafe.Pointer) int64

//go:wasmimport spark env_get
func sysEnvGet(np unsafe.Pointer, nl uint32) int64

//go:wasmimport spark secret_eq
func sysSecretEq(np unsafe.Pointer, nl uint32, dp unsafe.Pointer, dl uint32) int64

//go:wasmimport spark secret_hmac
func sysSecretHMAC(np unsafe.Pointer, nl uint32, ap unsafe.Pointer, al uint32, dp unsafe.Pointer, dl uint32) int64

// str and bytes give a (pointer, length) pair for an import; the data must stay reachable for the
// duration of the call, which it does because the caller still holds it.
func str(s string) (unsafe.Pointer, uint32) {
	return unsafe.Pointer(unsafe.StringData(s)), uint32(len(s))
}

func bytes(b []byte) (unsafe.Pointer, uint32) {
	return unsafe.Pointer(unsafe.SliceData(b)), uint32(len(b))
}
