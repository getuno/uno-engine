// SPDX-FileCopyrightText: 2026 Uno
// SPDX-License-Identifier: MIT
//go:build wasip1

// Package spark is the Uno Spark SDK for Go (GOOS=wasip1 GOARCH=wasm, ABI spark v1,
// docs/S1_DESIGN.md §4–§5).
//
//	package main
//
//	import "github.com/getuno/uno-engine/spark/sdk/go/spark"
//
//	func init() { spark.Handle(handle) } // register in init: a reactor never runs main
//	func main() {}
//
//	func handle(r *spark.Request) *spark.Response {
//		n, _ := spark.KV("default").Incr("hits", 1)
//		return spark.Text(200, fmt.Sprintf("hit #%d at %s", n, r.Path()))
//	}
//
// Build as a WASI reactor: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o app.wasm .
// The platform calls the exported _initialize once (Go runtime start-up, package init), then
// spark_handle per request.
//
// The standard library works through WASI: fmt.Println and log go to the Spark's log (stdout at
// info level, stderr at error level), os.Getenv sees public variables only, os.ReadFile reads the
// deploy bundle under "/" (writes fail with "read-only file system"), time.Now and crypto/rand
// come from the platform, time.Sleep waits without using CPU. There are no sockets: use Fetch.
package spark

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unsafe"
)

// Error is a negative ABI result code.
type Error int64

const (
	ErrNotFound    Error = -1
	ErrBadArg      Error = -2
	ErrDenied      Error = -3 // not bound to this Spark, or not available on the plan
	ErrLimit       Error = -4 // per-call or monthly limit
	ErrTooLarge    Error = -5
	ErrTimeout     Error = -6
	ErrUnavailable Error = -7 // service down, retry later
	ErrConflict    Error = -8 // KV version mismatch
	ErrInternal    Error = -9
)

func (e Error) Name() string {
	switch e {
	case ErrNotFound:
		return "not_found"
	case ErrBadArg:
		return "bad_arg"
	case ErrDenied:
		return "denied"
	case ErrLimit:
		return "limit"
	case ErrTooLarge:
		return "too_large"
	case ErrTimeout:
		return "timeout"
	case ErrUnavailable:
		return "unavailable"
	case ErrConflict:
		return "conflict"
	case ErrInternal:
		return "internal"
	}
	return fmt.Sprintf("error %d", int64(e))
}

func (e Error) Error() string { return "spark: " + e.Name() }

func check(r int64) (int64, error) {
	if r < 0 {
		return 0, Error(r)
	}
	return r, nil
}

// take moves a host buffer into Go memory and frees it.
func take(h int64) ([]byte, error) {
	if h < 0 {
		return nil, Error(h)
	}
	n := sysBufLen(uint32(h))
	if n < 0 {
		sysBufDrop(uint32(h))
		return nil, Error(n)
	}
	b := make([]byte, n)
	p, l := bytes(b)
	got := sysBufRead(uint32(h), 0, p, l)
	sysBufDrop(uint32(h))
	if got < 0 {
		return nil, Error(got)
	}
	return b[:got], nil
}

func takeJSON(h int64, v any) error {
	b, err := take(h)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return ErrInternal
	}
	return nil
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

// Log writes one entry to the Spark's log (`uno spark logs`).
func Log(msg string) {
	p, l := str(msg)
	sysLog(1, p, l)
}

// LogError writes one error-level entry to the Spark's log.
func LogError(msg string) {
	p, l := str(msg)
	sysLog(3, p, l)
}

// ---------------------------------------------------------------- HTTP in/out

type Request struct {
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers [][2]string `json:"headers"`
	Body    []byte      `json:"-"`
}

// Header returns the first value of a header, case-insensitively.
func (r *Request) Header(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

// Path returns path and query: https://app.example.com/a?b=1 → /a?b=1.
func (r *Request) Path() string {
	rest := r.URL
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[i:]
	}
	return "/"
}

type Response struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    []byte      `json:"-"`
}

func Bytes(status int, contentType string, body []byte) *Response {
	return &Response{Status: status, Headers: [][2]string{{"Content-Type", contentType}}, Body: body}
}

func Text(status int, s string) *Response {
	return Bytes(status, "text/plain; charset=utf-8", []byte(s))
}

// JSON encodes v; an encoding failure becomes a 500.
func JSON(status int, v any) *Response {
	b, err := json.Marshal(v)
	if err != nil {
		return Text(500, "spark: cannot encode response: "+err.Error())
	}
	return Bytes(status, "application/json", b)
}

func (r *Response) Header(k, v string) *Response {
	r.Headers = append(r.Headers, [2]string{k, v})
	return r
}

var (
	handler func(*Request) *Response
	sent    bool
)

// Send answers the request now (once per invocation). Only needed to keep working after the
// answer, e.g. before os.Exit; otherwise return the Response from the handler.
func (r *Response) Send() error {
	if sent {
		return ErrBadArg
	}
	if r.Headers == nil {
		r.Headers = [][2]string{}
	}
	head := mustJSON(r)
	hp, hl := str(head)
	bp, bl := bytes(r.Body)
	if _, err := check(sysRespond(hp, hl, bp, bl)); err != nil {
		return err
	}
	sent = true
	return nil
}

// Handle registers the request handler. Call it from init().
func Handle(f func(*Request) *Response) { handler = f }

//go:wasmexport spark_handle
func sparkHandle() (rc int32) {
	sent = false
	defer func() {
		if p := recover(); p != nil {
			LogError(fmt.Sprintf("panic: %v", p))
			rc = 1
		}
	}()
	if handler == nil {
		LogError("spark: no handler registered: call spark.Handle from init()")
		return 1
	}
	req := &Request{}
	if err := takeJSON(sysReqHead(), req); err != nil {
		return 1
	}
	body, err := take(sysReqBody())
	if err != nil {
		return 1
	}
	req.Body = body
	resp := handler(req)
	if resp == nil || sent {
		return 0 // nil without Send: the platform reports "no response"
	}
	if err := resp.Send(); err != nil {
		return 2
	}
	return 0
}

// ---------------------------------------------------------------- KV

// KVNamespace is a KV namespace bound to this Spark (spark.toml `kv = [...]`).
type KVNamespace struct{ ns string }

func KV(namespace string) KVNamespace { return KVNamespace{namespace} }

// Get returns ErrNotFound for a missing key.
func (k KVNamespace) Get(key string) ([]byte, error) {
	np, nl := str(k.ns)
	kp, kl := str(key)
	return take(sysKVGet(np, nl, kp, kl))
}

type PutOptions struct {
	TTL       uint64  `json:"ttl,omitempty"`        // seconds, >= 60
	IfVersion *uint64 `json:"if_version,omitempty"` // write only if the current version matches (0 = absent)
}

// Put returns the new version (1 for a new key).
func (k KVNamespace) Put(key string, value []byte) (uint64, error) {
	return k.PutWith(key, value, PutOptions{})
}

// PutWith returns ErrConflict when IfVersion does not match.
func (k KVNamespace) PutWith(key string, value []byte, o PutOptions) (uint64, error) {
	np, nl := str(k.ns)
	kp, kl := str(key)
	vp, vl := bytes(value)
	op, ol := str(mustJSON(o))
	v, err := check(sysKVPut(np, nl, kp, kl, vp, vl, op, ol))
	return uint64(v), err
}

func (k KVNamespace) Delete(key string) error {
	np, nl := str(k.ns)
	kp, kl := str(key)
	_, err := check(sysKVDelete(np, nl, kp, kl))
	return err
}

type KVKey struct {
	Key       string  `json:"key"`
	Version   uint64  `json:"version"`
	ExpiresAt *uint64 `json:"expires_at"` // Unix seconds
}

type KVList struct {
	Keys   []KVKey `json:"keys"`
	Cursor *string `json:"cursor"` // nil when there is nothing more
}

func (k KVNamespace) List(prefix, cursor string, limit int) (*KVList, error) {
	o := map[string]any{"prefix": prefix, "limit": limit}
	if cursor != "" {
		o["cursor"] = cursor
	}
	np, nl := str(k.ns)
	op, ol := str(mustJSON(o))
	out := &KVList{}
	return out, takeJSON(sysKVList(np, nl, op, ol), out)
}

// Incr atomically adds delta (the value is stored as decimal text) and returns the result.
func (k KVNamespace) Incr(key string, delta int64) (int64, error) {
	np, nl := str(k.ns)
	kp, kl := str(key)
	var out int64
	_, err := check(sysKVIncr(np, nl, kp, kl, delta, unsafe.Pointer(&out)))
	return out, err
}

// ---------------------------------------------------------------- Cloud storage

func StorageGet(path string) ([]byte, error) {
	p, l := str(path)
	return take(sysStorageGet(p, l))
}

func StoragePut(path string, data []byte, contentType string) error {
	p, l := str(path)
	dp, dl := bytes(data)
	cp, cl := str(contentType)
	_, err := check(sysStoragePut(p, l, dp, dl, cp, cl))
	return err
}

func StorageDelete(path string) error {
	p, l := str(path)
	_, err := check(sysStorageDelete(p, l))
	return err
}

type StorageObject struct {
	Path string `json:"path"`
	Size uint64 `json:"size"`
}

func StorageList(prefix string, limit int) ([]StorageObject, error) {
	op, ol := str(mustJSON(map[string]any{"prefix": prefix, "limit": limit}))
	var out struct {
		Objects []StorageObject `json:"objects"`
	}
	err := takeJSON(sysStorageList(op, ol), &out)
	return out.Objects, err
}

// StorageSignedURL returns a pre-signed URL so big files do not pass through the Spark.
func StorageSignedURL(path, method string, ttl time.Duration) (string, error) {
	p, l := str(path)
	op, ol := str(mustJSON(map[string]any{"method": method, "ttl": int64(ttl / time.Second)}))
	b, err := take(sysStorageURL(p, l, op, ol))
	return string(b), err
}

// ---------------------------------------------------------------- Postgres over HTTP

type DBResult struct {
	Columns  []string `json:"columns"`
	Rows     [][]any  `json:"rows"`
	RowCount int64    `json:"rowCount"`
}

func DBQuery(db, sql string, params ...any) (*DBResult, error) {
	if params == nil {
		params = []any{}
	}
	dp, dl := str(db)
	sp, sl := str(sql)
	pp, pl := str(mustJSON(params))
	out := &DBResult{}
	return out, takeJSON(sysDBQuery(dp, dl, sp, sl, pp, pl), out)
}

type Stmt struct {
	SQL    string `json:"sql"`
	Params []any  `json:"params,omitempty"`
}

// DBBatch runs the statements in one transaction.
func DBBatch(db string, stmts []Stmt) ([]DBResult, error) {
	dp, dl := str(db)
	sp, sl := str(mustJSON(stmts))
	var out []DBResult
	return out, takeJSON(sysDBBatch(dp, dl, sp, sl), &out)
}

// ---------------------------------------------------------------- Uno AI

// AIChat sends an OpenAI chat-completions request (the model may be omitted) and returns the
// response JSON.
func AIChat(req any) (json.RawMessage, error) {
	rp, rl := str(mustJSON(req))
	var out json.RawMessage
	return out, takeJSON(sysAIChat(rp, rl), &out)
}

// ---------------------------------------------------------------- fetch

type FetchResponse struct {
	Status  int         `json:"status"`
	Headers [][2]string `json:"headers"`
	Body    []byte      `json:"-"`
}

// Fetch makes an outgoing HTTP request through the platform (SSRF-guarded; secret placeholders
// from Env are expanded for the secret's allowed hosts).
func Fetch(method, url string, headers [][2]string, body []byte) (*FetchResponse, error) {
	if headers == nil {
		headers = [][2]string{}
	}
	hp, hl := str(mustJSON(map[string]any{"method": method, "url": url, "headers": headers}))
	bp, bl := bytes(body)
	var bodyH uint32
	hh := sysFetch(hp, hl, bp, bl, unsafe.Pointer(&bodyH))
	if hh < 0 {
		return nil, Error(hh)
	}
	out := &FetchResponse{}
	if err := takeJSON(hh, out); err != nil {
		sysBufDrop(bodyH)
		return nil, err
	}
	b, err := take(int64(bodyH))
	out.Body = b
	return out, err
}

// ---------------------------------------------------------------- env and secrets

// Env returns a public variable or, for a secret, a placeholder that Fetch expands only for the
// secret's allowed hosts (the raw value only for secrets marked readable). os.Getenv sees public
// variables only.
func Env(name string) (string, bool) {
	p, l := str(name)
	b, err := take(sysEnvGet(p, l))
	return string(b), err == nil
}

// SecretEqual compares data with a secret in constant time (e.g. Telegram's secret token header).
func SecretEqual(name string, data []byte) (bool, error) {
	p, l := str(name)
	dp, dl := bytes(data)
	r, err := check(sysSecretEq(p, l, dp, dl))
	return r == 1, err
}

// SecretHMACSHA256 signs data with a secret as the key (e.g. to verify Stripe webhooks).
func SecretHMACSHA256(name string, data []byte) ([]byte, error) {
	p, l := str(name)
	ap, al := str("sha256")
	dp, dl := bytes(data)
	return take(sysSecretHMAC(p, l, ap, al, dp, dl))
}
