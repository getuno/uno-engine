/*
 * Spark S0: HTTP on port 8080 -> WASM runtime PD -> HTTP response.
 * The network client PD (lwIP) never runs tenant code: it copies the raw request into a
 * buffer shared only with the runtime PD and makes a protected procedure call.
 * Based on the sDDF echo server example (Copyright 2024, UNSW, BSD-2-Clause).
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <string.h>
#include <os/sddf.h>
#include <sddf/util/util.h>
#include <sddf/util/printf.h>
#include "lwip/ip.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"

#define HTTP_PORT 8080
#define SPARK_CH 50          /* fixed channel id to the runtime PD (see meta.py) */
#define REQ_CAP 8192

/* Shared buffer with the runtime PD; set by the Microkit tool only in the PD that has it. */
uintptr_t spark_io_vaddr = 0;
uint64_t spark_io_size = 0;

struct http_state {
    bool in_use;
    size_t len;
    char req[REQ_CAP];
};
static struct http_state pool[4];

static bool request_complete(struct http_state *s)
{
    for (size_t i = 3; i < s->len; i++) {
        if (s->req[i - 3] == '\r' && s->req[i - 2] == '\n' && s->req[i - 1] == '\r' && s->req[i] == '\n') {
            return true;
        }
    }
    return s->len == REQ_CAP;
}

static err_t http_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    if (tcp_sndbuf(pcb) == TCP_SND_BUF) { /* everything acked */
        tcp_arg(pcb, NULL);
        tcp_close(pcb);
    }
    return ERR_OK;
}

static void respond(struct tcp_pcb *pcb, struct http_state *s)
{
    size_t out_len = 0;
    const char *out = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if (spark_io_vaddr) {
        memcpy((void *)spark_io_vaddr, s->req, s->len);
        microkit_msginfo r = microkit_ppcall(SPARK_CH, microkit_msginfo_new(s->len, 0));
        out_len = microkit_msginfo_get_label(r);
        if (out_len > 0 && out_len <= spark_io_size) {
            out = (const char *)spark_io_vaddr;
        } else {
            out_len = 0;
            out = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        }
    }
    if (out_len == 0) {
        out_len = strlen(out);
    }
    tcp_sent(pcb, http_sent);
    err_t e = tcp_write(pcb, out, out_len, TCP_WRITE_FLAG_COPY);
    if (e != ERR_OK) {
        sddf_printf("http: tcp_write failed %d\n", e);
    }
    tcp_output(pcb);
}

static err_t http_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    struct http_state *s = arg;
    if (p == NULL) { /* peer closed */
        if (s) { s->in_use = false; }
        tcp_arg(pcb, NULL);
        tcp_close(pcb);
        return ERR_OK;
    }
    size_t room = REQ_CAP - s->len;
    size_t n = p->tot_len < room ? p->tot_len : room;
    pbuf_copy_partial(p, s->req + s->len, n, 0);
    s->len += n;
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    if (request_complete(s)) {
        respond(pcb, s);
        s->in_use = false;
    }
    return ERR_OK;
}

static err_t http_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    struct http_state *s = NULL;
    for (int i = 0; i < 4; i++) {
        if (!pool[i].in_use) { s = &pool[i]; break; }
    }
    if (!s) { tcp_abort(pcb); return ERR_ABRT; }
    s->in_use = true;
    s->len = 0;
    tcp_arg(pcb, s);
    tcp_recv(pcb, http_recv);
    return ERR_OK;
}

int setup_http_wasm_socket(void)
{
    if (!spark_io_vaddr) {
        return 0; /* this client has no runtime attached */
    }
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    if (pcb == NULL) { return -1; }
    if (tcp_bind(pcb, IP_ANY_TYPE, HTTP_PORT) != ERR_OK) { return -1; }
    pcb = tcp_listen_with_backlog(pcb, 4);
    tcp_accept(pcb, http_accept);
    sddf_printf("%s: HTTP->WASM listening on port %d\n", sddf_get_pd_name(), HTTP_PORT);
    return 0;
}
