/*
 * Copyright (C) 2026 Free Software Foundation, Inc.
 *
 * This file is part of GnuTLS.
 *
 * The GnuTLS is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 *
 */

/*
 * Fuzz target: the DTLS datagram transport layer (lib/dtls.c record
 * reassembly, MTU handling, cookie exchange; DTLS branches of lib/record.c).
 *
 * Threat model: DTLS clients and servers accept arbitrary datagrams off the
 * wire; the datagram reassembly and HelloVerifyRequest cookie logic runs on
 * fully attacker-controlled bytes.  dtls.c had near-zero coverage in
 * production because every existing handshake harness uses a stream
 * transport.
 *
 * Shape: stateful datagram harness.  Both peers are driven in-process over a
 * datagram-framed buffer transport (one datagram per pull, u16 length
 * prefix).  The fuzz input supplies attacker datagrams pre-injected into the
 * server's queue, the MTU values for both peers, and the cookie key.  The
 * harness runs (1) a plain bounded DTLS handshake pair over the garbage-
 * seeded queues and (2) the full stateless-cookie dance (cookie_verify fail
 * -> cookie_send HelloVerifyRequest -> client reflight -> verify pass ->
 * prestate_set on a fresh server session), all loops bounded.
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <gnutls/dtls.h>
#include <gnutls/gnutls.h>

#include "fuzzer.h"

#define PRIO_DTLS_ANON \
	"NORMAL:-VERS-ALL:+VERS-DTLS1.2:-KX-ALL:+ANON-ECDH:+ANON-DH"
#define MAX_QUEUE 8
#define MAX_DGRAM 4096
#define MAX_LOOP 200

struct dgram_st {
	uint16_t len;
	uint8_t data[MAX_DGRAM];
};

struct queue_st {
	struct dgram_st q[MAX_QUEUE];
	unsigned head, tail; /* FIFO ring */
	uint8_t last[MAX_DGRAM];
	uint16_t last_len;
};

static struct queue_st c2s, s2c;

static void queue_reset(struct queue_st *q)
{
	q->head = q->tail = 0;
	q->last_len = 0;
}

static void queue_put(struct queue_st *q, const uint8_t *d, size_t l)
{
	struct dgram_st *e;

	if (l > MAX_DGRAM)
		l = MAX_DGRAM;
	if (l == 0)
		l = 1;
	if (q->tail - q->head >= MAX_QUEUE)
		return; /* drop when full */
	e = &q->q[q->tail % MAX_QUEUE];
	e->len = (uint16_t)l;
	memcpy(e->data, d, l);
	q->tail++;
}

static ssize_t queue_get(struct queue_st *q, void *d, size_t l)
{
	struct dgram_st *e;
	size_t n;

	if (q->head == q->tail)
		return 0; /* would block */
	e = &q->q[q->head % MAX_QUEUE];
	n = l < e->len ? l : e->len;
	memcpy(d, e->data, n);
	memcpy(q->last, e->data, e->len);
	q->last_len = e->len;
	if (n >= e->len) {
		q->head++;
	} else {
		/* partial read: keep remainder as the (new) head datagram */
		memmove(e->data, e->data + n, e->len - n);
		e->len = (uint16_t)(e->len - n);
	}
	return (ssize_t)n;
}

static ssize_t client_push(gnutls_transport_ptr_t tr, const void *d, size_t l)
{
	queue_put(&c2s, d, l);
	return l;
}

static ssize_t client_pull(gnutls_transport_ptr_t tr, void *d, size_t l)
{
	return queue_get(&s2c, d, l);
}

static ssize_t server_push(gnutls_transport_ptr_t tr, const void *d, size_t l)
{
	queue_put(&s2c, d, l);
	return l;
}

static ssize_t server_pull(gnutls_transport_ptr_t tr, void *d, size_t l)
{
	return queue_get(&c2s, d, l);
}

static int pull_timeout_c(gnutls_transport_ptr_t tr, unsigned int ms)
{
	return s2c.head != s2c.tail;
}

static int pull_timeout_s(gnutls_transport_ptr_t tr, unsigned int ms)
{
	return c2s.head != c2s.tail;
}

static int handshake_pair(gnutls_session_t c, gnutls_session_t s)
{
	int retc, rets, i;

	for (i = 0; i < MAX_LOOP; i++) {
		retc = gnutls_handshake(c);
		rets = gnutls_handshake(s);
		if (retc == 0 && rets == 0)
			return 0;
		if (retc < 0 && retc != GNUTLS_E_AGAIN &&
		    retc != GNUTLS_E_INTERRUPTED)
			return retc;
		if (rets < 0 && rets != GNUTLS_E_AGAIN &&
		    rets != GNUTLS_E_INTERRUPTED)
			return rets;
	}
	return -1;
}

static unsigned mtu_from_ctl(uint8_t b)
{
	return 400 + (unsigned)b * 40; /* 400..10560 */
}

static void cookie_dance(const gnutls_datum_t *cookie_key,
			 gnutls_anon_client_credentials_t ccred,
			 gnutls_anon_server_credentials_t scred, unsigned mtu_c,
			 unsigned mtu_s);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	gnutls_anon_client_credentials_t ccred;
	gnutls_anon_server_credentials_t scred;
	gnutls_datum_t cookie_key;
	uint8_t keybuf[GNUTLS_COOKIE_KEY_SIZE];
	gnutls_dtls_prestate_st prestate;
	gnutls_session_t client = NULL, server = NULL, server2 = NULL;
	unsigned mtu_c, mtu_s;
	const uint8_t *payload;
	size_t psize, i;
	uint8_t selector;
	int ret;

	if (size < 8)
		return 0;
	selector = data[0];
	payload = data + 1;
	psize = size - 1;

	mtu_c = mtu_from_ctl(data[1]);
	mtu_s = mtu_from_ctl(data[2]);
	for (i = 0; i < sizeof(keybuf); i++)
		keybuf[i] = data[3 + (i % 4)];
	cookie_key.data = keybuf;
	cookie_key.size = sizeof(keybuf);

	assert(gnutls_anon_allocate_client_credentials(&ccred) >= 0);
	assert(gnutls_anon_allocate_server_credentials(&scred) >= 0);

	ret = gnutls_init(&client, GNUTLS_CLIENT | GNUTLS_DATAGRAM);
	if (ret >= 0)
		ret = gnutls_init(&server, GNUTLS_SERVER | GNUTLS_DATAGRAM);
	if (ret < 0)
		goto out;

	gnutls_dtls_set_mtu(client, mtu_c);
	gnutls_dtls_set_mtu(server, mtu_s);
	gnutls_dtls_set_data_mtu(client, mtu_c);
	gnutls_dtls_set_data_mtu(server, mtu_s);
	gnutls_dtls_get_mtu(client);
	gnutls_dtls_get_data_mtu(server);
	gnutls_dtls_set_timeouts(client, 0, 0);
	gnutls_dtls_set_timeouts(server, 0, 0);
	gnutls_dtls_get_timeout(server);
	gnutls_record_get_discarded(server);

	assert(gnutls_priority_set_direct(client, PRIO_DTLS_ANON, NULL) >= 0);
	assert(gnutls_priority_set_direct(server, PRIO_DTLS_ANON, NULL) >= 0);
	gnutls_credentials_set(client, GNUTLS_CRD_ANON, ccred);
	gnutls_credentials_set(server, GNUTLS_CRD_ANON, scred);

	gnutls_transport_set_push_function(client, client_push);
	gnutls_transport_set_pull_function(client, client_pull);
	gnutls_transport_set_pull_timeout_function(client, pull_timeout_c);
	gnutls_transport_set_push_function(server, server_push);
	gnutls_transport_set_pull_function(server, server_pull);
	gnutls_transport_set_pull_timeout_function(server, pull_timeout_s);

	/* seed the server queue with attacker datagrams (1..40 bytes each) */
	queue_reset(&c2s);
	queue_reset(&s2c);
	for (i = 0; i + 2 < psize;) {
		size_t n = 1 + (data[i + 1] & 0x3f);

		if (i + n > psize)
			n = psize - i;
		queue_put(&c2s, data + i, n);
		i += n;
	}

	/* Part 1: plain bounded DTLS handshake over garbage-seeded queues */
	handshake_pair(client, server);

	/* Part 2: the stateless cookie dance */
	if (selector >= 0x80)
		cookie_dance(&cookie_key, ccred, scred, mtu_c, mtu_s);

out:
	if (client != NULL)
		gnutls_deinit(client);
	if (server != NULL)
		gnutls_deinit(server);
	if (server2 != NULL)
		gnutls_deinit(server2);
	gnutls_anon_free_client_credentials(ccred);
	gnutls_anon_free_server_credentials(scred);
	return 0;
}

/* the stateless HelloVerifyRequest dance, as a DTLS server does it:
 * peek the first flight, verify (fail), send HVR, client reflies, verify
 * (pass), prestate_set on a fresh server session, handshake */
static void cookie_dance(const gnutls_datum_t *cookie_key,
			 gnutls_anon_client_credentials_t ccred,
			 gnutls_anon_server_credentials_t scred, unsigned mtu_c,
			 unsigned mtu_s)
{
	gnutls_dtls_prestate_st prestate;
	gnutls_session_t c2 = NULL, s2 = NULL;
	uint8_t msgbuf[MAX_DGRAM];
	size_t i;

	queue_reset(&c2s);
	queue_reset(&s2c);
	memset(&prestate, 0, sizeof(prestate));

	if (gnutls_init(&c2, GNUTLS_CLIENT | GNUTLS_DATAGRAM) < 0)
		return;
	gnutls_dtls_set_mtu(c2, mtu_c);
	gnutls_dtls_set_timeouts(c2, 0, 0);
	if (gnutls_priority_set_direct(c2, PRIO_DTLS_ANON, NULL) < 0)
		goto out;
	gnutls_credentials_set(c2, GNUTLS_CRD_ANON, ccred);
	gnutls_transport_set_push_function(c2, client_push);
	gnutls_transport_set_pull_function(c2, client_pull);
	gnutls_transport_set_pull_timeout_function(c2, pull_timeout_c);

	/* flush the client's first flight into c2s */
	for (i = 0; i < 40 && c2s.head == c2s.tail; i++)
		gnutls_handshake(c2);
	if (c2s.last_len == 0)
		goto out;
	memcpy(msgbuf, c2s.last, c2s.last_len);

	/* first verify: no cookie yet -> must fail */
	if (gnutls_dtls_cookie_verify(cookie_key, &c2s, sizeof(c2s), msgbuf,
				      c2s.last_len, &prestate) < 0) {
		/* HelloVerifyRequest goes to the client */
		gnutls_dtls_cookie_send(cookie_key, &c2s, sizeof(c2s),
					&prestate, NULL, server_push);

		/* client processes the HVR and reflies with the cookie */
		for (i = 0; i < 40; i++) {
			int r = gnutls_handshake(c2);

			if (r == 0 || (r < 0 && r != GNUTLS_E_AGAIN &&
				       r != GNUTLS_E_INTERRUPTED))
				break;
		}

		/* second verify: cookie present -> must pass */
		if (c2s.last_len > 0 &&
		    gnutls_dtls_cookie_verify(cookie_key, &c2s, sizeof(c2s),
					      c2s.last, c2s.last_len,
					      &prestate) >= 0) {
			/* fresh stateless server session continues */
			if (gnutls_init(&s2, GNUTLS_SERVER | GNUTLS_DATAGRAM) <
			    0)
				goto out;
			gnutls_dtls_set_mtu(s2, mtu_s);
			gnutls_dtls_set_timeouts(s2, 0, 0);
			if (gnutls_priority_set_direct(s2, PRIO_DTLS_ANON,
						       NULL) < 0)
				goto out;
			gnutls_credentials_set(s2, GNUTLS_CRD_ANON, scred);
			gnutls_dtls_prestate_set(s2, &prestate);
			gnutls_transport_set_push_function(s2, server_push);
			gnutls_transport_set_pull_function(s2, server_pull);
			gnutls_transport_set_pull_timeout_function(
				s2, pull_timeout_s);
			handshake_pair(c2, s2);
		}
	}

out:
	if (c2 != NULL)
		gnutls_deinit(c2);
	if (s2 != NULL)
		gnutls_deinit(s2);
}
