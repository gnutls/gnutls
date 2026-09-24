/*
 * Copyright (C) 2026 Aron Rosenberg.
 *
 * Author: Aron Rosenberg
 *
 * This file is part of GnuTLS.
 *
 * GnuTLS is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * GnuTLS is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with GnuTLS.  If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * Regression test for https://gitlab.com/gnutls/gnutls/-/issues/1274.
 *
 * _dtls_wait_and_retransmit() can return GNUTLS_E_AGAIN forever in
 * GNUTLS_NONBLOCK mode even after the peer's Finished has already been
 * read and parsed, if that happened during an earlier opportunistic
 * read rather than the call that's actually waiting for it.
 *
 * Reproducing this needs a real gap between "a packet arrived" and "the
 * code checks for one": a relay thread per side does the actual socket
 * recv() and hands datagrams to the DTLS thread through a queue, with
 * many concurrent handshakes to force genuine OS-scheduler contention.
 * mini-eagain-dtls.c's single-threaded, in-memory-buffer transport
 * cannot reach this race no matter how it's tuned, hence the separate
 * file and the pthread/socket machinery below.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <gnutls/gnutls.h>
#include <gnutls/dtls.h>
#include "utils.h"
#include "cert-common.h"

static void tls_log_func(int level, const char *str)
{
	(void)level;
	(void)str;
}

/* STUCK_TIMEOUT_MS is the real signal: a handshake still not progressing
 * after this long of continuous retrying is the bug, not contention.
 * MAX_HANDSHAKE_ATTEMPTS is just a generous backstop in case a thread
 * doesn't get scheduled for a long time.
 */
#define MAX_HANDSHAKE_ATTEMPTS 3000000
#define STUCK_TIMEOUT_MS 20000
#define PAIRS_PER_ROUND 16
#define ROUNDS 20
#define QDEPTH 64
#define MAXPKT 2048

typedef struct {
	unsigned char data[MAXPKT];
	size_t len;
} qitem_t;

typedef struct {
	qitem_t items[QDEPTH];
	int head, tail, count;
	pthread_mutex_t lock;
} pktqueue_t;

static void q_init(pktqueue_t *q)
{
	memset(q, 0, sizeof(*q));
	pthread_mutex_init(&q->lock, NULL);
}

static void q_push(pktqueue_t *q, const void *data, size_t len)
{
	pthread_mutex_lock(&q->lock);
	if (q->count < QDEPTH) {
		qitem_t *it = &q->items[q->tail];
		size_t n = len < MAXPKT ? len : MAXPKT;
		memcpy(it->data, data, n);
		it->len = n;
		q->tail = (q->tail + 1) % QDEPTH;
		q->count++;
	}
	/* else: queue full, drop -- not expected at this depth/rate */
	pthread_mutex_unlock(&q->lock);
}

/* Returns -1 if empty, else length popped. */
static int q_pop(pktqueue_t *q, void *data, size_t maxlen)
{
	int ret = -1;
	pthread_mutex_lock(&q->lock);
	if (q->count > 0) {
		qitem_t *it = &q->items[q->head];
		size_t n = it->len < maxlen ? it->len : maxlen;
		memcpy(data, it->data, n);
		q->head = (q->head + 1) % QDEPTH;
		q->count--;
		ret = (int)n;
	}
	pthread_mutex_unlock(&q->lock);
	return ret;
}

static bool q_is_nonempty(pktqueue_t *q)
{
	int c;
	pthread_mutex_lock(&q->lock);
	c = q->count;
	pthread_mutex_unlock(&q->lock);
	return c > 0;
}

struct side_ctx {
	int fd;
	gnutls_session_t session;
	pktqueue_t inbox;
	volatile int relay_running;
	pthread_t relay_thread;
	int result; /* GNUTLS_E_AGAIN until set; only read after pthread_join() */
};

/* Models a production event-driven DTLS user: a dedicated thread does the
 * actual socket recv() and hands each datagram to the DTLS-processing
 * thread via a queue. GnuTLS's pull()/pull_timeout() callbacks only ever
 * see the queue, never the socket.
 */
static void *relay_thread_fn(void *arg)
{
	struct side_ctx *s = arg;
	unsigned char buf[MAXPKT];

	while (s->relay_running) {
		ssize_t n = recv(s->fd, buf, sizeof(buf), 0);
		if (n > 0) {
			q_push(&s->inbox, buf, (size_t)n);
		} else if (n < 0) {
#if EAGAIN != EWOULDBLOCK
			if (errno == EAGAIN || errno == EWOULDBLOCK ||
			    errno == EINTR)
#else
			if (errno == EAGAIN || errno == EINTR)
#endif
				continue;
			break;
		}
	}
	return NULL;
}

static ssize_t my_push(gnutls_transport_ptr_t ptr, const void *data, size_t len)
{
	struct side_ctx *s = ptr;
	ssize_t n = send(s->fd, data, len, 0);
	if (n < 0)
		gnutls_transport_set_errno(s->session, errno);
	return n;
}

static ssize_t my_pull(gnutls_transport_ptr_t ptr, void *data, size_t len)
{
	struct side_ctx *s = ptr;
	int n = q_pop(&s->inbox, data, len);
	if (n < 0) {
		gnutls_transport_set_errno(s->session, EAGAIN);
		return -1;
	}
	return n;
}

static int my_pull_timeout(gnutls_transport_ptr_t ptr, unsigned int ms)
{
	struct side_ctx *s = ptr;
	(void)ms;
	return q_is_nonempty(&s->inbox) ? 1 : 0;
}

static void *handshake_thread(void *arg)
{
	struct side_ctx *s = arg;
	int ret = GNUTLS_E_AGAIN;
	int attempts;
	struct timeval start, now;
	long elapsed_ms;

	gettimeofday(&start, NULL);

	for (attempts = 0; attempts < MAX_HANDSHAKE_ATTEMPTS; attempts++) {
		ret = gnutls_handshake(s->session);
		if (ret == GNUTLS_E_INTERRUPTED)
			continue;
		if (ret == 0 || gnutls_error_is_fatal(ret))
			break;
		/* Tight spin, no sleep/yield: maximize genuine OS-scheduler
		 * contention across the many concurrently-running pairs,
		 * rather than politely cooperating with the other thread.
		 */
		if ((attempts & 0xFFF) == 0) {
			gettimeofday(&now, NULL);
			elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 +
				     (now.tv_usec - start.tv_usec) / 1000;
			if (elapsed_ms > STUCK_TIMEOUT_MS)
				break;
		}
	}

	s->result =
		(attempts >= MAX_HANDSHAKE_ATTEMPTS || ret == GNUTLS_E_AGAIN) ?
			GNUTLS_E_AGAIN :
			ret;
	return NULL;
}

static int make_connected_udp_pair(int *a, int *b)
{
	struct sockaddr_in addr_a = { 0 }, addr_b = { 0 };
	socklen_t len;
	struct timeval tv;

	*a = socket(AF_INET, SOCK_DGRAM, 0);
	*b = socket(AF_INET, SOCK_DGRAM, 0);
	if (*a < 0 || *b < 0)
		return -1;

	/* Relay threads block in recv(); give them a short timeout so they
	 * can notice relay_running go to 0 during shutdown. */
	tv.tv_sec = 0;
	tv.tv_usec = 20000; /* 20ms */
	setsockopt(*a, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(*b, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

	addr_a.sin_family = AF_INET;
	addr_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr_a.sin_port = 0;
	if (bind(*a, (struct sockaddr *)&addr_a, sizeof(addr_a)) < 0)
		return -1;

	addr_b.sin_family = AF_INET;
	addr_b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	addr_b.sin_port = 0;
	if (bind(*b, (struct sockaddr *)&addr_b, sizeof(addr_b)) < 0)
		return -1;

	len = sizeof(addr_a);
	if (getsockname(*a, (struct sockaddr *)&addr_a, &len) < 0)
		return -1;
	len = sizeof(addr_b);
	if (getsockname(*b, (struct sockaddr *)&addr_b, &len) < 0)
		return -1;

	if (connect(*a, (struct sockaddr *)&addr_b, sizeof(addr_b)) < 0)
		return -1;
	if (connect(*b, (struct sockaddr *)&addr_a, sizeof(addr_a)) < 0)
		return -1;

	return 0;
}

struct pair {
	struct side_ctx c, s;
	pthread_t cthread, sthread;
};

void doit(void)
{
	gnutls_certificate_credentials_t x509_cred_client, x509_cred_server;
	int round, i;
	int total_stuck = 0;

	global_init();
	gnutls_global_set_log_function(tls_log_func);
	if (debug)
		gnutls_global_set_log_level(4);

	gnutls_certificate_allocate_credentials(&x509_cred_client);
	gnutls_certificate_allocate_credentials(&x509_cred_server);
	if (gnutls_certificate_set_x509_key_mem(x509_cred_server, &server_cert,
						&server_key,
						GNUTLS_X509_FMT_PEM) < 0)
		fail("failed to load test server certificate\n");

	for (round = 0; round < ROUNDS; round++) {
		struct pair pairs[PAIRS_PER_ROUND];

		for (i = 0; i < PAIRS_PER_ROUND; i++) {
			struct pair *p = &pairs[i];

			memset(&p->c, 0, sizeof(p->c));
			memset(&p->s, 0, sizeof(p->s));

			if (make_connected_udp_pair(&p->c.fd, &p->s.fd) < 0)
				fail("failed to create loopback UDP socket pair: %s\n",
				     strerror(errno));

			q_init(&p->c.inbox);
			q_init(&p->s.inbox);

			gnutls_init(&p->c.session, GNUTLS_CLIENT |
							   GNUTLS_DATAGRAM |
							   GNUTLS_NONBLOCK);
			gnutls_priority_set_direct(p->c.session, "NORMAL",
						   NULL);
			gnutls_credentials_set(p->c.session,
					       GNUTLS_CRD_CERTIFICATE,
					       x509_cred_client);
			gnutls_dtls_set_mtu(p->c.session, 1400);
			gnutls_transport_set_ptr(p->c.session, &p->c);
			gnutls_transport_set_push_function(p->c.session,
							   my_push);
			gnutls_transport_set_pull_function(p->c.session,
							   my_pull);
			gnutls_transport_set_pull_timeout_function(
				p->c.session, my_pull_timeout);

			gnutls_init(&p->s.session, GNUTLS_SERVER |
							   GNUTLS_DATAGRAM |
							   GNUTLS_NONBLOCK);
			gnutls_priority_set_direct(p->s.session, "NORMAL",
						   NULL);
			gnutls_certificate_server_set_request(
				p->s.session, GNUTLS_CERT_REQUEST);
			gnutls_credentials_set(p->s.session,
					       GNUTLS_CRD_CERTIFICATE,
					       x509_cred_server);
			gnutls_dtls_set_mtu(p->s.session, 1400);
			gnutls_transport_set_ptr(p->s.session, &p->s);
			gnutls_transport_set_push_function(p->s.session,
							   my_push);
			gnutls_transport_set_pull_function(p->s.session,
							   my_pull);
			gnutls_transport_set_pull_timeout_function(
				p->s.session, my_pull_timeout);

			p->c.result = GNUTLS_E_AGAIN;
			p->s.result = GNUTLS_E_AGAIN;
			p->c.relay_running = 1;
			p->s.relay_running = 1;

			pthread_create(&p->c.relay_thread, NULL,
				       relay_thread_fn, &p->c);
			pthread_create(&p->s.relay_thread, NULL,
				       relay_thread_fn, &p->s);
		}

		for (i = 0; i < PAIRS_PER_ROUND; i++) {
			struct pair *p = &pairs[i];
			if (pthread_create(&p->cthread, NULL, handshake_thread,
					   &p->c) != 0)
				fail("pthread_create (client) failed\n");
			if (pthread_create(&p->sthread, NULL, handshake_thread,
					   &p->s) != 0)
				fail("pthread_create (server) failed\n");
		}

		for (i = 0; i < PAIRS_PER_ROUND; i++) {
			struct pair *p = &pairs[i];
			pthread_join(p->cthread, NULL);
			pthread_join(p->sthread, NULL);

			p->c.relay_running = 0;
			p->s.relay_running = 0;
			pthread_join(p->c.relay_thread, NULL);
			pthread_join(p->s.relay_thread, NULL);

			close(p->c.fd);
			close(p->s.fd);

			if (p->c.result == GNUTLS_E_AGAIN ||
			    p->s.result == GNUTLS_E_AGAIN) {
				fprintf(stderr,
					"round %d pair %d: gnutls/gnutls#1274 reproduced -- "
					"client result=%d (%s), server result=%d (%s)\n",
					round, i, p->c.result,
					gnutls_strerror(p->c.result),
					p->s.result,
					gnutls_strerror(p->s.result));
				total_stuck++;
			} else if (p->c.result < 0) {
				fail("client handshake failed: %s\n",
				     gnutls_strerror(p->c.result));
			} else if (p->s.result < 0) {
				fail("server handshake failed: %s\n",
				     gnutls_strerror(p->s.result));
			}

			gnutls_deinit(p->c.session);
			gnutls_deinit(p->s.session);
		}
	}

	gnutls_certificate_free_credentials(x509_cred_client);
	gnutls_certificate_free_credentials(x509_cred_server);

	if (total_stuck > 0)
		fail("gnutls/gnutls#1274 reproduced: %d/%d handshakes stuck permanently\n",
		     total_stuck, PAIRS_PER_ROUND * ROUNDS);

	if (debug)
		success("%d handshakes completed without reproducing gnutls/gnutls#1274\n",
			PAIRS_PER_ROUND * ROUNDS);

	global_deinit();
}
