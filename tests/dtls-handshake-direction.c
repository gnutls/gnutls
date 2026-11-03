/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of GnuTLS.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <errno.h>
#include <time.h>
#include <gnutls/gnutls.h>
#include <gnutls/dtls.h>
#include "utils.h"
#include "eagain-common.h"
#include "cert-common.h"

/* Use the existing private clock hook to exercise retransmission and expiry
 * without sleeping or depending on the load of the test host. */
void _gnutls_global_set_gettime_function(void (*func)(struct timespec *));
static struct timespec now;

struct transport_st {
	gnutls_session_t session;
	int push_error;
	unsigned int sent;
	gnutls_push_func peer_push;
	gnutls_pull_func peer_pull;
	gnutls_pull_timeout_func peer_timeout;
	unsigned int finished;
};

/* Keep the handshake clock frozen until the test explicitly advances it. */
static void gettime_func(struct timespec *ts)
{
	*ts = now;
}

/* Emulate a datagram transport with a silent or connected peer. A send error
 * persists until the test clears it, so a retry cannot hide a blocked write. */
static ssize_t push_func(gnutls_transport_ptr_t ptr, const void *data,
			 size_t len)
{
	struct transport_st *transport = ptr;
	ssize_t ret;

	if (transport->push_error != 0) {
		gnutls_transport_set_errno(transport->session,
					   transport->push_error);
		return -1;
	}

	/* The silent-peer cases discard outgoing data; connected cases use the
	 * existing in-memory test transport and count only successful sends. */
	if (transport->peer_push != NULL) {
		ret = transport->peer_push(transport->session, data, len);
		if (ret < 0)
			return ret;
		assert((size_t)ret == len);
	}
	transport->sent++;
	return len;
}

/* Read from the connected test peer, or emulate an empty receive queue. */
static ssize_t pull_func(gnutls_transport_ptr_t ptr, void *data, size_t len)
{
	struct transport_st *transport = ptr;

	if (transport->peer_pull != NULL)
		return transport->peer_pull(transport->session, data, len);

	/* A silent peer never provides an incoming datagram. */
	gnutls_transport_set_errno(transport->session, EAGAIN);
	return -1;
}

/* Report receive readiness without waiting for real time to pass. */
static int pull_timeout_func(gnutls_transport_ptr_t ptr, unsigned int timeout)
{
	struct transport_st *transport = ptr;

	if (transport->peer_timeout != NULL)
		return transport->peer_timeout(transport->session, timeout);

	/* A silent peer has no data, even when the timer expires. */
	return 0;
}

/* Check the return code together with the direction exposed to event loops. */
static void check_handshake(gnutls_session_t session, int expected,
			    int direction, const char *stage)
{
	int ret = gnutls_handshake(session);

	if (ret != expected)
		fail("%s: got %s, expected %s\n", stage, gnutls_strerror(ret),
		     gnutls_strerror(expected));
	if (gnutls_record_get_direction(session) != direction)
		fail("%s: got direction %d, expected %d\n", stage,
		     gnutls_record_get_direction(session), direction);
}

/* Exercise both an immediately writable transport and recoverable send
 * errors. The transport state outlives the session that holds its pointer. */
static void run(int push_error)
{
	gnutls_certificate_credentials_t cred;
	struct transport_st transport = { .session = NULL };
	gnutls_session_t session;
	unsigned int sent;
	int expected = push_error == EINTR ? GNUTLS_E_INTERRUPTED :
					     GNUTLS_E_AGAIN;

	/* A client needs no certificate to send its initial DTLS 1.2 flight. */
	now.tv_sec = 100;
	now.tv_nsec = 0;
	assert(gnutls_certificate_allocate_credentials(&cred) >= 0);
	assert(gnutls_init(&session, GNUTLS_CLIENT | GNUTLS_DATAGRAM |
					     GNUTLS_NONBLOCK) >= 0);
	assert(gnutls_priority_set_direct(
		       session, "NORMAL:-VERS-ALL:+VERS-DTLS1.2", NULL) >= 0);
	assert(gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, cred) >=
	       0);
	gnutls_dtls_set_timeouts(session, 1000, 4000);
	transport.session = session;
	transport.push_error = push_error;
	gnutls_transport_set_ptr(session, &transport);
	gnutls_transport_set_push_function(session, push_func);
	gnutls_transport_set_pull_function(session, pull_func);
	gnutls_transport_set_pull_timeout_function(session, pull_timeout_func);

	/* A failed initial send must still ask the caller to wait for writing. */
	if (push_error != 0) {
		check_handshake(session, expected, 1, "blocked initial send");
		if (transport.sent != 0)
			fail("a blocked initial send transmitted a datagram\n");
		transport.push_error = 0;
	}

	/* Once the flight is sent, EAGAIN means waiting for the peer, including
	 * repeated calls made before the retransmission deadline. */
	check_handshake(session, GNUTLS_E_AGAIN, 0,
			"waiting for first response");
	if (transport.sent == 0)
		fail("the initial flight was not sent\n");
	sent = transport.sent;
	check_handshake(session, GNUTLS_E_AGAIN, 0,
			"waiting before retransmission");
	if (transport.sent != sent)
		fail("the flight was retransmitted before its deadline\n");

	/* Retransmission may itself block. After that write succeeds, restore
	 * read readiness rather than retaining the direction of the flush. */
	now.tv_sec++;
	transport.push_error = push_error;
	if (push_error != 0) {
		check_handshake(session, expected, 1, "blocked retransmission");
		if (transport.sent != sent)
			fail("a blocked retransmission sent a datagram\n");
		transport.push_error = 0;
	}
	check_handshake(session, GNUTLS_E_AGAIN, 0,
			"waiting after retransmission");
	if (transport.sent <= sent)
		fail("the flight was not retransmitted\n");

	/* Waiting for read readiness must not remove the handshake deadline. */
	now.tv_sec += 4;
	if (gnutls_handshake(session) != GNUTLS_E_TIMEDOUT)
		fail("the silent peer did not cause a handshake timeout\n");

	/* Destroy the session before releasing its borrowed credentials. */
	gnutls_deinit(session);
	gnutls_certificate_free_credentials(cred);
}

/* Mark the client's outgoing Finished without altering the handshake. The
 * test can then stop the server before it consumes the client's last flight. */
static int finished_hook(gnutls_session_t session, unsigned int htype,
			 unsigned when, unsigned int incoming,
			 const gnutls_datum_t *msg)
{
	struct transport_st *transport = gnutls_transport_get_ptr(session);

	if (!incoming)
		transport->finished = 1;
	return 0;
}

/* Exercise the separate final-flight retransmission path, then let the peer
 * reply and verify that both the handshake and application data still work. */
static void run_final_flight(int push_error)
{
	gnutls_certificate_credentials_t cred;
	gnutls_session_t client, server;
	struct transport_st ct = { .session = NULL,
				   .peer_push = client_push,
				   .peer_pull = client_pull,
				   .peer_timeout = client_pull_timeout_func };
	struct transport_st st = { .session = NULL,
				   .peer_push = server_push,
				   .peer_pull = server_pull,
				   .peer_timeout = server_pull_timeout_func };
	int cr = GNUTLS_E_AGAIN, sr = GNUTLS_E_AGAIN;
	int expected = push_error == EINTR ? GNUTLS_E_INTERRUPTED :
					     GNUTLS_E_AGAIN;
	unsigned int sent, i;
	char byte;

	/* Neither endpoint verifies certificate validity dates; the bundled key
	 * authenticates this isolated pair, which borrows shared credentials. */
	reset_buffers();
	now.tv_sec = 100;
	now.tv_nsec = 0;
	assert(gnutls_certificate_allocate_credentials(&cred) >= 0);
	assert(gnutls_certificate_set_x509_key_mem(cred, &server_cert,
						   &server_key,
						   GNUTLS_X509_FMT_PEM) >= 0);
	assert(gnutls_init(&client, GNUTLS_CLIENT | GNUTLS_DATAGRAM |
					    GNUTLS_NONBLOCK) >= 0);
	assert(gnutls_init(&server, GNUTLS_SERVER | GNUTLS_DATAGRAM |
					    GNUTLS_NONBLOCK) >= 0);
	assert(gnutls_priority_set_direct(
		       client, "NORMAL:-VERS-ALL:+VERS-DTLS1.2", NULL) >= 0);
	assert(gnutls_priority_set_direct(
		       server, "NORMAL:-VERS-ALL:+VERS-DTLS1.2", NULL) >= 0);
	assert(gnutls_credentials_set(client, GNUTLS_CRD_CERTIFICATE, cred) >=
	       0);
	assert(gnutls_credentials_set(server, GNUTLS_CRD_CERTIFICATE, cred) >=
	       0);
	gnutls_dtls_set_timeouts(client, 1000, 4000);
	gnutls_dtls_set_timeouts(server, 1000, 4000);
	ct.session = client;
	st.session = server;
	gnutls_transport_set_ptr(client, &ct);
	gnutls_transport_set_ptr(server, &st);
	gnutls_transport_set_push_function(client, push_func);
	gnutls_transport_set_push_function(server, push_func);
	gnutls_transport_set_pull_function(client, pull_func);
	gnutls_transport_set_pull_function(server, pull_func);
	gnutls_transport_set_pull_timeout_function(client, pull_timeout_func);
	gnutls_transport_set_pull_timeout_function(server, pull_timeout_func);
	gnutls_handshake_set_hook_function(client, GNUTLS_HANDSHAKE_FINISHED,
					   GNUTLS_HOOK_POST, finished_hook);

	/* Bound the driver so a broken state transition fails instead of
	 * hanging CI, and stop before the server sees the client's Finished. */
	for (i = 0; i < 100 && !ct.finished; i++) {
		cr = gnutls_handshake(client);
		if (cr != GNUTLS_E_AGAIN && cr != GNUTLS_E_INTERRUPTED)
			fail("client before Finished: %s\n",
			     gnutls_strerror(cr));
		if (ct.finished)
			break;
		sr = gnutls_handshake(server);
		if (sr != GNUTLS_E_AGAIN && sr != GNUTLS_E_INTERRUPTED)
			fail("server before Finished: %s\n",
			     gnutls_strerror(sr));
	}
	if (!ct.finished)
		fail("client did not send Finished\n");

	/* Drop the original final flight, requiring a successful retransmission
	 * before the server can complete. No reply is waiting at the client. */
	assert(to_client_len == 0);
	assert(to_server_len > 0);
	to_server_len = 0;
	sent = ct.sent;
	check_handshake(client, GNUTLS_E_AGAIN, 0,
			"waiting for final response");
	assert(ct.sent == sent);
	now.tv_sec++;
	ct.push_error = push_error;
	if (push_error != 0) {
		check_handshake(client, expected, 1,
				"blocked final-flight retransmission");
		assert(ct.sent == sent);
		ct.push_error = 0;
	}
	check_handshake(client, GNUTLS_E_AGAIN, 0,
			"waiting after final-flight retransmission");
	assert(ct.sent > sent);

	/* A received response must allow the retransmitted flight to complete
	 * normally, without leaving either endpoint stuck in a retry state. */
	for (i = 0; i < 100 && (cr != 0 || sr != 0); i++) {
		if (sr != 0)
			sr = gnutls_handshake(server);
		if (cr != 0)
			cr = gnutls_handshake(client);
		if ((sr != 0 && sr != GNUTLS_E_AGAIN &&
		     sr != GNUTLS_E_INTERRUPTED) ||
		    (cr != 0 && cr != GNUTLS_E_AGAIN &&
		     cr != GNUTLS_E_INTERRUPTED))
			fail("handshake completion: client=%s server=%s\n",
			     gnutls_strerror(cr), gnutls_strerror(sr));
	}
	if (cr != 0 || sr != 0)
		fail("handshake did not complete after final-flight retransmission\n");
	assert(gnutls_record_send(client, "x", 1) == 1);
	assert(gnutls_record_recv(server, &byte, 1) == 1);
	assert(byte == 'x');

	/* Sessions borrow the transport and credential state until deinit. */
	gnutls_deinit(client);
	gnutls_deinit(server);
	gnutls_certificate_free_credentials(cred);
	reset_buffers();
}

/* Cover normal sends and recoverable errors for both handshake wait paths. */
void doit(void)
{
	global_init();
	_gnutls_global_set_gettime_function(gettime_func);
	run(0);
	run(EAGAIN);
	run(EINTR);
	run_final_flight(0);
	run_final_flight(EAGAIN);
	run_final_flight(EINTR);
	global_deinit();
}
