/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2025
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <netinet/in.h>

#include <arpa/inet.h>

#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

static const struct sockaddr sa_unspec = {
	.sa_len = sizeof(struct sockaddr),
	.sa_family = AF_UNSPEC,
};


static void
require_peer_disconnected(int s)
{
	struct sockaddr_storage ss;
	socklen_t slen = sizeof(ss);

	ATF_REQUIRE_ERRNO(ENOTCONN,
	    getpeername(s, (struct sockaddr *)&ss, &slen) == -1);
}

static void
require_laddr_v4(int s, const struct sockaddr_in *exp)
{
	struct sockaddr_in sin;
	socklen_t slen = sizeof(sin);
	char addr[INET_ADDRSTRLEN];
	char expaddr[INET_ADDRSTRLEN];

	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&sin, &slen) == 0);
	ATF_REQUIRE_MSG(sin.sin_addr.s_addr == exp->sin_addr.s_addr &&
	    sin.sin_port == exp->sin_port,
	    "laddr %s:%u, expected %s:%u",
	    inet_ntop(AF_INET, &sin.sin_addr, addr, sizeof(addr)),
	    ntohs(sin.sin_port),
	    inet_ntop(AF_INET, &exp->sin_addr, expaddr, sizeof(expaddr)),
	    ntohs(exp->sin_port));
}

static void
require_laddr_v6(int s, const struct sockaddr_in6 *exp)
{
	struct sockaddr_in6 sin6;
	socklen_t slen = sizeof(sin6);
	char addr[INET6_ADDRSTRLEN];
	char expaddr[INET6_ADDRSTRLEN];

	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&sin6, &slen) == 0);
	ATF_REQUIRE_MSG(IN6_ARE_ADDR_EQUAL(&sin6.sin6_addr,
	    &exp->sin6_addr) && sin6.sin6_port == exp->sin6_port,
	    "laddr %s:%u, expected %s:%u",
	    inet_ntop(AF_INET6, &sin6.sin6_addr, addr, sizeof(addr)),
	    ntohs(sin6.sin6_port),
	    inet_ntop(AF_INET6, &exp->sin6_addr, expaddr, sizeof(expaddr)),
	    ntohs(exp->sin6_port));
}

static int
socket_or_skip(int domain, int type, int proto)
{
	int s;

	s = socket(domain, type, proto);
	if (s < 0) {
		if (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)
			atf_tc_skip("protocol family not supported");
		if (errno == EPERM || errno == EACCES)
			atf_tc_skip("insufficient privileges for raw sockets");
		ATF_REQUIRE_MSG(0, "socket(%d) failed: %s",
		    domain, strerror(errno));
	}
	return (s);
}

ATF_TC_WITHOUT_HEAD(udp4_disconnect);
ATF_TC_BODY(udp4_disconnect, tc)
{
	struct sockaddr_in bind4 = {
		.sin_len = sizeof(bind4),
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct sockaddr_in peer4 = {
		.sin_len = sizeof(peer4),
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
		.sin_port = htons(9),
	};
	int s;
	socklen_t slen;

	s = socket_or_skip(AF_INET, SOCK_DGRAM, 0);
	if (bind(s, (struct sockaddr *)&bind4, sizeof(bind4)) != 0) {
		if (errno == EADDRNOTAVAIL)
			atf_tc_skip("IPv4 loopback not available");
		ATF_REQUIRE_MSG(0, "bind failed: %s", strerror(errno));
	}
	slen = sizeof(bind4);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&bind4, &slen) == 0);

	ATF_REQUIRE(connect(s, (struct sockaddr *)&peer4,
	    sizeof(peer4)) == 0);
	ATF_REQUIRE(connect(s, &sa_unspec, sizeof(sa_unspec)) == 0);
	require_laddr_v4(s, &bind4);
	require_peer_disconnected(s);

	ATF_REQUIRE_ERRNO(ENOTCONN,
	    connect(s, &sa_unspec, sizeof(sa_unspec)) == -1);

	close(s);
}

ATF_TC_WITHOUT_HEAD(udp6_disconnect);
ATF_TC_BODY(udp6_disconnect, tc)
{
	struct sockaddr_in6 bind6 = {
		.sin6_len = sizeof(bind6),
		.sin6_family = AF_INET6,
		.sin6_addr = in6addr_loopback,
	};
	struct sockaddr_in6 peer6 = {
		.sin6_len = sizeof(peer6),
		.sin6_family = AF_INET6,
		.sin6_addr = in6addr_loopback,
		.sin6_port = htons(9),
	};
	int s;
	socklen_t slen;

	s = socket_or_skip(AF_INET6, SOCK_DGRAM, 0);
	if (bind(s, (struct sockaddr *)&bind6, sizeof(bind6)) != 0) {
		if (errno == EADDRNOTAVAIL)
			atf_tc_skip("IPv6 loopback not available");
		ATF_REQUIRE_MSG(0, "bind failed: %s", strerror(errno));
	}
	slen = sizeof(bind6);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&bind6, &slen) == 0);

	ATF_REQUIRE(connect(s, (struct sockaddr *)&peer6,
	    sizeof(peer6)) == 0);
	ATF_REQUIRE(connect(s, &sa_unspec, sizeof(sa_unspec)) == 0);
	require_laddr_v6(s, &bind6);
	require_peer_disconnected(s);

	ATF_REQUIRE_ERRNO(ENOTCONN,
	    connect(s, &sa_unspec, sizeof(sa_unspec)) == -1);

	close(s);
}

ATF_TC_WITHOUT_HEAD(raw4_disconnect);
ATF_TC_BODY(raw4_disconnect, tc)
{
	struct sockaddr_in bind4 = {
		.sin_len = sizeof(bind4),
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	struct sockaddr_in peer4 = {
		.sin_len = sizeof(peer4),
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	int s;
	socklen_t slen;

	s = socket_or_skip(AF_INET, SOCK_RAW, IPPROTO_ICMP);
	if (bind(s, (struct sockaddr *)&bind4, sizeof(bind4)) != 0) {
		if (errno == EADDRNOTAVAIL)
			atf_tc_skip("IPv4 loopback not available");
		ATF_REQUIRE_MSG(0, "bind failed: %s", strerror(errno));
	}
	slen = sizeof(bind4);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&bind4, &slen) == 0);

	ATF_REQUIRE(connect(s, (struct sockaddr *)&peer4,
	    sizeof(peer4)) == 0);
	ATF_REQUIRE(connect(s, &sa_unspec, sizeof(sa_unspec)) == 0);
	require_laddr_v4(s, &bind4);
	require_peer_disconnected(s);

	close(s);
}

ATF_TC_WITHOUT_HEAD(raw6_disconnect);
ATF_TC_BODY(raw6_disconnect, tc)
{
	struct sockaddr_in6 bind6 = {
		.sin6_len = sizeof(bind6),
		.sin6_family = AF_INET6,
		.sin6_addr = in6addr_loopback,
	};
	struct sockaddr_in6 peer6 = {
		.sin6_len = sizeof(peer6),
		.sin6_family = AF_INET6,
		.sin6_addr = in6addr_loopback,
	};
	int s;
	socklen_t slen;

	s = socket_or_skip(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	if (bind(s, (struct sockaddr *)&bind6, sizeof(bind6)) != 0) {
		if (errno == EADDRNOTAVAIL)
			atf_tc_skip("IPv6 loopback not available");
		ATF_REQUIRE_MSG(0, "bind failed: %s", strerror(errno));
	}
	slen = sizeof(bind6);
	ATF_REQUIRE(getsockname(s, (struct sockaddr *)&bind6, &slen) == 0);

	ATF_REQUIRE(connect(s, (struct sockaddr *)&peer6,
	    sizeof(peer6)) == 0);
	ATF_REQUIRE(connect(s, &sa_unspec, sizeof(sa_unspec)) == 0);
	require_laddr_v6(s, &bind6);
	require_peer_disconnected(s);

	close(s);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, udp4_disconnect);
	ATF_TP_ADD_TC(tp, udp6_disconnect);
	ATF_TP_ADD_TC(tp, raw4_disconnect);
	ATF_TP_ADD_TC(tp, raw6_disconnect);

	return (atf_no_error());
}
