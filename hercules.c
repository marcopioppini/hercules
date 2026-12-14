// SPDX-License-Identifier: GPL-2.0
// Copyright(c) 2017 - 2018 Intel Corporation.
// Copyright(c) 2019 ETH Zurich.

#include "hercules.h"
#include <xdp/libxdp.h>
#include <xdp/xsk.h>
#include "packet.h"
#include <stdatomic.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <linux/if_xdp.h>
#include <locale.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <fts.h>
#include <unistd.h>
#include <float.h>
#include <arpa/inet.h>
#include "linux/bpf_util.h"

#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "linux/filter.h" // actually linux/tools/include/linux/filter.h

#include "toml.h"
#include "frame_queue.h"
#include "bitset.h"
#include "libscion_checksum.h"
#include "congestion_control.h"
#include "utils.h"
#include "send_queue.h"
#include "bpf_prgms.h"
#include "monitor.h"
#include "xdp.h"
#include "errors.h"

#define MAX_MIDDLEBOX_PROTO_EXTENSION_SIZE 128 // E.g., SCION SPAO header added by LightningFilter

#define L4_SCMP 202

#define RANDOMIZE_FLOWID

/* #define PCC_BENCH */
#define PCC_BENCH_SEC 30

#define RATE_LIMIT_CHECK 1000 // check rate limit every X packets
// Maximum burst above target pps allowed
#define PATH_HANDSHAKE_TIMEOUT_NS 100e6 // send a path handshake every X=100 ms until the first response arrives

#define ACK_RATE_TIME_MS 100 // send ACKS after at most X milliseconds

// After how many NACK tracking errors to resend a path handshake
#define NACK_ERRS_ALLOWED 10

static const int rbudp_headerlen = sizeof(struct hercules_header);
static const u64 session_timeout = 10e9;				// 10 sec
static const u64 session_hs_retransmit_interval = 2e9;	// 2 sec
static const u64 session_stale_timeout = 50e9;			// 30 sec
static const u64 print_stats_interval = 1e9;			// 1 sec
static const u64 path_update_interval = 60e9 * 5;		// 5 minutes
static const u64 monitor_update_interval = 5e9;		// 5 seconds
#define PCC_NO_PATH \
	UINT8_MAX  // tell the receiver not to count the packet on any path
_Atomic bool wants_shutdown = false;

#define FREE_NULL(p) \
	do {             \
		free(p);     \
		p = NULL;    \
	} while (0);

// Fill packet with n bytes from data and pad with zeros to payloadlen.
static void fill_rbudp_pkt(void *rbudp_pkt, u32 chunk_idx, u8 path_idx, u8 flags,
						   sequence_number seqnr, const char *data, size_t n,
						   size_t payloadlen);

// Update header checksum according to packet contents
static void stitch_checksum(const struct hercules_path *path, u16 precomputed_checksum, char *pkt);

void debug_print_rbudp_pkt(const char *pkt, bool recv);

static bool rbudp_check_initial(struct hercules_control_packet *pkt, size_t len, struct rbudp_initial_pkt **parsed_pkt);

static struct hercules_session *make_session();

/// COMMON

// Signal handler
void hercules_stop(int signo) {
	(void) signo;
	wants_shutdown = true;
}

// Check the SCION UDP address matches the session's peer
static inline bool src_matches_address(struct hercules_session *session,
									   struct hercules_app_addr *pkt_source) {
	return pkt_source->ia == session->peer.ia &&
		   pkt_source->ip == session->peer.ip &&
		   pkt_source->port == session->peer.port;
}

static void __exit_with_error(struct hercules_server *server, int error, const char *file, const char *func, int line)
{
	fprintf(stderr, "%s:%s:%i: errno: %d/\"%s\"\n", file, func, line, error, strerror(error));
	if(server) {
		remove_xdp_program(server);
		unconfigure_rx_queues(server);
	}
	exit(EXIT_FAILURE);
}

#define exit_with_error(server, error) __exit_with_error(server, error, __FILE__, __func__, __LINE__)

static inline struct hercules_interface *get_interface_by_id(struct hercules_server *server, int ifid)
{
	for(int i = 0; i < server->num_ifaces; i++) {
		if(server->ifaces[i].ifid == ifid) {
			return &server->ifaces[i];
		}
	}
	return NULL;
}

// Mark the session as done and store why it was stopped.
// This may be called by any thread.
// Actually setting the session state to DONE should be done
// by the events_p thread.
static inline void quit_session(struct hercules_session *s,
								enum session_error err) {
	enum session_error none = SESSION_ERROR_NONE;
	int ret = atomic_compare_exchange_strong(&s->error, &none, err);
	if (ret) {
		debug_printf("Stopping session with error: %s", hercules_strerror(err));
	}
}

static u32 ack__max_num_entries(u32 len)
{
	struct rbudp_ack_pkt ack; // dummy declval
	return umin32(UINT8_MAX - 1, (len - sizeof(ack.num_acks) - sizeof(ack.ack_nr) - sizeof(ack.max_seq) - sizeof(ack.timestamp)) / sizeof(ack.acks[0]));
}

static u32 ack__len(const struct rbudp_ack_pkt *ack)
{
	return sizeof(ack->num_acks) + sizeof(ack->ack_nr) + sizeof(ack->max_seq) + sizeof(ack->timestamp) + ack->num_acks * sizeof(ack->acks[0]);
}

// Send the *raw* packet pointed to by buf via the server's control socket.
// Used for transmitting control packets.
static void send_eth_frame(struct hercules_server *server,
						   const struct hercules_path *path, void *buf) {
	struct sockaddr_ll addr;
	// Index of the network device
	addr.sll_ifindex = path->ifid;
	// Address length
	addr.sll_halen = ETH_ALEN;
	// Destination MAC; extracted from ethernet header
	memcpy(addr.sll_addr, buf, ETH_ALEN);

	ssize_t ret = sendto(server->control_sockfd, buf, path->framelen, 0,
						 (struct sockaddr *)&addr, sizeof(struct sockaddr_ll));
	if (ret == -1) {
		exit_with_error(server, errno);
	}
}

static inline bool session_state_is_running(enum session_state s) {
	return (s == SESSION_STATE_RUNNING_IDX || s == SESSION_STATE_RUNNING_DATA);
}

static inline void count_received_pkt(struct hercules_session *session,
									  u32 path_idx) {
	atomic_fetch_add(&session->rx_npkts, 1);
	u64 now = get_nsecs();
	u64 old_ts = atomic_load(&session->last_pkt_rcvd);
	if (old_ts < now) {
		atomic_compare_exchange_strong(&session->last_pkt_rcvd, &old_ts, now);
	}
	if (path_idx < PCC_NO_PATH && session->rx_state != NULL) {
		atomic_fetch_add(&session->rx_state->path_state[path_idx].rx_npkts, 1);
	}
}

#ifdef DEBUG_PRINT_PKTS
// recv indicates whether printed packets should be prefixed with TX or RX
void debug_print_rbudp_pkt(const char *pkt, bool recv) {
	struct hercules_header *h = (struct hercules_header *)pkt;
	const char *prefix = (recv) ? "RX->" : "<-TX";
	const u16 *src_port = (const u16 *) (pkt-8);
	const u16 *dst_port = (const u16 *) (pkt-6);
	printf("%s [%u -> %u] Header: Chunk %u, Path %u, Flags %s, Seqno %u\n", prefix,
		   ntohs(*src_port), ntohs(*dst_port), h->chunk_idx, h->path,(h->flags & PKT_FLAG_IS_INDEX) ? "IDX" : "DATA", h->seqno);
	if (h->chunk_idx == UINT_MAX) {
		// Control packets
		const char *pl = pkt + rbudp_headerlen;
		struct hercules_control_packet *cp =
			(struct hercules_control_packet *)pl;
		switch (cp->type) {
			case CONTROL_PACKET_TYPE_INITIAL:
				printf(
					"%s   HS: Filesize %llu, Chunklen %u, TS %llu, Path idx "
					"%u, Index size %llu, Flags %s|%s|%s|%s\n",
					prefix, cp->payload.initial.filesize,
					cp->payload.initial.chunklen, cp->payload.initial.timestamp,
					cp->payload.initial.path_index,
					cp->payload.initial.index_len,
					(cp->payload.initial.flags & HANDSHAKE_FLAG_SET_RETURN_PATH)
						? "RP"
						: "--",
					(cp->payload.initial.flags & HANDSHAKE_FLAG_HS_CONFIRM)
						? "HC"
						: "--",
					(cp->payload.initial.flags & HANDSHAKE_FLAG_NEW_TRANSFER)
						? "NT"
						: "--",
					(cp->payload.initial.flags & HANDSHAKE_FLAG_INDEX_FOLLOWS)
						? "IF"
						: "--");
				break;
			case CONTROL_PACKET_TYPE_ACK:
				printf("%s   ACK (%d) ", prefix, cp->payload.ack.num_acks);
				for (int r = 0; r < cp->payload.ack.num_acks; r++) {
					printf("[%d - %d] ", cp->payload.ack.acks[r].begin,
						   cp->payload.ack.acks[r].end);
				}
				printf("\n");
				break;
			case CONTROL_PACKET_TYPE_NACK:
				printf("%s   NACK (%d) ", prefix, cp->payload.ack.num_acks);
				for (int r = 0; r < cp->payload.ack.num_acks; r++) {
					printf("[%d - %d] ", cp->payload.ack.acks[r].begin,
						   cp->payload.ack.acks[r].end);
				}
				printf("\n");
				break;
			case CONTROL_PACKET_TYPE_RTT:
				printf("%s   RTT\n", prefix);
				break;
			case CONTROL_PACKET_TYPE_ERR:
				printf("%s   ERROR: %llu (%s)\n", prefix, cp->payload.err.hercules_error,
					   hercules_strerror(cp->payload.err.hercules_error));
				break;
			default:
				printf("%s   ?? UNKNOWN CONTROL PACKET TYPE", prefix);
				break;
		}
	} else {
		printf("%s   ** PAYLOAD **\n", prefix);
	}
}
#else
void debug_print_rbudp_pkt(const char * pkt, bool recv){
	(void)pkt;
	(void)recv;
	return;
}
#endif

static struct hercules_session *lookup_session_tx(
	struct hercules_server *server, u16 port) {
	if (port <= server->config.port_min ||
		port > server->config.port_min + HERCULES_CONCURRENT_SESSIONS) {
		return NULL;
	}
	u32 off = port - server->config.port_min - 1;
	return server->sessions_tx[off];
}

static struct hercules_session *lookup_session_rx(
	struct hercules_server *server, u16 port) {
	if (port <= server->config.port_min + HERCULES_CONCURRENT_SESSIONS ||
		port > server->config.port_max) {
		return NULL;
	}
	u32 off =
		port - server->config.port_min - HERCULES_CONCURRENT_SESSIONS - 1;
	return server->sessions_rx[off];
}

// Initialise a new session. Returns null in case of error.
static struct hercules_session *make_session(
	u32 payloadlen, u64 job_id, struct hercules_app_addr *peer_addr) {
	struct hercules_session *s;
	s = calloc(1, sizeof(*s));
	if (s == NULL) {
		return NULL;
	}
	int err = posix_memalign((void **)&s->send_queue, CACHELINE_SIZE,
							 sizeof(*s->send_queue));
	if (err != 0) {
		free(s);
		return NULL;
	}
	init_send_queue(s->send_queue, BATCH_SIZE);

	s->state = SESSION_STATE_NONE;
	s->error = SESSION_ERROR_NONE;
	s->payloadlen = payloadlen;
	debug_printf("Using payloadlen %u", payloadlen);
	s->frames_per_chunk = 1;
	if (s->payloadlen + HERCULES_MAX_HEADERLEN > HERCULES_FRAG_SIZE) {
		s->frames_per_chunk = 2;
	}
	if (s->payloadlen + HERCULES_MAX_HEADERLEN > 2*HERCULES_FRAG_SIZE) {
		s->frames_per_chunk = 3;
	}
	s->jobid = job_id;
	s->peer = *peer_addr;
	s->last_pkt_sent = 0;
	u64 now = get_nsecs();
	s->last_pkt_rcvd =
		now;  // Set this to "now" to allow timing out HS at sender
			  // (when no packet was received yet), once packets are
			  // received it will be updated accordingly
	s->last_new_pkt_rcvd = now;
	s->last_monitor_update = now;
	s->last_path_update = now;
	return s;
}

// Cleanup and free TX session
static void destroy_session_tx(struct hercules_server *server,
							   struct hercules_session *session) {
	if (session == NULL) {
		return;
	}
	assert(session->state == SESSION_STATE_DONE);

	int ret = munmap(session->tx_state->mem, session->tx_state->filesize);
	if (ret) {
		// XXX Is there anything we can do if this fails?
		fprintf(stderr, "munmap failure!\n");
		exit_with_error(server, errno);
	}
	session->tx_state->mem = NULL;

	bitset__destroy(&session->tx_state->acked_chunks);
	bitset__destroy(&session->tx_state->acked_chunks_index);

	struct path_set *pathset = session->tx_state->pathset;
	for (u32 i = 0; i < pathset->n_paths; i++) {
		if (pathset->paths[i].cc_state) {
			destroy_ccontrol_state(pathset->paths[i].cc_state);
			pathset->paths[i].cc_state = NULL;
		}
	}
	FREE_NULL(session->tx_state->pathset);

	FREE_NULL(session->tx_state->epochs);
	FREE_NULL(session->tx_state->index);
	FREE_NULL(session->tx_state);

	destroy_send_queue(session->send_queue);
	FREE_NULL(session->send_queue);
	free(session);
}

// Cleanup and free RX session
static void destroy_session_rx(struct hercules_server *server,
							   struct hercules_session *session) {
	if (session == NULL) {
		return;
	}
	assert(session->state == SESSION_STATE_DONE);

	int ret = munmap(session->rx_state->mem, session->rx_state->filesize);
	if (ret) {
		fprintf(stderr, "munmap failure!\n");
		exit_with_error(server, errno);
	}
	session->rx_state->mem = NULL;

	bitset__destroy(&session->rx_state->received_chunks);
	bitset__destroy(&session->rx_state->received_chunks_index);
	for (int i = 0; i < 256; i++){
		bitset__destroy(&session->rx_state->path_state[i].seq_rcvd);
	}
	FREE_NULL(session->rx_state->index);
	FREE_NULL(session->rx_state);

	destroy_send_queue(session->send_queue);
	FREE_NULL(session->send_queue);
	free(session);
}

// Initialise the Hercules server. If this runs into trouble we just exit.
struct hercules_server *hercules_init_server(struct hercules_config config,
											 unsigned int *ifindices, int num_ifaces) {
	struct hercules_server *server;
	server = calloc(1, sizeof(*server) + num_ifaces * sizeof(*server->ifaces));
	if (server == NULL) {
		exit_with_error(NULL, ENOMEM);
	}

	for (int i = 0; i < 5; i++) {
		server->usock = monitor_bind_daemon_socket(config.server_socket,
												   config.monitor_socket);
		if (server->usock == 0) {
			fprintf(stderr,
					"Error binding daemon socket. Is the monitor running?\n");
			if (i == 4) {
				exit_with_error(NULL, EINVAL);
			}
			sleep(1);
		} else {
			break;
		}
	}

	server->config = config;
	server->ifindices = ifindices;
	server->num_ifaces = num_ifaces;
	memset(server->sessions_rx, 0,
		   sizeof(server->sessions_rx[0]) * HERCULES_CONCURRENT_SESSIONS);
	memset(server->sessions_tx, 0,
		   sizeof(server->sessions_tx[0]) * HERCULES_CONCURRENT_SESSIONS);

	server->worker_args =
		calloc(server->config.n_threads, sizeof(struct worker_args *));
	if (server->worker_args == NULL) {
		exit_with_error(NULL, ENOMEM);
	}

	server->config.port_min = ntohs(config.local_addr.port);
	server->config.port_max =
		server->config.port_min + 2*HERCULES_CONCURRENT_SESSIONS;
	server->config.xdp_flags = XDP_FLAGS_UPDATE_IF_NOEXIST;

	for (int i = 0; i < num_ifaces; i++) {
		server->ifaces[i] = (struct hercules_interface){
			.queue = config.queue,
			.ifid = ifindices[i],
			.ethtool_rule = -1,
		};
		if_indextoname(ifindices[i], server->ifaces[i].ifname);
		debug_printf("using queue %d on interface %s", server->ifaces[i].queue,
					 server->ifaces[i].ifname);
	}

	server->control_sockfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
	if (server->control_sockfd == -1) {
		exit_with_error(server, errno);
	}
	debug_printf("init complete");
	return server;
}

/// PACKET PARSING
// XXX: from lib/scion/udp.c
/*
 * Calculate UDP checksum
 * Same as regular IP/UDP checksum but IP addrs replaced with SCION addrs
 * buf: Pointer to start of SCION packet
 * len: Length of the upper-layer header and data
 * return value: Checksum value or 0 iff input is invalid
 */
u16 scion_udp_checksum(const u8 *buf, int len)
{
	chk_input chk_input_s;
	chk_input *input = init_chk_input(&chk_input_s, 2); // initialize checksum_parse for 2 chunks
	if(!input) {
		debug_printf("Unable to initialize checksum input: %p", input);
		return 0;
	}

	// XXX construct a pseudo header that is compatible with the checksum computation in
	// scionproto/go/lib/slayers/scion.go
	u32 pseudo_header_size = sizeof(struct scionaddrhdr_ipv4) + sizeof(struct udphdr) + 2 * sizeof(u32);
	u32 pseudo_header[pseudo_header_size / sizeof(u32)];

	// SCION address header
	const u32 *addr_hdr = (u32 *)(buf + sizeof(struct scionhdr));
	size_t i = 0;
	for(; i < sizeof(struct scionaddrhdr_ipv4) / sizeof(u32); i++) {
		pseudo_header[i] = ntohl(addr_hdr[i]);
	}
	struct scionhdr *scion_hdr = (struct scionhdr *)buf;

	pseudo_header[i++] = len;

	__u8 next_header = scion_hdr->next_header;
	size_t next_offset = scion_hdr->header_len * SCION_HEADER_LINELEN;
	if(next_header == SCION_HEADER_HBH) {
		next_header = *(buf + next_offset);
		next_offset += (*(buf + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if(next_header == SCION_HEADER_E2E) {
		next_header = *(buf + next_offset);
		next_offset += (*(buf + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}

	pseudo_header[i++] = next_header;

	// UDP header
	const u32 *udp_hdr = (const u32 *)(buf + next_offset); // skip over SCION header and extension headers
	for(int offset = i; i - offset < sizeof(struct udphdr) / sizeof(u32); i++) {
		pseudo_header[i] = ntohl(udp_hdr[i - offset]);
	}
	pseudo_header[i - 1] &= 0xFFFF0000; // zero-out UDP checksum
	chk_add_chunk(input, (u8 *)pseudo_header, pseudo_header_size);

	// Length in UDP header includes header size, so subtract it.
	struct udphdr *udphdr = (struct udphdr *)udp_hdr;
	u16 payload_len = ntohs(udphdr->len) - sizeof(struct udphdr);
	if(payload_len != len - sizeof(struct udphdr)) {
		debug_printf("Invalid payload_len: Got %u, Expected: %d", payload_len, len - (int)sizeof(struct udphdr));
		return 0;
	}
	const u8 *payload = (u8 *)(udphdr + 1); // skip over UDP header
	chk_add_chunk(input, payload, payload_len);

	u16 computed_checksum = checksum(input);
	return computed_checksum;
}

// Multibuffer (xdp frags) version of scion_udp_checksum
u16 scion_udp_checksum_multibuf(const void *pkt_data[3],
								const struct xdp_desc *pkt_descs[3], int len) {
	chk_input chk_input_s;
	chk_input *input = init_chk_input(
		&chk_input_s, 4);  // initialize checksum_parse for 4 chunks
	if (!input) {
		debug_printf("Unable to initialize checksum input: %p", input);
		return 0;
	}

	struct scionhdr *scionh =
		(struct scionhdr *)(pkt_data[0] + sizeof(struct ether_header) +
							sizeof(struct iphdr) + sizeof(struct udphdr));
	u8 *scionh_ptr = (u8 *)scionh;

	// XXX construct a pseudo header that is compatible with the checksum
	// computation in scionproto/go/lib/slayers/scion.go
	u32 pseudo_header_size = sizeof(struct scionaddrhdr_ipv4) +
							 sizeof(struct udphdr) + 2 * sizeof(u32);
	u32 pseudo_header[pseudo_header_size / sizeof(u32)];

	// SCION address header
	const u32 *addr_hdr = (u32 *)(scionh_ptr + sizeof(struct scionhdr));
	size_t i = 0;
	for (; i < sizeof(struct scionaddrhdr_ipv4) / sizeof(u32); i++) {
		pseudo_header[i] = ntohl(addr_hdr[i]);
	}

	pseudo_header[i++] = len;

	__u8 next_header = scionh->next_header;
	size_t next_offset = scionh->header_len * SCION_HEADER_LINELEN;
	if (next_header == SCION_HEADER_HBH) {
		next_header = *(scionh_ptr + next_offset);
		next_offset +=
			(*(scionh_ptr + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if (next_header == SCION_HEADER_E2E) {
		next_header = *(scionh_ptr + next_offset);
		next_offset +=
			(*(scionh_ptr + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}

	pseudo_header[i++] = next_header;

	// UDP header
	const u32 *udp_hdr =
		(const u32 *)(scionh_ptr + next_offset);  // skip over SCION header and
												  // extension headers
	for (int offset = i; i - offset < sizeof(struct udphdr) / sizeof(u32);
		 i++) {
		pseudo_header[i] = ntohl(udp_hdr[i - offset]);
	}
	pseudo_header[i - 1] &= 0xFFFF0000;	 // zero-out UDP checksum
	chk_add_chunk(input, (u8 *)pseudo_header, pseudo_header_size);

	// Length in UDP header includes header size, so subtract it.
	struct udphdr *udphdr = (struct udphdr *)udp_hdr;
	u16 payload_len = ntohs(udphdr->len) - sizeof(struct udphdr);
	if (payload_len != len - sizeof(struct udphdr)) {
		debug_printf("Invalid payload_len: Got %u, Expected: %d", payload_len,
					 len - (int)sizeof(struct udphdr));
		return 0;
	}
	const u8 *payload = (u8 *)(udphdr + 1);	 // skip over UDP header
	u64 hdr_bytes = ((u64)udphdr) - ((u64)pkt_data[0]);
	chk_add_chunk(input, payload, pkt_descs[0]->len - hdr_bytes - 8);
	if (pkt_descs[1]) {
		chk_add_chunk(input, pkt_data[1], pkt_descs[1]->len);
	}
	if (pkt_descs[2]) {
		chk_add_chunk(input, pkt_data[2], pkt_descs[2]->len);
	}

	u16 computed_checksum = checksum(input);
	return computed_checksum;
}

// Parse ethernet/IP/UDP/SCION/UDP packet,
// this is an extension to the parse_pkt
// function below only doing the checking
// that the BPF program has not already done.
//
// The BPF program writes the offset and the
// addr_idx to the first two words, set
// these arguments to -1 to use them.
static const char *parse_pkt_fast_path(const char *pkt, size_t length, bool check, size_t offset)
{
	if(offset == UINT32_MAX) {
		offset = *(int *)pkt;
	}
	if (offset > length) {
		debug_printf("Offset past end of packet (fragmented?)");
		return NULL;
	}
	if(check) {
		struct udphdr *l4udph = (struct udphdr *)(pkt + offset) - 1;
		u16 header_checksum = l4udph->check;
		if(header_checksum != 0) {
			// we compute these pointers here again so that we do not have to pass it from kernel space into user space
			// which could negatively affect the performance in the case when the checksum is not verified
			struct scionhdr *scionh = (struct scionhdr *)
					(pkt + sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct udphdr));

			u16 computed_checksum = scion_udp_checksum((u8 *)scionh, length - offset + sizeof(struct udphdr));
			if(header_checksum != computed_checksum) {
				debug_printf("Checksum in SCION/UDP header %u "
				             "does not match computed checksum %u",
				             ntohs(header_checksum), ntohs(computed_checksum));
				return NULL;
			}
		}
	}
	return pkt + offset;
}

static u64 parse_pkt_fast_path_multibuf(const void *pkt_data[3],
										const struct xdp_desc *pkt_descs[3],
										size_t length, bool check,
										size_t offset) {
	if (offset == UINT32_MAX) {
		offset = *(int *)pkt_data[0];
	}
	if (offset > length) {
		debug_printf("Offset (%lld) past end of packet (%lld) (fragmented?)", offset, length);
		return 0;
	}
	if (offset > pkt_descs[0]->len) {
		debug_printf("Headers extend past end of first fragment!");
		return 0;
	}
	if (check) {
		struct udphdr *l4udph = (struct udphdr *)(pkt_data[0] + offset) - 1;
		u16 header_checksum = l4udph->check;
		if (header_checksum != 0) {
			u16 computed_checksum = scion_udp_checksum_multibuf(
				pkt_data, pkt_descs, length - offset + sizeof(struct udphdr));
			if (header_checksum != computed_checksum) {
				debug_printf(
					"Checksum in SCION/UDP header %u "
					"does not match computed checksum %u",
					ntohs(header_checksum), ntohs(computed_checksum));
				return 0;
			}
		}
	}
	return offset;
}

// The SCMP packet contains a copy of the offending message we sent, parse it to
// figure out which path/session the SCMP message is referring to.
// Returns the offending path's id, or PCC_NO_PATH on failure.
// XXX Not checking dst or source ia/addr/port in reflected packet
static u8 parse_scmp_packet(const struct scmp_message *scmp, size_t length,
							u16 *offending_src_port) {
	size_t offset = 0;
	const char *pkt = NULL;
	debug_printf("SCMP type %d", scmp->type);
	switch (scmp->type) {
		case SCMP_DEST_UNREACHABLE:
		case SCMP_PKT_TOO_BIG:
		case SCMP_PARAMETER_PROBLEM:;
			pkt = (const char *)scmp->msg.err.offending_packet;
			offset += offsetof(struct scmp_message, msg.err.offending_packet);
			break;
		case SCMP_EXT_IF_DOWN:
			pkt = (const char *)scmp->msg.ext_down.offending_packet;
			debug_printf("extifdown: src ia 0x%llx", scmp->msg.ext_down.ia);
			offset +=
				offsetof(struct scmp_message, msg.ext_down.offending_packet);
			break;
		case SCMP_INT_CONN_DOWN:
			pkt = (const char *)scmp->msg.int_down.offending_packet;
			debug_printf("intdown: src ia 0x%llx", scmp->msg.int_down.ia);
			offset +=
				offsetof(struct scmp_message, msg.int_down.offending_packet);
			break;
		default:
			debug_printf("Unknown or unhandled SCMP type: %d", scmp->type);
			return PCC_NO_PATH;
	}
	// Parse SCION Common header
	if (offset + sizeof(struct scionhdr) > length) {
		debug_printf("too short for SCION header: %zu %zu", offset, length);
		return PCC_NO_PATH;
	}

	const struct scionhdr *scionh = (const struct scionhdr *)(pkt);
	if (scionh->version != 0u) {
		debug_printf("unsupported SCION version: %u != 0", scionh->version);
		return PCC_NO_PATH;
	}
	if (scionh->dst_type != 0u) {
		debug_printf("unsupported destination address type: %u != 0 (IPv4)",
					 scionh->dst_type);
	}
	if (scionh->src_type != 0u) {
		debug_printf("unsupported source address type: %u != 0 (IPv4)",
					 scionh->src_type);
	}

	__u8 next_header = scionh->next_header;
	size_t next_offset = offset + scionh->header_len * SCION_HEADER_LINELEN;
	if (next_header == SCION_HEADER_HBH) {
		if (next_offset + 2 > length) {
			debug_printf("too short for SCION HBH options header: %zu %zu",
						 next_offset, length);
			return PCC_NO_PATH;
		}
		next_header = *((__u8 *)pkt + next_offset);
		next_offset +=
			(*((__u8 *)pkt + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if (next_header == SCION_HEADER_E2E) {
		if (next_offset + 2 > length) {
			debug_printf("too short for SCION E2E options header: %zu %zu",
						 next_offset, length);
			return PCC_NO_PATH;
		}
		next_header = *((__u8 *)pkt + next_offset);
		next_offset +=
			(*((__u8 *)pkt + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if (next_header != IPPROTO_UDP) {
		return PCC_NO_PATH;
	}
	/* const struct scionaddrhdr_ipv4 *scionaddrh = */
	/* 	(const struct scionaddrhdr_ipv4 *)(pkt + offset + */
	/* 									   sizeof(struct scionhdr)); */
	offset = next_offset;

	// Finally parse the L4-UDP header
	if (offset + sizeof(struct udphdr) > length) {
		debug_printf("too short for SCION/UDP header: %zu %zu", offset, length);
		return PCC_NO_PATH;
	}

	const struct udphdr *l4udph = (const struct udphdr *)((char *)scmp + offset);

	offset += sizeof(struct udphdr);
	const struct hercules_header *rbudp_hdr =
		(const struct hercules_header *)((char *)scmp + offset);
	if (offending_src_port) {
		*offending_src_port = ntohs(l4udph->uh_sport);
	}
	return rbudp_hdr->path;
}

// Parse ethernet/IP/UDP/SCION/UDP packet,
// check that it is addressed to us,
// check SCION-UDP checksum if set.
// sets scionaddrh_o to SCION address header, if provided
// return rbudp-packet (i.e. SCION/UDP packet payload)
static const char *parse_pkt(const struct hercules_server *server,
							 const char *pkt, size_t length, bool check,
							 const struct scionaddrhdr_ipv4 **scionaddrh_o,
							 const struct udphdr **udphdr_o,
							 u8 *scmp_offending_path_o,
							 u16 *scmp_offending_dst_port_o) {
	// Parse Ethernet frame
	if(sizeof(struct ether_header) > length) {
		debug_printf("too short for eth header: %zu", length);
		return NULL;
	}
	const struct ether_header *eh = (const struct ether_header *)pkt;
	if(eh->ether_type != htons(ETHERTYPE_IP)) { // TODO: support VLAN etc?
		debug_printf("not IP");
		return NULL;
	}
	size_t offset = sizeof(struct ether_header);

	// Parse IP header
	if(offset + sizeof(struct iphdr) > length) {
		debug_printf("too short for iphdr: %zu %zu", offset, length);
		return NULL;
	}
	const struct iphdr *iph = (const struct iphdr *)(pkt + offset);
	if(iph->protocol != IPPROTO_UDP) {
		/* debug_printf("not UDP: %u, %zu", iph->protocol, offset); */
		return NULL;
	}
	if(iph->daddr != server->config.local_addr.ip) {
		/* debug_printf("not addressed to us (IP overlay)"); */
		return NULL;
	}
	offset += iph->ihl * 4u; // IHL is header length, in number of 32-bit words.

	// Parse UDP header
	if(offset + sizeof(struct udphdr) > length) {
		debug_printf("too short for udphdr: %zu %zu", offset, length);
		return NULL;
	}
	const struct udphdr *udph = (const struct udphdr *)(pkt + offset);
  if (
    // We accept the endhost port
    (udph->dest != htons(SCION_ENDHOST_PORT)) &&
    // or underlay port == scion port (for dispatcherless BRs).
    (ntohs(udph->dest) < server->config.port_min ||
     ntohs(udph->dest) >
       (server->config.port_max))) {
		debug_printf("not to SCION endhost port: %u", ntohs(udph->dest));
		return NULL;
	}
	offset += sizeof(struct udphdr);

	// Parse SCION Common header
	if(offset + sizeof(struct scionhdr) > length) {
		debug_printf("too short for SCION header: %zu %zu", offset, length);
		return NULL;
	}

	const struct scionhdr *scionh = (const struct scionhdr *)(pkt + offset);
	if(scionh->version != 0u) {
		debug_printf("unsupported SCION version: %u != 0", scionh->version);
		return NULL;
	}
	if(scionh->dst_type != 0u) {
		debug_printf("unsupported destination address type: %u != 0 (IPv4)", scionh->dst_type);
	}
	if(scionh->src_type != 0u) {
		debug_printf("unsupported source address type: %u != 0 (IPv4)", scionh->src_type);
	}

	__u8 next_header = scionh->next_header;
	size_t next_offset = offset + scionh->header_len * SCION_HEADER_LINELEN;
	if(next_header == SCION_HEADER_HBH) {
		if(next_offset + 2 > length) {
			debug_printf("too short for SCION HBH options header: %zu %zu", next_offset, length);
			return NULL;
		}
		next_header = *((__u8 *)pkt + next_offset);
		next_offset += (*((__u8 *)pkt + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if(next_header == SCION_HEADER_E2E) {
		if(next_offset + 2 > length) {
			debug_printf("too short for SCION E2E options header: %zu %zu", next_offset, length);
			return NULL;
		}
		next_header = *((__u8 *)pkt + next_offset);
		next_offset += (*((__u8 *)pkt + next_offset + 1) + 1) * SCION_HEADER_LINELEN;
	}
	if (next_header != IPPROTO_UDP) {
	  if (next_header == L4_SCMP) {
		if (next_offset + sizeof(struct scmp_message) > length) {
		  debug_printf("SCMP, too short?");
		  return NULL;
		}
#ifndef IGNORE_SCMP
		const struct scmp_message *scmp_msg =
			(const struct scmp_message *)(pkt + next_offset);
		*scmp_offending_path_o = parse_scmp_packet(scmp_msg, length - next_offset,
												   scmp_offending_dst_port_o);
#else
		/* debug_printf("Received SCMP error, ignoring"); */
#endif
	  } else {
		debug_printf("unknown SCION L4: %u", next_header);
	  }
	  return NULL;
	}
	const struct scionaddrhdr_ipv4 *scionaddrh = (const struct scionaddrhdr_ipv4 *)(pkt + offset +
	                                                                                sizeof(struct scionhdr));
	if(scionaddrh->dst_ia != server->config.local_addr.ia) {
		debug_printf("not addressed to us (IA): expect %llx, have %llx", server->config.local_addr.ia, scionaddrh->dst_ia);
		return NULL;
	}
	if(scionaddrh->dst_ip != server->config.local_addr.ip) {
		debug_printf("not addressed to us (IP in SCION hdr), expect %x, have %x, remote %x",
		             server->config.local_addr.ip, scionaddrh->dst_ip, 0xFF);
		return NULL;
	}

	offset = next_offset;

	// Finally parse the L4-UDP header
	if(offset + sizeof(struct udphdr) > length) {
		debug_printf("too short for SCION/UDP header: %zu %zu", offset, length);
		return NULL;
	}

	const struct udphdr *l4udph = (const struct udphdr *)(pkt + offset);
	if (ntohs(l4udph->dest) < server->config.port_min ||
		ntohs(l4udph->dest) > server->config.port_max) {
		debug_printf("not addressed to us (L4 UDP port): %u",
					 ntohs(l4udph->dest));
		return NULL;
	}

	offset += sizeof(struct udphdr);
	if(scionaddrh_o != NULL) {
		*scionaddrh_o = scionaddrh;
	}
	if(udphdr_o != NULL) {
		*udphdr_o = l4udph;
	}
	return parse_pkt_fast_path(pkt, length, check, offset);
}

// Fill in the source port in the SCION/UDP header. Port argument is in host
// byte order.
static inline void stitch_src_port(const struct hercules_path *path, u16 port,
								   char *pkt) {
	char *payload = pkt + path->headerlen;
	u16 *udp_src = (u16 *)(payload - 8);
	*udp_src = htons(port);
}

// Fill in the destination port in the SCION/UDP header.
// Port argument is in network byte order.
static inline void stitch_dst_port(const struct hercules_path *path, u16 port,
								   char *pkt) {
	char *payload = pkt + path->headerlen;
	u16 *udp_dst = (u16 *)(payload - 6);
	*udp_dst = port;
}

// Used when the original header (and, thus, the checksum) does not contain the correct destination port.
static void stitch_checksum_with_dst(const struct hercules_path *path, u16 precomputed_checksum, char *pkt)
{
	chk_input chk_input_s;
	chk_input *chksum_struc = init_chk_input(&chk_input_s, 4);
	assert(chksum_struc);
	char *payload = pkt + path->headerlen;
	u16 udp_src_le = ntohs(*(u16*)(payload - 8)); // Why in host order?
	u16 udp_dst_le = ntohs(*(u16*)(payload - 6));
	precomputed_checksum = ~precomputed_checksum; // take one complement of precomputed checksum
	chk_add_chunk(chksum_struc, (u8 *)&precomputed_checksum, 2); // add precomputed header checksum
	chk_add_chunk(chksum_struc, (u8 *)&udp_src_le, 2);
	chk_add_chunk(chksum_struc, (u8 *)&udp_dst_le, 2);
	chk_add_chunk(chksum_struc, (u8 *)payload, path->payloadlen); // add payload
	u16 pkt_checksum = checksum(chksum_struc);

	mempcpy(payload - 2, &pkt_checksum, sizeof(pkt_checksum));
}

// Used when the original header (and, thus, the checksum) does not contain the
// correct destination port. Multibuffer (xdp fragments) version
static void stitch_checksum_with_dst_multibuf(const struct hercules_path *path,
											  u16 precomputed_checksum,
											  void *frames_data[3],
											  struct xdp_desc *tx_descs[3]) {
	chk_input chk_input_s;
	chk_input *chksum_struc = init_chk_input(&chk_input_s, 6);
	assert(chksum_struc);

	char *payload = frames_data[0] + path->headerlen;
	u16 udp_src_le = ntohs(*(u16 *)(payload - 8));
	u16 udp_dst_le = ntohs(*(u16 *)(payload - 6));

	precomputed_checksum =
		~precomputed_checksum;	// take one complement of precomputed checksum
	chk_add_chunk(chksum_struc, (u8 *)&precomputed_checksum,
				  2);  // add precomputed header checksum
	chk_add_chunk(chksum_struc, (u8 *)&udp_src_le, 2);
	chk_add_chunk(chksum_struc, (u8 *)&udp_dst_le, 2);

	chk_add_chunk(chksum_struc, (u8 *)payload,
				  tx_descs[0]->len - path->headerlen);	// add payload (frag 1)
	if (tx_descs[1]) {
		chk_add_chunk(chksum_struc, (u8 *)frames_data[1],
					  tx_descs[1]->len);  // add payload (frag 2)
	}
	if (tx_descs[2]) {
		chk_add_chunk(chksum_struc, (u8 *)frames_data[2],
					  tx_descs[2]->len);  // add payload (frag 3)
	}
	u16 pkt_checksum = checksum(chksum_struc);

	mempcpy(payload - 2, &pkt_checksum, sizeof(pkt_checksum));
}

// Used when the original header (and checksum) already contains the correct destination port.
static void stitch_checksum(const struct hercules_path *path, u16 precomputed_checksum, char *pkt)
{
	chk_input chk_input_s;
	chk_input *chksum_struc = init_chk_input(&chk_input_s, 3);
	assert(chksum_struc);
	char *payload = pkt + path->headerlen;
	u16 udp_src_le = ntohs(*(u16*)(payload - 8)); // Why in host order?
	precomputed_checksum = ~precomputed_checksum; // take one complement of precomputed checksum
	chk_add_chunk(chksum_struc, (u8 *)&precomputed_checksum, 2); // add precomputed header checksum
	chk_add_chunk(chksum_struc, (u8 *)&udp_src_le, 2);
	chk_add_chunk(chksum_struc, (u8 *)payload, path->payloadlen); // add payload
	u16 pkt_checksum = checksum(chksum_struc);

	mempcpy(payload - 2, &pkt_checksum, sizeof(pkt_checksum));
}

// Fill packet with n bytes from data and pad with zeros to payloadlen.
static void fill_rbudp_pkt(void *rbudp_pkt, u32 chunk_idx, u8 path_idx, u8 flags,
						   sequence_number seqnr, const char *data, size_t n,
						   size_t payloadlen) {
	struct hercules_header *hdr = (struct hercules_header *)rbudp_pkt;
	hdr->chunk_idx = chunk_idx;
	hdr->path = path_idx;
	hdr->flags = flags;
	hdr->seqno = seqnr;
	void *start_pad = mempcpy(hdr->data, data, n);
	if (rbudp_headerlen + n < payloadlen) {
		memset(start_pad, 0,
			   payloadlen - rbudp_headerlen - n);
	}
	debug_print_rbudp_pkt(rbudp_pkt, false);
}

// Multibuffer (xdp frags) version of fill_rbudp_pkt
static void fill_pkt_multibuf(void *frame_data[3],
							  struct xdp_desc *frame_desc[3], u32 chunk_idx,
							  u8 path_idx, u8 flags, sequence_number seqnr,
							  const char *data, size_t n,
							  const struct hercules_path *path) {
	void *rbudp_pkt =
		mempcpy(frame_data[0], path->header.header, path->headerlen);
	struct hercules_header *hdr = (struct hercules_header *)rbudp_pkt;
	hdr->chunk_idx = chunk_idx;
	hdr->path = path_idx;
	hdr->flags = flags;
	hdr->seqno = seqnr;

	int chunk_bytes_left = n;  // data bytes to be copied
	int padding_bytes_left = (rbudp_headerlen + n < path->payloadlen)
								 ? path->payloadlen - rbudp_headerlen - n
								 : 0;

	for (int f = 0; f < 3; f++) {
		int frame_space_left = HERCULES_FRAG_SIZE;
		void *pkt_payload = frame_data[f];
		if (pkt_payload == NULL) {
			break;
		}
		int frag_len = 0;
		if (f == 0) {
			// Fragment 0 already contains the headers
			frame_space_left = HERCULES_FRAG_SIZE - path->headerlen -
							   rbudp_headerlen;	 // space left in frame
			pkt_payload = hdr->data;
			frag_len = path->headerlen + rbudp_headerlen;
		}

		int data_bytes = frame_space_left > chunk_bytes_left ? chunk_bytes_left
															 : frame_space_left;
		pkt_payload = mempcpy(pkt_payload, data, data_bytes);
		data += data_bytes;
		chunk_bytes_left -= data_bytes;
		frame_space_left -= data_bytes;
		frag_len += data_bytes;

		int padding_bytes = frame_space_left > padding_bytes_left
								? padding_bytes_left
								: frame_space_left;
		memset(pkt_payload, 0, padding_bytes);
		pkt_payload += padding_bytes;
		padding_bytes_left -= padding_bytes;
		frame_space_left -= padding_bytes;
		frag_len += padding_bytes;

		frame_desc[f]->len = frag_len;
		frame_desc[f]->options =
			(chunk_bytes_left > 0 || padding_bytes_left > 0) ?
				XDP_PKT_CONTD : 0;
		/* debug_printf("copied> frag %d: %d bytes", f, frag_len); */
		if (chunk_bytes_left == 0 && padding_bytes_left == 0) {
			break;
		}
	}
	assert(chunk_bytes_left == 0 && "Packet did not fit in fragments?");
	assert(padding_bytes_left == 0 && "Padding did not fit in fragments?");
}

// Check an initial (HS) packet and return a pointer to it in *parsed_pkt
static bool rbudp_check_initial(struct hercules_control_packet *pkt, size_t len, struct rbudp_initial_pkt **parsed_pkt)
{
	if(pkt->type != CONTROL_PACKET_TYPE_INITIAL) {
		debug_printf("Packet type not INITIAL");
		return false;
	}
	if(len < sizeof(pkt->type) + sizeof(*parsed_pkt)) {
		debug_printf("Packet too short");
		return false;
	}
	*parsed_pkt = &pkt->payload.initial;
	return true;
}

// Load the pathset currently in use and publish its epoch so the freeing thread
// knows when it's safe to free
static struct path_set *pathset_read(struct sender_state *tx_state, u32 id) {
	struct path_set *pathset = atomic_load(&tx_state->pathset);
	atomic_store(&tx_state->epochs[id].epoch, pathset->epoch);
	return pathset;
}

/// RECEIVER

static bool rx_received_all(const struct receiver_state *rx_state,
							const bool is_index_transfer) {
	if (is_index_transfer) {
		return (rx_state->received_chunks_index.num_set ==
				rx_state->index_chunks);
	}
	return (rx_state->received_chunks.num_set == rx_state->total_chunks);
}

static bool handle_rbudp_data_pkt(struct receiver_state *rx_state, const void *pkt_data[3], const struct xdp_desc *pkt_descs[3], size_t rbudp_pkt_offset, u64 pkt_total_len)
{
	size_t rbudp_length = pkt_total_len - rbudp_pkt_offset;
	if(rbudp_length < rbudp_headerlen + rx_state->chunklen) {
		debug_printf("packet too short: have %lu, expect %d", rbudp_length, rbudp_headerlen + rx_state->chunklen );
		return false;
	}
	if (pkt_descs[0]->len < rbudp_pkt_offset + rbudp_headerlen){
		debug_printf("first fragment too short for rbudp header");
		return false;
	}

	struct hercules_header *hdr = (struct hercules_header *)( pkt_data[0] + rbudp_pkt_offset);
	bool is_index_transfer = hdr->flags & PKT_FLAG_IS_INDEX;

	u32 chunk_idx = hdr->chunk_idx;
	if (is_index_transfer) {
		if (chunk_idx >= rx_state->index_chunks) {
			if (chunk_idx == UINT_MAX) {
				// control packet is handled elsewhere
			} else {
				fprintf(stderr,
						"ERROR: IDX chunk_idx larger than expected: %u >= %u\n",
						chunk_idx, rx_state->index_chunks);
			}
			return false;
		}
	} else {
		if (chunk_idx >= rx_state->total_chunks) {
			if (chunk_idx == UINT_MAX) {
				// control packet is handled elsewhere
			} else {
				fprintf(stderr,
						"ERROR: DATA chunk_idx larger than expected: %u >= %u\n",
						chunk_idx, rx_state->total_chunks);
			}
			return false;
		}
	}

	u8 path_idx = hdr->path;
	if(path_idx < PCC_NO_PATH) {
		sequence_number seqnr = hdr->seqno;
		if(rx_state->path_state[path_idx].seq_rcvd.bitmap == NULL) {
                  // TODO compute correct number here
			bitset__create(&rx_state->path_state[path_idx].seq_rcvd, 200 * rx_state->total_chunks);
			// TODO work out wrap-around
		}
		if(seqnr >= rx_state->path_state[path_idx].seq_rcvd.num) {
			// XXX: currently we cannot track these sequence numbers, as a consequence congestion control breaks at this
			// point, abort.
			if(!session_state_is_running(rx_state->session->state)) {
				return true;
			} else {
				fprintf(stderr, "sequence number overflow %d / %d\n", seqnr,
				        rx_state->path_state[path_idx].seq_rcvd.num);
				quit_session(rx_state->session, SESSION_ERROR_SEQNO_OVERFLOW);
				return false;
			}
		}
		bitset__set_mt_safe(&rx_state->path_state[path_idx].seq_rcvd, seqnr);

		u8 old_num = atomic_load(&rx_state->num_tracked_paths);
		while(old_num < path_idx + 1) { // update num_tracked_paths
			atomic_compare_exchange_strong(&rx_state->num_tracked_paths, &old_num, path_idx + 1);
		}
		atomic_fetch_add(&rx_state->path_state[path_idx].rx_npkts, 1);
	}
	bool prev;
	if(rx_state->is_pcc_benchmark) {
		prev = false; // for benchmarking, we did "not receive this packet before"
		// this will trick the sender into sending the file over and over again,
		// regardless of which packets have actually been received. This does not
		// break PCC because that takes NACKs send on a per-path basis as feedback
	} else {
		// mark as received in received_chunks bitmap
		if (is_index_transfer) {
			prev = bitset__set_mt_safe(&rx_state->received_chunks_index,
									   chunk_idx);
		} else {
			prev = bitset__set_mt_safe(&rx_state->received_chunks, chunk_idx);
		}
	}
	if(!prev) {
		char *target_ptr = rx_state->mem;
		const size_t chunk_start = (size_t)chunk_idx * rx_state->chunklen;
		size_t len =
			umin64(rx_state->chunklen, rx_state->filesize - chunk_start);
		if (is_index_transfer) {
			target_ptr = rx_state->index;
			len = umin64(rx_state->chunklen, rx_state->index_size - chunk_start);
		}

		u64 chunk_bytes_left = len;
		void *copy_dst = target_ptr + chunk_start;
		for (int f = 0; f < 3; f++){
			if (!pkt_descs[f]){
				break;
			}
			u64 frag_bytes_left = pkt_descs[f]->len;
			const void *frag_data_start = pkt_data[f];
			if (f == 0){
				frag_bytes_left -= (rbudp_headerlen + rbudp_pkt_offset);
				frag_data_start = pkt_data[0] + rbudp_headerlen + rbudp_pkt_offset;
			}
			u64 to_copy = (chunk_bytes_left > frag_bytes_left) ? frag_bytes_left : chunk_bytes_left;
			copy_dst = mempcpy(copy_dst, frag_data_start, to_copy);
			chunk_bytes_left -= to_copy;
			if (chunk_bytes_left == 0) {
				break;
			}
		}
		assert(chunk_bytes_left == 0 && "Chunk incomplete after copy?");

		// Update last new pkt timestamp
		u64 now = get_nsecs();
		u64 old_ts = atomic_load(&rx_state->session->last_new_pkt_rcvd);
		if (old_ts < now) {
			atomic_compare_exchange_strong(
				&rx_state->session->last_new_pkt_rcvd, &old_ts, now);
		}
	}
	return true;
}

static u32 fill_ack_pkt(struct receiver_state *rx_state, u32 first, struct rbudp_ack_pkt *ack, size_t max_num_acks, bool is_index_transfer)
{
	size_t e = 0;
	u32 curr = first;
	struct bitset *set = &rx_state->received_chunks;
	u32 num = rx_state->received_chunks.num;
	if (is_index_transfer){
		set = &rx_state->received_chunks_index;
		num = rx_state->received_chunks_index.num;
	}
	for(; e < max_num_acks;) {
		u32 begin = bitset__scan(set, curr);
		if(begin == num) {
			curr = begin;
			break;
		}
		u32 end = bitset__scan_neg(set, begin + 1);
		curr = end + 1;
		ack->acks[e].begin = begin;
		ack->acks[e].end = end;
		e++;
	}
	ack->num_acks = e;
	return curr;
}

static sequence_number
fill_nack_pkt(sequence_number first, struct rbudp_ack_pkt *ack, size_t max_num_acks, struct bitset *seqs)
{
	size_t e = 0;
	u32 curr = first;
	for(; e < max_num_acks;) {
		u32 begin = bitset__scan_neg(seqs, curr);
		u32 end = bitset__scan(seqs, begin + 1);
		if(end == seqs->num) {
			break;
		}
		curr = end + 1;
		ack->acks[e].begin = begin;
		ack->acks[e].end = end;
		e++;
	}
	ack->num_acks = e;
	return curr;
}

static bool has_more_nacks(sequence_number curr, struct bitset *seqs)
{
	u32 begin = bitset__scan_neg(seqs, curr);
	u32 end = bitset__scan(seqs, begin + 1);
	return end < seqs->num;
}

static void
submit_rx_frames(struct xsk_umem_info *umem, const u64 *addrs, size_t num_frames)
{
	u32 idx_fq = 0;
	pthread_spin_lock(&umem->fq_lock);
	size_t reserved = xsk_ring_prod__reserve(&umem->fq, num_frames, &idx_fq);
	while(reserved != num_frames) {
		reserved = xsk_ring_prod__reserve(&umem->fq, num_frames, &idx_fq);
	}

	for(size_t i = 0; i < num_frames; i++) {
		*xsk_ring_prod__fill_addr(&umem->fq, idx_fq++) = addrs[i];
	}
	xsk_ring_prod__submit(&umem->fq, num_frames);
	pthread_spin_unlock(&umem->fq_lock);
}

// Read a batch of data packets from the XSK
static void rx_receive_batch(struct hercules_server *server,
							 struct xsk_socket_info *xsk) {
	u32 idx_rx = 0;

	size_t peeked = xsk_ring_cons__peek(&xsk->rx, BATCH_SIZE, &idx_rx);
	if (!peeked) {
		return;
	}

	u64 frame_addrs[BATCH_SIZE];
	for (size_t i = 0; i < peeked; i++) {
		size_t pkt_start = i;
		const void *pkt_data[3] = {NULL, NULL, NULL};
		const struct xdp_desc *pkt_descs[3] = {NULL, NULL, NULL};
		u64 pkt_total_len = 0;
		for (int f = 0; f < 3; f++) {
			// For jumbo frames, our packet may consist of up to 3 fragments.
			const struct xdp_desc *desc = xsk_ring_cons__rx_desc(&xsk->rx, idx_rx + i);
			u64 addr = desc->addr;
			assert(i < peeked);
			frame_addrs[i] = addr;
			u32 len = desc->len;
			/* debug_printf("frag len %u, opts %#x", len, desc->options); */
			pkt_data[f] = xsk_umem__get_data(xsk->umem->buffer, addr);
			pkt_descs[f] = desc;
			pkt_total_len += len;
			bool continues_in_next_frag = (desc->options & XDP_PKT_CONTD);
			if (continues_in_next_frag) {
				i++;
				if (i >= peeked) {
					// The packet continues beyond this batch. Leave the
					// whole packet in the RX ring: cancel the descriptors
					// that peek() advanced the consumer cache by, then
					// release only the complete packets before it. The
					// next peek() will start with this packet.
					xsk_ring_cons__cancel(&xsk->rx, peeked - pkt_start);
					xsk_ring_cons__release(&xsk->rx, pkt_start);
					submit_rx_frames(xsk->umem, frame_addrs, pkt_start);
					return;
				}
				assert(f != 2 && "Packet consisting of more than 3 fragments?");
			} else {
				break;
			}
		}

		const u64 rbudp_pkt_offset = parse_pkt_fast_path_multibuf(
			pkt_data, pkt_descs, pkt_total_len, true, UINT32_MAX);
		if (!rbudp_pkt_offset) {
			debug_printf("Unparseable packet on XDP socket, ignoring");
			continue;
		}
		const void *rbudp_pkt = pkt_data[0] + rbudp_pkt_offset;
		u16 pkt_dst_port = ntohs(*(u16 *)(rbudp_pkt - 6));

		struct hercules_session *session_rx =
			lookup_session_rx(server, pkt_dst_port);
		if (session_rx && session_rx->state == SESSION_STATE_DONE){
			session_rx->rx_state->send_err = true;
		}
		if (session_rx == NULL ||
			!session_state_is_running(session_rx->state)) {
			continue;
		}

		if (rbudp_pkt) {
			debug_print_rbudp_pkt(rbudp_pkt, true);

#ifdef CHECK_SRC_ADDRESS
			struct hercules_app_addr pkt_source = {
				// SCION address header offset: 14 (ethernet) + 20 (IP) + 8
				// (underlay
				// UDP) + 12 (common header) = 54
				// Source IA offset: + 8 = 62
				// Source host addr offset: + 20 (for ipv4) = 74
				.port = *(u16 *)(rbudp_pkt - 8),
				.ia = *(u64 *)&pkt[62],
				.ip = *(u32 *)&pkt[74]};
			if (!src_matches_address(session_rx, &pkt_source)) {
				debug_printf("Dropping packet with unexpected source");
				debug_printf("have %llx %x %u\n want %llx %x %u", pkt_source.ia,
							 pkt_source.ip, pkt_source.port,
							 session_rx->peer.ia, session_rx->peer.ip,
							 session_rx->peer.port);
				continue;
			}
#endif

			u64 now = get_nsecs();
			u64 old_last_pkt_rcvd = atomic_load(&session_rx->last_pkt_rcvd);
			if (old_last_pkt_rcvd < now) {
				atomic_compare_exchange_strong(&session_rx->last_pkt_rcvd,
											   &old_last_pkt_rcvd, now);
			}
			if (!handle_rbudp_data_pkt(session_rx->rx_state, pkt_data, pkt_descs,
									   rbudp_pkt_offset, pkt_total_len)) {
				debug_printf("Non-data packet on XDP socket? Ignoring.");
			}
		}
		atomic_fetch_add(&session_rx->rx_npkts, 1);
	}
	xsk_ring_cons__release(&xsk->rx, peeked);
	submit_rx_frames(xsk->umem, frame_addrs, peeked);
}

// Prepare a file and memory mapping to receive a file.
// This will create the required directory structure and map the files to be
// received into memory. If a directory already exists, this is not an error,
// the files and directories below it will still be created.
static char *rx_mmap(char *index, size_t index_size, size_t total_filesize) {
	debug_printf("Total filesize %ld", total_filesize);
	debug_printf("Total entry size %ld", index_size);
	char *mem =
		mmap(NULL, total_filesize, PROT_NONE, MAP_PRIVATE | MAP_ANON, 0, 0);
	if (mem == MAP_FAILED) {
		return NULL;
	}
	char *next_mapping = mem;

	bool encountered_err = false;
	for (char *p = index; p < index + index_size;) {
		struct dir_index_entry *entry = (struct dir_index_entry *)p;
		debug_printf("Read: %s (%d) %lluB", entry->path, entry->type,
					 entry->filesize);

		int ret;
		if (entry->type == INDEX_TYPE_FILE) {
			int f = open((char *)entry->path, O_RDWR | O_CREAT | O_EXCL, 0664);
			if (f == -1 && errno == EEXIST) {
				struct stat statbuf;
				ret = stat((char *)entry->path, &statbuf);
				if (ret) {
					fprintf(stderr, "Error reading %s\n", (char *)entry->path);
					encountered_err = true;
					break;
				}
				if (!(S_ISREG(statbuf.st_mode))) {
					fprintf(
						stderr,
						"Error: Path %s exists but is not a regular file?\n",
						(char *)entry->path);
					encountered_err = true;
					break;
				}
				fprintf(stderr, "!> Overwriting existing file: %s\n",
						(char *)entry->path);
				f = open((char *)entry->path, O_RDWR);
			}
			if (f == -1) {
				fprintf(stderr, "Error opening %s: %s\n", (char *)entry->path,
						strerror(errno));
				encountered_err = true;
				break;
			}
			ret = fallocate(
				f, 0, 0,
				entry->filesize);  // Will fail on old filesystems (ext3)
			if (ret) {
				close(f);
				encountered_err = true;
				break;
			}

			char *filemap = mmap(next_mapping, entry->filesize, PROT_WRITE,
								 MAP_SHARED | MAP_FIXED, f, 0);
			if (filemap == MAP_FAILED) {
				debug_printf("filemap err! %s", strerror(errno));
				encountered_err = true;
				break;
			}

			u32 filesize_up = ROUND_UP_PAGESIZE(entry->filesize);
			next_mapping += filesize_up;
			close(f);
		} else if (entry->type == INDEX_TYPE_DIR) {
			ret = mkdir((char *)entry->path, 0775);
			if (ret != 0) {
				if (errno == EEXIST) {
					struct stat statbuf;
					ret = stat((char *)entry->path, &statbuf);
					if (ret) {
						encountered_err = true;
						break;
					}
					if (!S_ISDIR(statbuf.st_mode)) {
						fprintf(
							stderr,
							"Error: Path %s exists but is not a directory?\n",
							(char *)entry->path);
						encountered_err = true;
						break;
					}
					fprintf(stderr, "!> Directory already exists: %s\n",
							(char *)entry->path);
				} else {
					debug_printf("mkdir err: %s", strerror(errno));
					encountered_err = true;
					break;
				}
			}
		} else {
			debug_printf("Illegal entry type: %d", entry->type);
			encountered_err = true;
			break;
		}
		p = p + sizeof(*entry) + entry->path_len;
	}
	if (encountered_err) {
		int ret = munmap(mem, total_filesize);
		if (ret) {
			fprintf(stderr, "munmap error: %s\n", strerror(errno));
			exit_with_error(NULL, errno);
		}
		return NULL;
	}
	return mem;
}

// Create new receiver state. Returns null in case of error.
static struct receiver_state *make_rx_state(
	struct hercules_session *session, struct rbudp_initial_pkt *parsed_pkt,
	u16 src_port, bool can_map) {
	struct receiver_state *rx_state;
	rx_state = calloc(1, sizeof(*rx_state));
	if (rx_state == NULL) {
		return NULL;
	}
	rx_state->session = session;
	rx_state->filesize = parsed_pkt->filesize;
	rx_state->index_size = parsed_pkt->index_len;
	rx_state->chunklen = parsed_pkt->chunklen;
	rx_state->index = calloc(1, parsed_pkt->index_len);
	if (rx_state->index == NULL) {
		debug_printf("Error allocating index");
		free(rx_state);
		return NULL;
	}
	rx_state->total_chunks =
		(rx_state->filesize + rx_state->chunklen - 1) / rx_state->chunklen;
	rx_state->index_chunks =
		(rx_state->index_size + rx_state->chunklen - 1) / rx_state->chunklen;
	bitset__create(&rx_state->received_chunks, rx_state->total_chunks);
	bitset__create(&rx_state->received_chunks_index, rx_state->index_chunks);
	rx_state->start_time = get_nsecs();
	rx_state->end_time = 0;
	rx_state->handshake_rtt = 0;
	rx_state->is_pcc_benchmark = false;
#ifdef PCC_BENCH
	rx_state->is_pcc_benchmark = true;
#endif
	rx_state->src_port = src_port;
	if (can_map) {
		rx_state->mem = rx_mmap((char *)parsed_pkt->index,
								parsed_pkt->index_len, rx_state->filesize);
		if (rx_state->mem == NULL) {
			bitset__destroy(&rx_state->received_chunks);
			free(rx_state);
			return NULL;
		}
	}
	// XXX In case of a separate index transfer, we cannot map the file(s) yet
	// since we don't have the index, but we could already reserve the required
	// range (to check if there's even enough memory available)
	return rx_state;
}

// Update the reply path using the header from a received packet.
// The packet is sent to the monitor, which will return a new header with the
// path reversed.
static bool rx_update_reply_path(
	struct hercules_server *server, struct receiver_state *rx_state,
	int etherlen, int rx_sample_len,
	const char rx_sample_buf[XSK_UMEM__DEFAULT_FRAME_SIZE]) {
	debug_printf("Updating reply path");
	if (!rx_state) {
		debug_printf("ERROR: invalid rx_state");
		return false;
	}
	assert(rx_sample_len > 0);
	assert(rx_sample_len <= HERCULES_MAX_PKTSIZE);

	int ret =
		monitor_get_reply_path(server->usock, rx_sample_buf, rx_sample_len,
							   etherlen, &rx_state->reply_path);
	if (!ret) {
		debug_printf("Error getting reply path");
		return false;
	}
	// NOTE: To determine the interface, the monitor does a route lookup (for
	// the next hop address). This may not be the interface the packet was
	// received on.
	return true;
}

// Return a copy of the currently stored reply path.
static bool rx_get_reply_path(struct receiver_state *rx_state,
							  struct hercules_path *path) {
	struct hercules_path p = atomic_load(&rx_state->reply_path);
	if (!p.enabled) {
		return false;
	}
	memcpy(path, &p, sizeof(*path));
	return true;
}

// Reflect the received initial packet back to the sender. The sent packet is
// identical to the one received, but has the HS_CONFIRM flag set and does not
// contain the directory index.
static void rx_send_rtt_ack(struct hercules_server *server,
							struct receiver_state *rx_state,
							struct rbudp_initial_pkt *pld) {
	struct hercules_path path;
	if (!rx_get_reply_path(rx_state, &path)) {
		debug_printf("no return path");
		return;
	}

	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path.header.header, path.headerlen);

	struct hercules_control_packet control_pkt = {
		.type = CONTROL_PACKET_TYPE_INITIAL,
		.payload.initial = *pld,
	};
	control_pkt.payload.initial.flags |= HANDSHAKE_FLAG_HS_CONFIRM;

	stitch_src_port(&path, rx_state->src_port, buf);
	fill_rbudp_pkt(
		rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&control_pkt,
		sizeof(control_pkt.type) + sizeof(control_pkt.payload.initial),
		path.payloadlen);
	stitch_checksum(&path, path.header.checksum, buf);

	send_eth_frame(server, &path, buf);
	atomic_fetch_add(&rx_state->session->tx_npkts, 1);
}

// Handle a received HS packet by reflecting it back to its sender and update
// the session's reply path if the corresponding flag was set
static void rx_handle_initial(struct hercules_server *server,
							  struct receiver_state *rx_state,
							  struct rbudp_initial_pkt *initial,
							  u64 pkt_received_at,
							  const char *buf, const char *payload,
							  int framelen) {
	debug_printf("handling initial");
	// Payload points to the rbudp payload (after the rbudp header)
	const int headerlen = (int)(payload - buf); // Length of ALL headers (including rbudp)
	if (initial->flags & HANDSHAKE_FLAG_SET_RETURN_PATH) {
		debug_printf("initial headerlen, framelen: %d, %d", headerlen, framelen);
		debug_printf("initial chunklen: %d", initial->chunklen);
		// XXX Why use both initial->chunklen (transmitted) and the size of the received packet?
		// Are they ever not the same?
		bool ok = rx_update_reply_path(
			server, rx_state, initial->chunklen + headerlen, framelen, buf);
		if (!ok) {
			quit_session(rx_state->session, SESSION_ERROR_NO_PATHS);
		}
	}
	u64 proctime = get_nsecs() - pkt_received_at;
	debug_printf("Adjusting timestamp by %fs", proctime / 1e9);
	initial->timestamp += proctime;
	rx_send_rtt_ack(server, rx_state, initial);  // echo back initial pkt to ACK filesize
	if (initial->flags & HANDSHAKE_FLAG_SET_RETURN_PATH) {
		rx_state->sent_initial_at = get_nsecs();
	}
}

// Send an empty ACK, indicating to the sender that it may start sending data
// packets.
static void rx_send_cts_ack(struct hercules_server *server,
							struct receiver_state *rx_state) {
	debug_printf("Send CTS ACK");
	struct hercules_path path;
	if(!rx_get_reply_path(rx_state, &path)) {
		debug_printf("no reply path");
		return;
	}

	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path.header.header, path.headerlen);

	struct hercules_control_packet control_pkt = {
			.type = CONTROL_PACKET_TYPE_ACK,
			.payload.ack.num_acks = 0,
	};

	stitch_src_port(&path, rx_state->src_port, buf);
	fill_rbudp_pkt(rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&control_pkt,
	               sizeof(control_pkt.type) + ack__len(&control_pkt.payload.ack), path.payloadlen);
	stitch_checksum(&path, path.header.checksum, buf);
	send_eth_frame(server, &path, buf);
	atomic_fetch_add(&rx_state->session->tx_npkts, 1);
}

static int find_free_rx_slot(struct hercules_server *server){
	for (int i = 0; i < HERCULES_CONCURRENT_SESSIONS; i++){
		if (server->sessions_rx[i] == NULL){
			return i;
		}
	}
	return -1;
}

static void rx_accept_new_session(struct hercules_server *server,
								  struct rbudp_initial_pkt *parsed_pkt,
								  struct hercules_app_addr *peer,
								  u64 pkt_received_at,
								  const char *buf, const char *payload,
								  ssize_t len, int rx_slot) {
	if (parsed_pkt->flags & HANDSHAKE_FLAG_SET_RETURN_PATH) {
		// The very first packet needs to set the return
		// path or we won't be able to reply
		debug_printf("Accepting new rx session");

		struct hercules_session *session = make_session(len, 0, peer);
		session->state = SESSION_STATE_NEW;
		u16 src_port = server->config.port_min + HERCULES_CONCURRENT_SESSIONS +
					   rx_slot + 1;

		if (!(parsed_pkt->flags & HANDSHAKE_FLAG_INDEX_FOLLOWS)) {
			// Entire index contained in this packet,
			// we can go ahead and proceed with transfer
			struct receiver_state *rx_state =
				make_rx_state(session, parsed_pkt, src_port, true);
			if (rx_state == NULL) {
				debug_printf("Error creating RX state!");
				destroy_send_queue(session->send_queue);
				free(session->send_queue);
				free(session);
				return;
			}
			session->rx_state = rx_state;

			rx_handle_initial(server, rx_state, parsed_pkt, pkt_received_at,
							  buf, payload, len);
			rx_send_cts_ack(server, rx_state);
			session->state = SESSION_STATE_RUNNING_DATA;

		} else {
			// Index transferred separately
			struct receiver_state *rx_state =
				make_rx_state(session, parsed_pkt, src_port, false);
			if (rx_state == NULL) {
				debug_printf("Error creating RX state!");
				destroy_send_queue(session->send_queue);
				free(session->send_queue);
				free(session);
				return;
			}
			session->rx_state = rx_state;

			rx_handle_initial(server, rx_state, parsed_pkt, pkt_received_at,
							  buf, payload, len);
			session->state = SESSION_STATE_RUNNING_IDX;
		}
		server->sessions_rx[rx_slot] = session;
	}
}

// Send the given control packet via the server's control socket.
static void send_control_pkt(struct hercules_server *server,
							 struct hercules_session *session,
							 struct hercules_control_packet *control_pkt,
							 struct hercules_path *path,
                             u16 src_port,
							 bool is_index_transfer) {
	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path->header.header, path->headerlen);

	u8 flag = 0;
	if (is_index_transfer) {
		flag |= PKT_FLAG_IS_INDEX;
	}
	stitch_src_port(path, src_port, buf);
	fill_rbudp_pkt(
		rbudp_pkt, UINT_MAX, PCC_NO_PATH, flag, 0, (char *)control_pkt,
		sizeof(control_pkt->type) + ack__len(&control_pkt->payload.ack),
		path->payloadlen);
	stitch_checksum(path, path->header.checksum, buf);

	send_eth_frame(server, path, buf);
	atomic_fetch_add(&session->tx_npkts, 1);
}

// Send as many ACK packets as necessary to convey all received packet ranges
static void rx_send_acks(struct hercules_server *server, struct receiver_state *rx_state, bool is_index_transfer)
{
	struct hercules_path path;
	if(!rx_get_reply_path(rx_state, &path)) {
		debug_printf("no reply path");
		return;
	}
	// XXX: could write ack payload directly to buf, but
	// doesnt work nicely with existing fill_rbudp_pkt helper.
	struct hercules_control_packet control_pkt = {
			.type = CONTROL_PACKET_TYPE_ACK,
	};

	const size_t max_entries = ack__max_num_entries(path.payloadlen - rbudp_headerlen - sizeof(control_pkt.type));

	// send an empty ACK to keep connection alive until first packet arrives
	/* debug_printf("starting ack at %u", rx_state->next_chunk_to_ack); */
	u32 curr =
		fill_ack_pkt(rx_state, rx_state->next_chunk_to_ack,
					 &control_pkt.payload.ack, max_entries, is_index_transfer);
	send_control_pkt(server, rx_state->session, &control_pkt, &path,
					 rx_state->src_port, is_index_transfer);
	unsigned pkts = 1;
	for (; curr < rx_state->total_chunks && pkts < 5;) {
		curr = fill_ack_pkt(rx_state, curr, &control_pkt.payload.ack, max_entries,
							is_index_transfer);
		if (control_pkt.payload.ack.num_acks == 0) break;
		send_control_pkt(server, rx_state->session, &control_pkt, &path,
						 rx_state->src_port, is_index_transfer);
		pkts++;
	}
	rx_state->next_chunk_to_ack = curr;
	if (control_pkt.payload.ack.num_acks == 0 ||
		curr > rx_state->received_chunks.max_set) {
		rx_state->next_chunk_to_ack = 0;
	}
	/* debug_printf("packets in ack batch: %u", pkts); */
}


static void rx_send_path_nacks(struct hercules_server *server, struct receiver_state *rx_state, struct receiver_state_per_path *path_state, u8 path_idx, u64 time, u32 nr, bool is_index_transfer)
{
	struct hercules_path path;
	if(!rx_get_reply_path(rx_state, &path)) {
		debug_printf("no reply path");
		return;
	}

	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path.header.header, path.headerlen);

	// XXX: could write ack payload directly to buf, but
	// doesnt work nicely with existing fill_rbudp_pkt helper.
	struct hercules_control_packet control_pkt = {
			.type = CONTROL_PACKET_TYPE_NACK,
	};
	const size_t max_entries = ack__max_num_entries(path.payloadlen - rbudp_headerlen - sizeof(control_pkt.type));
	sequence_number nack_end = path_state->nack_end;
	//sequence_number start = nack_end;
	bool sent = false;
	pthread_spin_lock(&path_state->seq_rcvd.lock);
	asm volatile("":::"memory"); // XXX why is this here?
	for(u32 curr = path_state->nack_end; curr < path_state->seq_rcvd.num;) {
		// Data to send
		curr = fill_nack_pkt(curr, &control_pkt.payload.ack, max_entries, &path_state->seq_rcvd);
		if(has_more_nacks(curr, &path_state->seq_rcvd)) {
			control_pkt.payload.ack.max_seq = 0;
		} else {
			control_pkt.payload.ack.max_seq = path_state->seq_rcvd.max_set;
		}
		if(control_pkt.payload.ack.num_acks == 0 && sent) break;
		sent = true; // send at least one packet each round

		control_pkt.payload.ack.ack_nr = nr;
		control_pkt.payload.ack.timestamp = time;

		if(control_pkt.payload.ack.num_acks != 0) {
			nack_end = control_pkt.payload.ack.acks[control_pkt.payload.ack.num_acks - 1].end;
		}
		u8 flag = 0;
		if (is_index_transfer) {
			flag |= PKT_FLAG_IS_INDEX;
		}
		stitch_src_port(&path, rx_state->src_port, buf);
		fill_rbudp_pkt(rbudp_pkt, UINT_MAX, path_idx, flag, 0, (char *)&control_pkt,
		               sizeof(control_pkt.type) + ack__len(&control_pkt.payload.ack), path.payloadlen);
		stitch_checksum(&path, path.header.checksum, buf);

		send_eth_frame(server, &path, buf);
		atomic_fetch_add(&rx_state->session->tx_npkts, 1);
	}
	asm volatile("":::"memory"); // XXX why is this here?
	pthread_spin_unlock(&path_state->seq_rcvd.lock);
	path_state->nack_end = nack_end;
}

// sends the NACKs used for congestion control by the sender
static void rx_send_nacks(struct hercules_server *server, struct receiver_state *rx_state, u64 time, u32 nr, bool is_index_transfer)
{
	u8 num_paths = atomic_load(&rx_state->num_tracked_paths);
	for(u8 p = 0; p < num_paths; p++) {
		rx_send_path_nacks(server, rx_state, &rx_state->path_state[p], p, time, nr, is_index_transfer);
	}
}

/// SENDER
static inline bool tx_acked_all(const struct sender_state *tx_state) {
	return tx_state->acked_chunks.num_set == tx_state->total_chunks;
}

static inline bool tx_acked_all_index(const struct sender_state *tx_state) {
	return tx_state->acked_chunks_index.num_set == tx_state->index_chunks;
}

// Submitting the frames to the TX ring does not mean they will be sent immediately,
// this forces all submitted packets to be sent so we can get the frames back
static void kick_tx(struct hercules_server *server, struct xsk_socket_info *xsk)
{
	int ret;
	do {
		ret = sendto(xsk_socket__fd(xsk->xsk), NULL, 0, MSG_DONTWAIT, NULL, 0);
	} while(ret < 0 && errno == EAGAIN);

	if(ret < 0 && errno != ENOBUFS && errno != EBUSY) {
		exit_with_error(server, errno);
	}
}

static void kick_all_tx(struct hercules_server *server, struct hercules_interface *iface)
{
	for(u32 s = 0; s < iface->num_sockets; s++) {
		kick_tx(server, iface->xsks[s]);
	}
}

static void kick_tx_server(struct hercules_server *server){

	for (int i = 0; i < server->num_ifaces; i++){
		kick_all_tx(server, &server->ifaces[i]);
	}
}

static void tx_register_acks(const struct rbudp_ack_pkt *ack, struct sender_state *tx_state)
{
	for(uint16_t e = 0; e < ack->num_acks; ++e) {
		const u32 begin = ack->acks[e].begin;
		const u32 end = ack->acks[e].end;
		if(begin >= end || end > tx_state->acked_chunks.num) {
			return; // Abort
		}
		for(u32 i = begin; i < end; ++i) { // XXX: this can *obviously* be optimized
			bitset__set(&tx_state->acked_chunks, i); // don't need thread-safety here, all updates in same thread
		}
	}
}

static void tx_register_acks_index(const struct rbudp_ack_pkt *ack, struct sender_state *tx_state)
{
	for(uint16_t e = 0; e < ack->num_acks; ++e) {
		const u32 begin = ack->acks[e].begin;
		const u32 end = ack->acks[e].end;
		if(begin >= end || end > tx_state->acked_chunks_index.num) {
			return; // Abort
		}
		for(u32 i = begin; i < end; ++i) { // XXX: this can *obviously* be optimized
			bitset__set(&tx_state->acked_chunks_index, i); // don't need thread-safety here, all updates in same thread
		}
	}
}

// Pop entries from completion ring and store them in umem->available_frames.
static void pop_completion_ring(struct hercules_server *server, struct xsk_umem_info *umem)
{
	u32 idx;
	u32 entries = xsk_ring_cons__peek(&umem->cq, INT32_MAX, &idx);
	if(entries > 0) {
		u16 num = frame_queue__prod_reserve(&umem->available_frames, entries);
		if(num < entries) { // there are less frames in the loop than the number of slots in frame_queue
			debug_printf("trying to push %u frames, only got %d slots in frame_queue", entries, num);
			exit_with_error(server, EINVAL);
		}
		for(u16 i = 0; i < num; i++) {
			frame_queue__prod_fill(&umem->available_frames, i, *xsk_ring_cons__comp_addr(&umem->cq, idx + i));
		}
		frame_queue__push(&umem->available_frames, num);
		xsk_ring_cons__release(&umem->cq, entries);
	}
}

static inline void pop_completion_rings(struct hercules_server *server)
{
	for(int i = 0; i < server->num_ifaces; i++) {
		pop_completion_ring(server, server->ifaces[i].umem);
	}
}

static bool tx_register_nacks(const struct rbudp_ack_pkt *nack, struct ccontrol_state *cc_state)
{
	pthread_spin_lock(&cc_state->lock);
	atomic_store(&cc_state->mi_seq_max, umax32(atomic_load(&cc_state->mi_seq_max), nack->max_seq));
	cc_state->num_nack_pkts++;
	u32 counted = 0;
	bool range_ok = true;
	for(uint16_t e = 0; e < nack->num_acks; ++e) {
		u32 begin = nack->acks[e].begin;
		u32 end = nack->acks[e].end;
		cc_state->mi_seq_min = umin32(cc_state->mi_seq_min, begin);
		atomic_store(&cc_state->mi_seq_max_rcvd, umax32(atomic_load(&cc_state->mi_seq_max_rcvd), end));
		begin = umax32(begin, cc_state->mi_seq_start);
		u32 seq_end = atomic_load(&cc_state->mi_seq_end);
		if(seq_end != 0) {
			end = umin32(end, seq_end);
		}
		if(begin >= end) {
			continue;
		}
		counted += end - begin;
		cc_state->num_nacks += end - begin;
		begin -= cc_state->mi_seq_start;
		end -= cc_state->mi_seq_start;
		if(end >= cc_state->mi_nacked.num) {
			// If this is triggered frequently, we probably have a wrong RTT for
			// this path and should resend an initial packet to get a new
			// measurement
			range_ok = false;
			fprintf(stderr,
					"Cannot track NACK! Out of range: nack end = %d >= bitset "
					"size %d\n",
					end, cc_state->mi_nacked.num);
		}
		end = umin32(end, cc_state->mi_nacked.num);
		for(u32 i = begin; i < end; ++i) { // XXX: this can *obviously* be optimized
			bitset__set(&cc_state->mi_nacked, i); // don't need thread-safety here, all updates in same thread
		}
	}
	pthread_spin_unlock(&cc_state->lock);
	return range_ok;
}

static void tx_send_initial(struct hercules_server *server,
							struct hercules_session *session,
							const struct hercules_path *path, u8 path_index,
							unsigned long timestamp, bool set_return_path,
							bool new_transfer) {
	debug_printf("Sending initial");
	struct sender_state *tx_state = session->tx_state;
	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path->header.header, path->headerlen);

	u8 flags = 0;
	if (set_return_path) {
		flags |= HANDSHAKE_FLAG_SET_RETURN_PATH;
	}
	if (new_transfer) {
		flags |= HANDSHAKE_FLAG_NEW_TRANSFER;
	}

	struct hercules_control_packet pld = {
		.type = CONTROL_PACKET_TYPE_INITIAL,
		.payload.initial =
			{
				.filesize = tx_state->filesize,
				.chunklen = tx_state->chunklen,
				.timestamp = timestamp,
				.path_index = path_index,
				.flags = flags,
				.index_len = tx_state->index_size,
			},
	};
	// Using sizeof(pld) would give fewer bytes than actually available due
	// to the union in struct hercules_control_packet
	u64 initial_pl_size = sizeof(pld.type) + sizeof(pld.payload.initial);

	// Only include directory index in the very first HS packet
	if (new_transfer) {
		u64 index_bytes_available = path->payloadlen - initial_pl_size;

		debug_printf("bytes for index: %lld, size %ld", index_bytes_available,
					 tx_state->index_size);
		if (tx_state->index_size > index_bytes_available) {
			// Index won't fit, will be transferred separately
			debug_printf("index too long for HS packet!");
			pld.payload.initial.flags |= HANDSHAKE_FLAG_INDEX_FOLLOWS;
			tx_state->needs_index_transfer = true;
		} else {
			// Index is small enough to fit in the HS packet, include it
			debug_printf("Index contained in HS packet");
			memcpy(pld.payload.initial.index, tx_state->index, tx_state->index_size);
			initial_pl_size += tx_state->index_size;
		}
	}
	stitch_src_port(path, tx_state->src_port, buf);
	stitch_dst_port(path, session->peer.port, buf);
	fill_rbudp_pkt(rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&pld,
				   initial_pl_size, path->payloadlen);
	stitch_checksum_with_dst(path, path->header.checksum, buf);

	send_eth_frame(server, path, buf);
	atomic_fetch_add(&session->tx_npkts, 1);
	session->last_pkt_sent = timestamp;
}

static void tx_send_rtt(struct hercules_server *server,
						struct hercules_session *session,
						const struct hercules_path *path, u64 timestamp) {
	debug_printf("Sending RTT packet");
	struct sender_state *tx_state = session->tx_state;
	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path->header.header, path->headerlen);

	struct hercules_control_packet pld = {
		.type = CONTROL_PACKET_TYPE_RTT,
	};

	stitch_src_port(path, tx_state->src_port, buf);
	stitch_dst_port(path, session->peer.port, buf);
	fill_rbudp_pkt(rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&pld,
				   sizeof(pld.type), path->payloadlen);
	stitch_checksum_with_dst(path, path->header.checksum, buf);

	send_eth_frame(server, path, buf);
	atomic_fetch_add(&session->tx_npkts, 1);
	session->last_pkt_sent = timestamp;
}

static void tx_send_error(struct hercules_server *server,
						struct hercules_session *session) {
	/* debug_printf("Sending error packet"); */
	if (!session->tx_state || !session->tx_state->pathset || session->tx_state->pathset->n_paths == 0) {
		return;
	}
	/* debug_printf("Current state: %d, err %d", session->state, session->error); */
	const struct hercules_path *path = &session->tx_state->pathset->paths[0];

	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path->header.header, path->headerlen);

	struct hercules_control_packet pld = {
		.type = CONTROL_PACKET_TYPE_ERR,
		.payload.err = {session->error},
	};

	stitch_src_port(path, session->tx_state->src_port, buf);
	stitch_dst_port(path, session->peer.port, buf);
	fill_rbudp_pkt(rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&pld,
				   sizeof(pld), path->payloadlen);
	stitch_checksum_with_dst(path, path->header.checksum, buf);

	send_eth_frame(server, path, buf);
	atomic_fetch_add(&session->tx_npkts, 1);
}

static void rx_send_error(struct hercules_server *server,
						struct hercules_session *session) {
	/* debug_printf("Sending error packet"); */
	if (!session->rx_state) {
		return;
	}
	struct hercules_path path;
	if(!rx_get_reply_path(session->rx_state, &path)) {
		debug_printf("no reply path");
		return;
	}

	char buf[HERCULES_MAX_PKTSIZE];
	void *rbudp_pkt = mempcpy(buf, path.header.header, path.headerlen);

	struct hercules_control_packet pld = {
		.type = CONTROL_PACKET_TYPE_ERR,
		.payload.err = {session->error},
	};

	stitch_src_port(&path, session->rx_state->src_port, buf);
	fill_rbudp_pkt(rbudp_pkt, UINT_MAX, PCC_NO_PATH, 0, 0, (char *)&pld,
				   sizeof(pld), path.payloadlen);
	stitch_checksum(&path, path.header.checksum, buf);

	send_eth_frame(server, &path, buf);
	atomic_fetch_add(&session->tx_npkts, 1);
}

static void rate_limit_tx(struct sender_state *tx_state)
{
	if(tx_state->prev_tx_npkts_queued + RATE_LIMIT_CHECK > tx_state->tx_npkts_queued)
		return;

	u64 now = get_nsecs();
	u64 dt = now - tx_state->prev_rate_check;

	u64 d_npkts = tx_state->tx_npkts_queued - tx_state->prev_tx_npkts_queued;

	dt = umin64(dt, 1);
	u32 tx_pps = d_npkts * 1.e9 / dt;

	if(tx_pps > tx_state->rate_limit) {
		u64 min_dt = (d_npkts * 1.e9 / tx_state->rate_limit);

		tx_state->rate_limit_wait_until = tx_state->prev_rate_check + min_dt;
	}

	tx_state->prev_rate_check = now;
	tx_state->prev_tx_npkts_queued = tx_state->tx_npkts_queued;
}

void send_path_handshakes(struct hercules_server *server,
						  struct sender_state *tx_state,
						  struct path_set *pathset) {
	u64 now = get_nsecs();
	for (u32 p = 0; p < pathset->n_paths; p++) {
		struct hercules_path *path = &pathset->paths[p];
		if (path->enabled) {
			u64 handshake_at = atomic_load(&path->next_handshake_at);
			if (handshake_at < now) {
				if (atomic_compare_exchange_strong(
						&path->next_handshake_at, &handshake_at,
						now + PATH_HANDSHAKE_TIMEOUT_NS)) {
					debug_printf("sending hs on path %d", p);
					tx_send_initial(server, tx_state->session, path, p, now,
									false, false);
				}
			}
		}
	}
}

static void claim_tx_frames(struct hercules_server *server, struct hercules_interface *iface, u64 *addrs, size_t num_frames)
{
	pthread_spin_lock(&iface->umem->frames_lock);
	size_t reserved = frame_queue__cons_reserve(&iface->umem->available_frames, num_frames);
	while(reserved != num_frames) {
		// When we're not getting any frames, we might need to...
		kick_all_tx(server, iface);
		reserved = frame_queue__cons_reserve(&iface->umem->available_frames, num_frames);
	}

	for(size_t i = 0; i < num_frames; i++) {
		addrs[i] = frame_queue__cons_fetch(&iface->umem->available_frames, i);
		/* debug_printf("claimed frame %p", addrs[i]); */
	}
	frame_queue__pop(&iface->umem->available_frames, num_frames);
	pthread_spin_unlock(&iface->umem->frames_lock);
}

static struct xdp_desc *prepare_frame(struct xsk_socket_info *xsk, u64 addr, u32 prod_tx_idx)
{
	struct xdp_desc *tx_desc = xsk_ring_prod__tx_desc(&xsk->tx, prod_tx_idx);
	tx_desc->addr = addr;
	tx_desc->len = 0;
	tx_desc->options = 0;
	return tx_desc;
}

#ifdef RANDOMIZE_FLOWID
static _Atomic short flowIdCtr = 0;
#endif
#ifdef RANDOMIZE_UNDERLAY_SRC
static _Atomic short src_port_ctr = 0;
#endif

static inline void tx_handle_send_queue_unit_for_iface(
	struct sender_state *tx_state, struct xsk_socket_info *xsk, int ifid,
	u64 frame_addrs[3*SEND_QUEUE_ENTRIES_PER_UNIT], struct send_queue_unit *unit,
	u32 thread_id, bool is_index_transfer, int frames_per_chunk) {
	u32 num_chunks_in_unit = 0;
	struct path_set *pathset = pathset_read(tx_state, thread_id);
	for (u32 i = 0; i < SEND_QUEUE_ENTRIES_PER_UNIT; i++) {
		if (unit->paths[i] == UINT8_MAX) {
			break;
		}
		// Path idx may be larger if paths changed in meantime
		if (unit->paths[i] < pathset->n_paths) {
			struct hercules_path *path = &pathset->paths[unit->paths[i]];
			if (path->ifid == ifid) {
				num_chunks_in_unit++;
			}
		}
	}

	u32 idx;
	u32 to_reserve = num_chunks_in_unit * frames_per_chunk;
	if (xsk_ring_prod__reserve(&xsk->tx, to_reserve, &idx) !=
		to_reserve) {
		// As there are fewer frames in the loop than slots in the TX ring, this
		// should not happen
		exit_with_error(NULL, EINVAL);
	}

	int current_frame = 0;
	for (u32 i = 0; i < SEND_QUEUE_ENTRIES_PER_UNIT; i++) {
		if (unit->paths[i] == UINT8_MAX) {
			break;
		}
		// This can happen if the pathset changed between now and when this unit
		// was created
		if (unit->paths[i] >= pathset->n_paths) {
			// XXX We need to send something (to put the frame back on the tx
			// ring), so pick path 0. This could cause us to briefly exceed the
			// path's rate limit.
			unit->paths[i] = 0;
		}
		const struct hercules_path *path = &pathset->paths[unit->paths[i]];
		if (path->ifid != ifid) {
			continue;
		}
		u32 chunk_idx = unit->chunk_idx[i];
		if (!is_index_transfer && chunk_idx >= tx_state->total_chunks) {
			// Since we use the same send queue for both index and data
			// transfer, we don't know which one the dequeued chunk idx refers
			// to. This is only a problem right after the swap from index to
			// data transfer (when there might still be items in the send queue
			// that refer to the index transfer even though we've moved on) and
			// there are more index than data packets.
			// We need to send something though, since we've allocated the frame
			// already, so we just pretend it's chunk 0.
			debug_printf("Chunk idx too large, index leftover?");
			chunk_idx = 0;
		}
		const size_t chunk_start = (size_t)chunk_idx * tx_state->chunklen;
		size_t len =
			umin64(tx_state->chunklen, tx_state->filesize - chunk_start);
		if (is_index_transfer) {
			len =
				umin64(tx_state->chunklen, tx_state->index_size - chunk_start);
		}

		struct xdp_desc *tx_descs[3] = {NULL, NULL, NULL};
		void *frames_data[3] = {NULL, NULL, NULL};
		for (int i = 0; i < frames_per_chunk; i++){
			/* debug_printf("using frame %p", frame_addrs[current_frame]); */
			tx_descs[i] = prepare_frame(xsk, frame_addrs[current_frame], idx+current_frame);
			frames_data[i] = xsk_umem__get_data(xsk->umem->buffer, frame_addrs[current_frame]);
			frame_addrs[current_frame] = -1;
			current_frame++;
		}
		void *pkt = frames_data[0];

		u8 track_path = PCC_NO_PATH;  // put path_idx iff PCC is enabled
		sequence_number seqnr = 0;
		if (path->cc_state != NULL) {
			track_path = unit->paths[i];
			seqnr = atomic_fetch_add(&path->cc_state->last_seqnr, 1);
		}
		u8 flags = 0;
		char *payload = tx_state->mem;
		if (is_index_transfer) {
			flags |= PKT_FLAG_IS_INDEX;
			payload = tx_state->index;
		}

		fill_pkt_multibuf(frames_data, tx_descs, chunk_idx, track_path, flags, seqnr,
						  payload + chunk_start, len, path);
		stitch_dst_port(path, tx_state->session->peer.port, pkt);
		stitch_src_port(path, tx_state->src_port, pkt);
#ifdef RANDOMIZE_FLOWID
		short *flowId = (short *)&(
			(char *)pkt)[44];  // ethernet hdr (14), ip hdr (20), udp hdr (8),
							   // offset of flowId in scion hdr
		// XXX ^ ignores first 4 bits of flowId
		*flowId = atomic_fetch_add(&flowIdCtr, 1);
#endif
#ifdef RANDOMIZE_UNDERLAY_SRC
		short *src_port =
			(short *)&((char *)pkt)[34];  // Ethernet (14) + IP (20), src port
										  // is first 2 bytes of udp header
		*src_port = atomic_fetch_add(&src_port_ctr, 1);
#endif
		stitch_checksum_with_dst_multibuf(path, path->header.checksum, frames_data,
										  tx_descs);
	}
	xsk_ring_prod__submit(&xsk->tx, to_reserve);
}

static inline void tx_handle_send_queue_unit(
	struct hercules_server *server, struct sender_state *tx_state,
	struct xsk_socket_info *xsks[],
	u64 frame_addrs[server->num_ifaces][SEND_QUEUE_ENTRIES_PER_UNIT*3],
	struct send_queue_unit *unit, u32 thread_id, bool is_index_transfer, int frames_per_chunk) {
	for (int i = 0; i < server->num_ifaces; i++) {
		tx_handle_send_queue_unit_for_iface(
			tx_state, xsks[i], server->ifaces[i].ifid, frame_addrs[i], unit,
			thread_id, is_index_transfer, frames_per_chunk);
	}
}

static void produce_batch(struct hercules_server *server,
						  struct hercules_session *session, const u8 path,
						  const u32 *chunks, u32 num_chunks) {
	u32 chk;
	u32 num_chunks_in_unit;
	struct send_queue_unit *unit = NULL;
	for(chk = 0; chk < num_chunks; chk++) {
		if (!(session_state_is_running(session->state))){
			return;
		}
		if(unit == NULL) {
			unit = send_queue_reserve(session->send_queue);
			num_chunks_in_unit = 0;
			if(unit == NULL) {
				// send_queue is full, make sure that the frame_queue does not drain in the meantime
				for(int i = 0; i < server->num_ifaces; i++) {
					pop_completion_ring(server, server->ifaces[i].umem);
				}
				chk--; // retry with same chunk
				continue;
			}
		}

		unit->paths[num_chunks_in_unit] = path;
		unit->chunk_idx[num_chunks_in_unit] = chunks[chk];

		num_chunks_in_unit++;
		if(num_chunks_in_unit == SEND_QUEUE_ENTRIES_PER_UNIT || chk == num_chunks - 1) {
			if(num_chunks_in_unit < SEND_QUEUE_ENTRIES_PER_UNIT) {
				unit->paths[num_chunks_in_unit] = UINT8_MAX;
			}
			send_queue_push(session->send_queue);
			unit = NULL;
		}
	}
}

static inline void allocate_tx_frames(struct hercules_server *server,
									  u64 frame_addrs[server->num_ifaces][3*SEND_QUEUE_ENTRIES_PER_UNIT],
									  int num_chunks,
									  int frames_per_chunk)
{
	for(int i = 0; i < server->num_ifaces; i++) {
		int num_frames = num_chunks * frames_per_chunk;
		claim_tx_frames(server, &server->ifaces[i], (u64 *)&(frame_addrs[i]), num_frames);
	}
}

// Compute rate limit for the path currently marked active
static u32 compute_max_chunks_current_path(struct path_set *pathset) {
	u32 allowed_chunks = 0;
	u64 now = get_nsecs();

	struct hercules_path *path = &pathset->paths[pathset->path_index];
	if (!path->enabled) {
		return 0;  // if a receiver does not have any enabled paths, we can
				   // actually end up here ... :(
	}

	if (path->cc_state) {	// use PCC
		struct ccontrol_state *cc_state = path->cc_state;
		allowed_chunks =
			umin32(BATCH_SIZE, ccontrol_can_send_npkts(cc_state, now));
	} else {  // no path-based limit
		allowed_chunks = BATCH_SIZE;
	}
	return allowed_chunks;
}

// Mark the next available path as active
static void iterate_paths(struct path_set *pathset) {
	if (pathset->n_paths == 0) {
		return;
	}
	u32 prev_path_index =
		pathset->path_index;  // we need this to break the loop if all paths
							  // are disabled
	if (prev_path_index >= pathset->n_paths) {
		prev_path_index = 0;
	}
	do {
		pathset->path_index = (pathset->path_index + 1) % pathset->n_paths;
	} while (!pathset->paths[pathset->path_index].enabled &&
			 pathset->path_index != prev_path_index);
}

static void terminate_cc(struct path_set *pathset) {
	for (u32 i = 0; i < pathset->n_paths; i++) {
		terminate_ccontrol(pathset->paths[i].cc_state);
	}
}

static void kick_cc(struct sender_state *tx_state, struct path_set *pathset) {
	if (tx_state->finished) {
		return;
	}
	for (u32 p = 0; p < pathset->n_paths; p++) {
		kick_ccontrol(pathset->paths[p].cc_state);
	}
}
// Select batch of un-ACKed chunks for (re)transmit:
// Batch ends if an un-ACKed chunk is encountered for which we should keep
// waiting a bit before retransmit.
//
// If a chunk can not yet be sent, because we need to wait for an ACK, wait_until
// is set to the timestamp by which that ACK should arrive. Otherwise, wait_until
// is not modified.
static u32 prepare_rcvr_chunks(struct sender_state *tx_state, u32 rcvr_idx, u32 *chunks, const u64 now,
                               u64 *wait_until, u32 num_chunks, bool is_index_transfer)
{
	u32 num_chunks_prepared = 0;
	u32 chunk_idx = tx_state->prev_chunk_idx;
	for(; num_chunks_prepared < num_chunks; num_chunks_prepared++) {
		u32 total_chunks;
		if (is_index_transfer) {
			chunk_idx =
				bitset__scan_neg(&tx_state->acked_chunks_index, chunk_idx);
			total_chunks = tx_state->index_chunks;
		} else {
			chunk_idx = bitset__scan_neg(&tx_state->acked_chunks, chunk_idx);
			total_chunks = tx_state->total_chunks;
		}
		if (chunk_idx == total_chunks) {
			// switch round for this receiver:
			debug_printf("Receiver %d switches to next round", rcvr_idx);

			chunk_idx = 0;
			tx_state->prev_round_start = tx_state->prev_round_end;
			tx_state->prev_round_end = get_nsecs();
			u64 prev_round_dt = tx_state->prev_round_end - tx_state->prev_round_start;
			tx_state->prev_slope = (prev_round_dt + tx_state->total_chunks - 1) / tx_state->total_chunks; // round up
			tx_state->ack_wait_duration = 3 * (ACK_RATE_TIME_MS * 1000000UL + tx_state->handshake_rtt);
			break;
		}

		const u64 prev_transmit = umin64(tx_state->prev_round_start + tx_state->prev_slope * chunk_idx, tx_state->prev_round_end);
		const u64 ack_due = prev_transmit + tx_state->ack_wait_duration; // 0 for first round
		if(now >= ack_due) { // add the chunk to the current batch
			*chunks = chunk_idx++;
			chunks++;
		} else { // no chunk to send - skip this receiver in the current batch
			(*wait_until) = ack_due;
			break;
		}
	}
	tx_state->prev_chunk_idx = chunk_idx;
	return num_chunks_prepared;
}

// Initialise new sender state. Returns null in case of error.
static struct sender_state *init_tx_state(struct hercules_session *session,
										  size_t filesize, int chunklen,
										  char *index, size_t index_size,
										  int max_rate_limit, char *mem,
										  struct hercules_path *paths,
										  const int num_paths, u32 num_threads,
										  u16 src_port) {
	u64 total_chunks = (filesize + chunklen - 1) / chunklen;
	if (total_chunks >= UINT_MAX) {
		fprintf(stderr,
				"File too big, not enough chunks available (chunks needed: "
				"%llu, chunks available: %u)\n",
				total_chunks, UINT_MAX - 1);
		return NULL;
	}

	u64 chunks_for_index = (index_size + chunklen - 1) / chunklen;
	if (chunks_for_index >= UINT_MAX) {
		fprintf(stderr,
				"Index too big, not enough chunks available (chunks needed: "
				"%llu, chunks available: %u)\n",
				chunks_for_index, UINT_MAX - 1);
		return NULL;
	}

	struct sender_state *tx_state = calloc(1, sizeof(*tx_state));
	if (tx_state == NULL) {
		return NULL;
	}
	tx_state->session = session;
	tx_state->filesize = filesize;
	tx_state->chunklen = chunklen;
	tx_state->total_chunks = total_chunks;
	tx_state->index_chunks = chunks_for_index;
	tx_state->index_size = index_size;
	tx_state->mem = mem;
	tx_state->index = index;
	tx_state->rate_limit = max_rate_limit;
	tx_state->start_time = 0;
	tx_state->end_time = 0;
	tx_state->handshake_rtt = 0;
	tx_state->src_port = src_port;

	bitset__create(&tx_state->acked_chunks, tx_state->total_chunks);
	bitset__create(&tx_state->acked_chunks_index, chunks_for_index);

	struct path_set *pathset = calloc(1, sizeof(*tx_state->pathset));
	if (pathset == NULL) {
		bitset__destroy(&tx_state->acked_chunks);
		bitset__destroy(&tx_state->acked_chunks_index);
		free(tx_state);
		return NULL;
	}
	pathset->n_paths = num_paths;
	pathset->path_index = 0;
	memcpy(pathset->paths, paths, sizeof(*paths) * num_paths);
	tx_state->pathset = pathset;

	// tx_p uses index 0, tx_send_p threads start at index 1
	int err = posix_memalign((void **)&tx_state->epochs, CACHELINE_SIZE,
							 sizeof(*tx_state->epochs) * (num_threads + 1));
	if (err != 0) {
		bitset__destroy(&tx_state->acked_chunks);
		bitset__destroy(&tx_state->acked_chunks_index);
		free(pathset);
		free(tx_state);
		return NULL;
	}
	memset(tx_state->epochs, 0, sizeof(*tx_state->epochs) * (num_threads + 1));
	tx_state->next_epoch = 1;

	return tx_state;
}

// Used when switching from index to data transfer phase.
static void reset_tx_state(struct sender_state *tx_state) {
	tx_state->finished = false;
	tx_state->prev_chunk_idx = 0;
}

// (Re)send HS if needed
static void tx_retransmit_initial(struct hercules_server *server, int s,
								  u64 now) {
	struct hercules_session *session_tx = server->sessions_tx[s];
	if (session_tx && session_tx->state == SESSION_STATE_PENDING) {
		if (now > session_tx->last_pkt_sent + session_hs_retransmit_interval) {
			struct sender_state *tx_state = session_tx->tx_state;
			struct path_set *pathset = tx_state->pathset;
			// We always use the first path as the return path
			tx_send_initial(server, session_tx, &pathset->paths[0], 0, now,
							true, true);
		}
	}
}

static void tx_handle_hs_confirm(struct hercules_server *server,
								 struct rbudp_initial_pkt *parsed_pkt,
								 u16 pkt_dst_port, u8 pkt_path_idx,
								 struct hercules_app_addr *pkt_src) {
	struct hercules_session *session_tx =
		lookup_session_tx(server, pkt_dst_port);
	if (session_tx != NULL && session_tx->state == SESSION_STATE_PENDING) {
		// This is a reply to the very first packet and confirms connection
		// setup
#ifdef CHECK_SRC_ADDRESS
		if (pkt_src->ia != session_tx->peer.ia ||
			pkt_src->ip != session_tx->peer.ip) {
			// Intentionally not checking the port here, this is the packet that
			// informs us about the peer's port
			debug_printf(
				"Incorrect IA or IP in packet: Want %llx %x, have %llx %x",
				session_tx->peer.ia, session_tx->peer.ip, pkt_src->ia,
				pkt_src->ip);
			return;
		}
#endif
		struct sender_state *tx_state = session_tx->tx_state;
		if (!(parsed_pkt->flags & HANDSHAKE_FLAG_NEW_TRANSFER)) {
			debug_printf("Handshake did not have correct flag set");
			return;
		}
		struct path_set *pathset = tx_state->pathset;
		u64 now = get_nsecs();
		tx_state->start_time = now;
		session_tx->peer.port = pkt_src->port;
		tx_send_rtt(server, session_tx, &pathset->paths[0], now);
		debug_printf("Updating peer port for this session to %u",
					 ntohs(pkt_src->port));
		if (server->config.enable_pcc) {
			tx_state->handshake_rtt = now - parsed_pkt->timestamp;
			for (u32 i = 0; i < pathset->n_paths; i++) {
				pathset->paths[i].cc_state = init_ccontrol_state(
					server->config.rate_limit, pathset->n_paths);
			}
			ccontrol_update_rtt(pathset->paths[0].cc_state,
								tx_state->handshake_rtt);
			// Return path is always idx 0
			debug_printf(
				"[receiver %d] [path 0] handshake_rtt: "
				"%fs, MI: %fs\n",
				0, tx_state->handshake_rtt / 1e9,
				pathset->paths[0].cc_state->pcc_mi_duration);
		}
		// make sure we later perform RTT estimation
		// on every enabled path
		pathset->paths[0].next_handshake_at =
			UINT64_MAX;	 // We just completed the HS for this path
		for (u32 p = 1; p < pathset->n_paths; p++) {
			pathset->paths[p].next_handshake_at = now;
		}
		if (tx_state->needs_index_transfer) {
			// Need to do index transfer first
			if (!(parsed_pkt->flags & HANDSHAKE_FLAG_INDEX_FOLLOWS)) {
				debug_printf("Missing flag in handshake");
				return;
			}
			session_tx->state = SESSION_STATE_RUNNING_IDX;
		} else {
			// Index transfer not needed, straight to data transfer
			session_tx->state = SESSION_STATE_WAIT_CTS;
		}
		count_received_pkt(session_tx, pkt_path_idx);
		return;
	}

	if (session_tx != NULL && session_state_is_running(session_tx->state)) {
		// This is a reply to some handshake we sent during an already
		// established session (e.g. to open a new path)
#ifdef CHECK_SRC_ADDRESS
		if (!src_matches_address(session_tx, pkt_src)) {
			debug_printf(
				"Dropping initial packet with wrong source IA/IP/Port");
			return;
		}
#endif
		struct sender_state *tx_state = session_tx->tx_state;
		struct path_set *pathset = tx_state->pathset;
		u64 now = get_nsecs();
		if (server->config.enable_pcc) {
			ccontrol_update_rtt(pathset->paths[parsed_pkt->path_index].cc_state,
								now - parsed_pkt->timestamp);
			debug_printf("[Path %d] New RTT %fs", parsed_pkt->path_index,
						 (now - parsed_pkt->timestamp) / 1e9);
		}
		pathset->paths[parsed_pkt->path_index].next_handshake_at = UINT64_MAX;

		// We have a new return path, redo handshakes on all other paths
		if (parsed_pkt->flags & HANDSHAKE_FLAG_SET_RETURN_PATH) {
			tx_send_rtt(server, session_tx, &pathset->paths[0], now);
			tx_state->handshake_rtt = now - parsed_pkt->timestamp;
			for (u32 p = 0; p < pathset->n_paths; p++) {
				if (p != parsed_pkt->path_index && pathset->paths[p].enabled) {
					pathset->paths[p].next_handshake_at = now;
					pathset->paths[p].cc_state->pcc_mi_duration = DBL_MAX;
					pathset->paths[p].cc_state->rtt = DBL_MAX;
				}
			}
		}
		count_received_pkt(session_tx, pkt_path_idx);
		return;
	}
	// In other cases we just drop the packet
	debug_printf("Dropping HS confirm packet, was not expecting one");
}

// Prepare the directory listing starting at fname
static char *prepare_dir_index(char *fname, u64 *index_size_o,
							   u64 *total_filesize_o, u64 *real_filesize_o) {
	FTS *fts = NULL;
	FTSENT *ent = NULL;
	char *fts_arg[2] = {fname, NULL};
	fts = fts_open(fts_arg, FTS_PHYSICAL, NULL);  // Don't follow symlinks
	if (fts == NULL) {
		fprintf(stderr, "Error opening %s: %s\n", fname, strerror(errno));
		return NULL;
	}

	const int stepsize = 4096;
	u64 index_cap = stepsize;
	char *index = malloc(index_cap);
	if (index == NULL) {
		fts_close(fts);
		return NULL;
	}
	u64 index_size = 0;
	u64 total_filesize = 0;	 // Since mappings must start at page boundaries the
							 // total size will likely be larger than the sum of
							 // the sizes of the individual files
	u64 real_filesize = 0;

	while ((ent = fts_read(fts)) != NULL) {
		int entry_size = sizeof(struct dir_index_entry) + ent->fts_pathlen + 1;
		if (index_size + entry_size >= index_cap) {
			char *old_index = index;
			index = realloc(index, index_cap + stepsize);
			if (index == NULL) {
				fts_close(fts);
				free(old_index);
				return NULL;
			}
			index_cap += stepsize;
		}
		struct dir_index_entry *newentry =
			(struct dir_index_entry *)(index + index_size);
		switch (ent->fts_info) {
			case FTS_F:	 // Regular file
				debug_printf("Adding file to index: %s (%ldB)", ent->fts_path,
							 ent->fts_statp->st_size);
				newentry->filesize = ent->fts_statp->st_size;
				newentry->type = INDEX_TYPE_FILE;
				newentry->path_len = ent->fts_pathlen + 1;
				strncpy((char *)newentry->path, ent->fts_path, newentry->path_len);

				index_size += entry_size;
				total_filesize += ROUND_UP_PAGESIZE(newentry->filesize);
				real_filesize += newentry->filesize;
				break;

			case FTS_D:	 // Directory
				debug_printf("Adding directory to index: %s", ent->fts_path);
				newentry->filesize = 0;
				newentry->type = INDEX_TYPE_DIR;
				newentry->path_len = ent->fts_pathlen + 1;
				strncpy((char *)newentry->path, ent->fts_path, newentry->path_len);
				index_size += entry_size;
				break;
			default:
				fprintf(stderr,
						"!> Skipping %s, not a regular file or directory\n",
						ent->fts_path);
				break;
		}
	}
	fts_close(fts);
	*index_size_o = index_size;
	*total_filesize_o = total_filesize;
	*real_filesize_o = real_filesize;
	return index;
}

// Map the provided file into memory for reading. Returns pointer to the mapped
// area, or null on error.
static char *tx_mmap(char *fname, char *dstname, size_t *filesize,
					 void **index_o, u64 *index_size_o) {
	u64 index_size;
	u64 total_filesize;
	u64 real_filesize;
	char *index =
		prepare_dir_index(fname, &index_size, &total_filesize, &real_filesize);
	if (index == NULL) {
		return NULL;
	}
	debug_printf("total filesize %llu", total_filesize);
	debug_printf("real filesize %llu", real_filesize);
	debug_printf("total entry size %llu", index_size);

	char *mem = mmap(NULL, total_filesize, PROT_NONE,
					 MAP_PRIVATE | MAP_ANON
	#ifdef PCC_BENCH
						 | MAP_POPULATE
	#endif
					 ,
					 0, 0);
	if (mem == MAP_FAILED) {
		free(index);
		return NULL;
	}

	// Now we go over the directory tree we just generated and
	// - Map the files
	// - Generate a directory index for the receiver (with the source path
	// replaced by the destination path)
	const int stepsize = 4096;
	u64 dst_index_cap = stepsize;
	u64 dst_index_size = 0;
	char *dst_index = malloc(dst_index_cap);
	if (dst_index == NULL) {
		int ret = munmap(mem, total_filesize);
		if (ret) {
			fprintf(stderr, "munmap failure!\n");
			exit_with_error(NULL, errno);
		}
		free(index);
		return NULL;
	}

	char *next_mapping = mem;
	bool encountered_err = false;
	for (char *p = index; p < index + index_size;) {
		struct dir_index_entry *entry = (struct dir_index_entry *)p;
		debug_printf("Read: %s (%d) %lluB", entry->path, entry->type,
					 entry->filesize);

		int src_path_len = strlen((char *)entry->path);
		int src_root_len = strlen(fname);
		int dst_root_len = strlen(dstname);
		int dst_path_len = src_path_len - src_root_len + dst_root_len;

		int entry_size = sizeof(struct dir_index_entry) + dst_path_len + 1;
		if (dst_index_size + entry_size >= dst_index_cap) {
			char *old_index = dst_index;
			dst_index = realloc(dst_index, dst_index_cap + stepsize);
			if (dst_index == NULL) {
				dst_index = old_index;
				encountered_err = true;
				break;
			}
			dst_index_cap += stepsize;
		}

		struct dir_index_entry *newentry =
			(struct dir_index_entry *)(dst_index + dst_index_size);
		newentry->filesize = entry->filesize;
		newentry->type = entry->type;
		newentry->path_len = dst_path_len + 1;
		strncpy((char *)newentry->path, dstname, dst_root_len);
		strncpy((char *)&newentry->path[dst_root_len], (char *)&entry->path[src_root_len],
				dst_path_len - dst_root_len + 1);
		debug_printf("Set dst path %s", newentry->path);
		dst_index_size += entry_size;

		if (entry->type == INDEX_TYPE_FILE) {
			int f = open((char *)entry->path, O_RDONLY);
			if (f == -1) {
				fprintf(stderr, "Error opening %s: %s\n", (char *)entry->path,
						strerror(errno));
				encountered_err = true;
				break;
			}
			char *filemap = mmap(next_mapping, entry->filesize, PROT_READ,
								 MAP_PRIVATE | MAP_FIXED, f, 0);
			if (filemap == MAP_FAILED) {
				debug_printf("filemap err! %d", errno);
				close(f);
				encountered_err = true;
				break;
			}
			next_mapping += ROUND_UP_PAGESIZE(entry->filesize);
			close(f);
		}
		p = p + sizeof(*entry) + entry->path_len;
	}
	free(index);

	if (encountered_err) {
		int ret = munmap(mem, total_filesize);
		if (ret) {
			fprintf(stderr, "munmap error: %s\n", strerror(errno));
			exit_with_error(NULL, errno);
		}
		free(dst_index);
		return NULL;
	}

	*filesize = total_filesize;
	*index_o = dst_index;
	*index_size_o = dst_index_size;
	return mem;
}

/// PCC
#define NACK_TRACE_SIZE (1024*1024)
static _Atomic u32 nack_trace_count = 0;
static struct {
	long long sender_timestamp;
	long long receiver_timestamp;
	u32 nr;
} nack_trace[NACK_TRACE_SIZE];

static void nack_trace_push(u64 timestamp, u32 nr) {
	return;
	u32 idx = atomic_fetch_add(&nack_trace_count, 1);
	if(idx >= NACK_TRACE_SIZE) {
		fprintf(stderr, "oops: nack trace too small, trying to push #%d\n", idx);
		exit(133);
	}
	nack_trace[idx].sender_timestamp = timestamp;
	nack_trace[idx].receiver_timestamp = get_nsecs();
	nack_trace[idx].nr = nr;
}

#define PCC_TRACE_SIZE (1024*1024)
static _Atomic u32 pcc_trace_count = 0;
static struct {
	u64 time;
	sequence_number range_start, range_end, mi_min, mi_max;
	u32 excess;
	float loss;
	u32 delta_left, delta_right, nnacks, nack_pkts;
	enum pcc_state state;
	u32 target_rate, actual_rate;
	double target_duration, actual_duration;
} pcc_trace[PCC_TRACE_SIZE];

static bool pcc_trace_push(u64 time, sequence_number range_start, sequence_number range_end, sequence_number mi_min,
						   sequence_number mi_max, u32 excess, float loss, u32 delta_left, u32 delta_right, u32 nnacks, u32 nack_pkts,
						   enum pcc_state state, u32 target_rate, u32 actual_rate, double target_duration, double actual_duration) {
	u32 idx = atomic_fetch_add(&pcc_trace_count, 1);
	if(idx >= PCC_TRACE_SIZE) {
		fprintf(stderr, "oops: pcc trace too small, trying to push #%d\n", idx);
		return false;
	}
	pcc_trace[idx].time = time;
	pcc_trace[idx].range_start = range_start;
	pcc_trace[idx].range_end = range_end;
	pcc_trace[idx].mi_min = mi_min;
	pcc_trace[idx].mi_max = mi_max;
	pcc_trace[idx].excess = excess;
	pcc_trace[idx].loss = loss;
	pcc_trace[idx].delta_left = delta_left;
	pcc_trace[idx].delta_right = delta_right;
	pcc_trace[idx].nnacks = nnacks;
	pcc_trace[idx].nack_pkts = nack_pkts;
	pcc_trace[idx].state = state;
	pcc_trace[idx].target_rate = target_rate;
	pcc_trace[idx].actual_rate = actual_rate;
	pcc_trace[idx].target_duration = target_duration;
	pcc_trace[idx].actual_duration = actual_duration;
	return true;
}

static bool pcc_mi_elapsed(struct ccontrol_state *cc_state)
{
	if(cc_state->state == pcc_uninitialized) {
		return false;
	}
	unsigned long now = get_nsecs();
	sequence_number cur_seq = atomic_load(&cc_state->last_seqnr) - 1;
	sequence_number seq_rcvd = atomic_load(&cc_state->mi_seq_max);

	if (cc_state->mi_end <= now) {
		if (cc_state->mi_seq_end == 0) {
			cc_state->mi_end = now;
			cc_state->mi_seq_end = cur_seq;
		}
		if(cc_state->mi_seq_end != 0 &&
		   (cc_state->mi_seq_end < seq_rcvd || now > cc_state->mi_end + (unsigned long)(1.5e9 * cc_state->rtt))) {
			return true;
		}
	}
	return false;
}

static void pcc_monitor(struct sender_state *tx_state)
{
	struct path_set *pathset = tx_state->pathset;
	for(u32 cur_path = 0; cur_path < pathset->n_paths; cur_path++) {
		struct ccontrol_state *cc_state = pathset->paths[cur_path].cc_state;
		if (cc_state == NULL){ // Not using PCC
			continue;
		}
		pthread_spin_lock(&cc_state->lock);
		if(pcc_mi_elapsed(cc_state)) {
			u64 now = get_nsecs();
			if(cc_state->mi_end == 0) { // TODO should not be necessary
				fprintf(stderr, "Assumption violated.\n");
				quit_session(tx_state->session, SESSION_ERROR_PCC);
				cc_state->mi_end = now;
				pthread_spin_unlock(&cc_state->lock);
				return;
			}
			u32 throughput = cc_state->mi_seq_end - cc_state->mi_seq_start; // pkts sent in MI

			u32 excess = 0;
			if (cc_state->curr_rate * cc_state->pcc_mi_duration > throughput) {
				excess = cc_state->curr_rate * cc_state->pcc_mi_duration - throughput;
			}
			u32 lost_npkts = atomic_load(&cc_state->mi_nacked.num_set);
			// account for packets that are "stuck in queue"
			if(cc_state->mi_seq_end > cc_state->mi_seq_max) {
				lost_npkts += cc_state->mi_seq_end - cc_state->mi_seq_max;
			}
			lost_npkts = umin32(lost_npkts, throughput);
			float loss = (float)(lost_npkts + excess) / (throughput + excess);
			sequence_number start = cc_state->mi_seq_start;
			sequence_number end = cc_state->mi_seq_end;
			sequence_number mi_min = cc_state->mi_seq_min;
			sequence_number mi_max = cc_state->mi_seq_max;
			sequence_number delta_left = cc_state->mi_seq_start - cc_state->mi_seq_min;
			sequence_number delta_right = cc_state->mi_seq_max - cc_state->mi_seq_end;
			u32 nnacks = cc_state->num_nacks;
			u32 nack_pkts = cc_state->num_nack_pkts;
			enum pcc_state state = cc_state->state;
			double actual_duration = (double)(cc_state->mi_end - cc_state->mi_start) / 1e9;

			bool ok = pcc_trace_push(
				now, start, end, mi_min, mi_max, excess, loss, delta_left,
				delta_right, nnacks, nack_pkts, state,
				cc_state->curr_rate * cc_state->pcc_mi_duration, throughput,
				cc_state->pcc_mi_duration, actual_duration);
			if (!ok) {
				pthread_spin_unlock(&cc_state->lock);
				quit_session(tx_state->session, SESSION_ERROR_PCC);
				return;
			}

			if(cc_state->num_nack_pkts != 0) { // skip PCC control if no NACKs received
				if(cc_state->ignored_first_mi) { // first MI after booting will only contain partial feedback, skip it as well
					pcc_control(cc_state, throughput, loss);
				}
				cc_state->ignored_first_mi = true;
			}

			// TODO move the neccessary ones to cc_start_mi below
			cc_state->mi_seq_min = UINT32_MAX;
			cc_state->mi_seq_max = 0;
			cc_state->mi_seq_max_rcvd = 0;
			atomic_store(&cc_state->num_nacks, 0);
			atomic_store(&cc_state->num_nack_pkts, 0);
			cc_state->mi_end = 0;

			// Start new MI; only safe because no acks are processed during those updates
			ccontrol_start_monitoring_interval(cc_state);
		}
		pthread_spin_unlock(&cc_state->lock);
	}
}

static inline bool pcc_has_active_mi(struct ccontrol_state *cc_state, u64 now)
{
	return cc_state->state != pcc_terminated &&
	       cc_state->state != pcc_uninitialized &&
	       cc_state->mi_start + (u64)((cc_state->pcc_mi_duration) * 1e9) >= now;
}

/// WORKER THREADS

// Read chunk ids from the send queue, fill in packets accorindgly and actually
// send them. This is the function run by the TX worker thread(s).
static void tx_send_p(void *arg) {
	struct worker_args *args = arg;
	struct hercules_server *server = args->server;
	int cur_session = 0;
	int batch = 0;
	while (!wants_shutdown) {
		cur_session = ( cur_session + 1 ) % HERCULES_CONCURRENT_SESSIONS;
		struct hercules_session *session_tx = server->sessions_tx[cur_session];
		// XXX may need another kick_tx here?
		if (session_tx == NULL ||
			!session_state_is_running(session_tx->state)) {
			continue;
		}
    // Read the path set (and publish our epoch) to avoid hanging the control
    // thread.
		pathset_read(session_tx->tx_state, args->id);
		bool is_index_transfer = (session_tx->state == SESSION_STATE_RUNNING_IDX);
		struct send_queue_unit unit;
		int ret = send_queue_pop(session_tx->send_queue, &unit);
		if (!ret) {
			for (int i = 0; i < server->num_ifaces; i++){
				kick_tx(server, args->xsks[i]);
			}
			continue;
		}
		// The unit may contain fewer than the max number of chunks. We only
		// want to allocate as many frames as there are packets to send,
		// otherwise the unused frames would not be submitted to the TX rings
		// and thus be lost.
		u32 num_chunks_in_unit = 0;
		for (u32 i = 0; i < SEND_QUEUE_ENTRIES_PER_UNIT; i++) {
			if (unit.paths[i] == UINT8_MAX) {
				break;
			}
			num_chunks_in_unit++;
		}

		assert (server->have_frags_support || session_tx->frames_per_chunk == 1);

		// We need to claim up to 3 frames per chunk and the chunks may need to be sent
		// via different interfaces
		u64 frame_addrs[server->num_ifaces][3*SEND_QUEUE_ENTRIES_PER_UNIT];
		memset(frame_addrs, 0xFF, sizeof(frame_addrs));
		allocate_tx_frames(server, frame_addrs, num_chunks_in_unit, session_tx->frames_per_chunk);

		tx_handle_send_queue_unit(server, session_tx->tx_state, args->xsks,
								  frame_addrs, &unit, args->id,
								  is_index_transfer, session_tx->frames_per_chunk);
		atomic_fetch_add(&session_tx->tx_npkts, num_chunks_in_unit);
		if (++batch > 5) {
			for (int i = 0; i < server->num_ifaces; i++) {
				kick_tx(server, args->xsks[i]);
			}
			batch = 0;
		}
	}
}

// Send ACKs to the sender. Runs in its own thread.
static void rx_trickle_acks(void *arg) {
	struct hercules_server *server = arg;
	int cur_session = 0;
	while (!wants_shutdown) {
		cur_session = ( cur_session + 1 ) % HERCULES_CONCURRENT_SESSIONS;
		struct hercules_session *session_rx = server->sessions_rx[cur_session];
		if (session_rx != NULL && session_state_is_running(session_rx->state)) {
			struct receiver_state *rx_state = session_rx->rx_state;
			u64 now = get_nsecs();
			if (now < rx_state->next_ack_round_start){
				continue;
			}
			bool is_index_transfer = (session_rx->state == SESSION_STATE_RUNNING_IDX);
			rx_send_acks(server, rx_state, is_index_transfer);
			if (rx_received_all(rx_state, is_index_transfer)) {
				// If we're done, send a final ack covering the entire range
				if (is_index_transfer) {
					debug_printf("Received entire index");
					rx_send_acks(server, rx_state, is_index_transfer);
					session_rx->state = SESSION_STATE_INDEX_READY;
				} else {
					debug_printf("Received all, done.");
					debug_printf("Time elapsed %.2f sec", (get_nsecs() - rx_state->start_time) / 1.e9);
					rx_send_acks(server, rx_state, is_index_transfer);
					quit_session(session_rx, SESSION_ERROR_OK);
				}
			}
			rx_state->next_ack_round_start = get_nsecs() + ACK_RATE_TIME_MS * 1e6;
		}
	}
}

// Send NACKs to the sender. Runs in its own thread.
static void rx_trickle_nacks(void *arg) {
	struct hercules_server *server = arg;
	int cur_session = 0;
	while (!wants_shutdown) {
		cur_session = (cur_session + 1) % HERCULES_CONCURRENT_SESSIONS;
		struct hercules_session *session_rx = server->sessions_rx[cur_session];
		if (session_rx != NULL && session_state_is_running(session_rx->state)) {
			bool is_index_transfer =
				(session_rx->state == SESSION_STATE_RUNNING_IDX);
			struct receiver_state *rx_state = session_rx->rx_state;
			u32 ack_nr = rx_state->ack_nr;
			u64 now = get_nsecs();
			if (now < rx_state->next_nack_round_start) {
				continue;
			}
			u64 ack_round_start = now;
			rx_send_nacks(server, rx_state, ack_round_start, ack_nr,
						  is_index_transfer);
			u64 ack_round_end = get_nsecs();
			if (ack_round_end >
				ack_round_start + rx_state->handshake_rtt / 4) {
				/* fprintf(stderr, "NACK send too slow (took %lld of %ld)\n", */
				/* 		ack_round_end - ack_round_start, */
				/* 		rx_state->handshake_rtt / 4); */
			} else {
				rx_state->next_nack_round_start =
					ack_round_start + rx_state->handshake_rtt / 4;
			}
			rx_state->ack_nr++;
		}
	}
}

// Receive data packets on the XDP sockets. Runs in the RX worker thread(s).
static void rx_p(void *arg) {
	struct worker_args *args = arg;
	struct hercules_server *server = args->server;
	int num_ifaces = server->num_ifaces;
	u32 i = 0;
	while (!wants_shutdown) {
		rx_receive_batch(server, args->xsks[i % num_ifaces]);
		i++;
	}
}

/**
 * Transmit and retransmit chunks that have not been ACKed.
 * For each retransmit chunk, wait (at least) one round trip time for the ACK to arrive.
 * For large files transfers, this naturally allows to start retransmitting chunks at the beginning
 * of the file, while chunks of the previous round at the end of the file are still in flight.
 *
 * Transmission through different paths is batched (i.e. use the same path within a batch) to prevent the receiver from
 * ACKing individual chunks.
 *
 * The estimates for the ACK-arrival time dont need to be accurate for correctness, i.e. regardless
 * of how bad our estimate is, all chunks will be (re-)transmitted eventually.
 *	 - if we *under-estimate* the RTT, we may retransmit chunks unnecessarily
 *	   - waste bandwidth, waste sender disk reads & CPU time, waste receiver CPU time
 *	   - potentially increase overall transmit time because necessary retransmit may be delayed by
 *	     wasted resources
 *	 - if we *over-estimate* the RTT, we wait unnecessarily
 *		 This is only constant overhead per retransmit round, independent of number of packets or send
 *		 rate.
 * Thus it seems preferrable to *over-estimate* the ACK-arrival time.
 *
 * To avoid recording transmit time per chunk, only record start and end time of a transmit round
 * and linearly interpolate for each receiver separately.
 * This assumes a uniform send rate and that chunks that need to be retransmitted (i.e. losses)
 * occur uniformly.
 */
static void *tx_p(void *arg) {
	struct hercules_server *server = arg;
	int cur_session = 0;
	while (!wants_shutdown) {
		cur_session = (cur_session + 1) % HERCULES_CONCURRENT_SESSIONS;
		pop_completion_rings(server);
		u32 chunks[BATCH_SIZE];

		struct hercules_session *session_tx = server->sessions_tx[cur_session];
		if (session_tx != NULL &&
			session_state_is_running(atomic_load(&session_tx->state))) {
			struct sender_state *tx_state = session_tx->tx_state;
			bool is_index_transfer =
				(session_tx->state == SESSION_STATE_RUNNING_IDX);
			struct path_set *pathset = pathset_read(tx_state, 0);
			tx_state->prev_rate_check = get_nsecs();

			pop_completion_rings(server);
			send_path_handshakes(server, tx_state, pathset);
			u64 next_ack_due = 0;
			const u64 now = get_nsecs();
			if (now < tx_state->rate_limit_wait_until){
				// Hit the global per-transfer rate limit
				continue;
			}
			if (now < tx_state->next_ack_due){
				// No new chunks due for sending
				continue;
			}

			// in each iteration, we send packets on a single path to each
			// receiver collect the rate limits for each active path This
			// computes the PCC per-path rate limit
			u32 allowed_chunks = compute_max_chunks_current_path(pathset);

			if (allowed_chunks ==
				0) {  // we hit the rate limit on this path; switch paths
				iterate_paths(pathset);
				continue;
			}

			u32 num_chunks = 0;
			if (!tx_state->finished) {
				u64 ack_due = 0;
				// prepare up to allowed_chunks chunks to send
				u32 cur_num_chunks = prepare_rcvr_chunks(
					tx_state, 0, &chunks[num_chunks], now, &ack_due,
					allowed_chunks, is_index_transfer);
				num_chunks += cur_num_chunks;
				if (tx_state->finished && !is_index_transfer) {
					terminate_cc(pathset);
					kick_cc(tx_state, pathset);
				} else {
					// only wait for the nearest ack
					if (next_ack_due) {
						if (next_ack_due > ack_due) {
							next_ack_due = ack_due;
						}
					} else {
						next_ack_due = ack_due;
					}
				}
			}

			if (num_chunks > 0) {
				u32 path_idx = pathset->path_index;
				produce_batch(server, session_tx, path_idx, chunks, num_chunks);
				tx_state->tx_npkts_queued += num_chunks;
				rate_limit_tx(tx_state);

				// update book-keeping
				struct ccontrol_state *cc_state =
					pathset->paths[path_idx].cc_state;
				if (cc_state != NULL) {
					atomic_fetch_add(&cc_state->mi_tx_npkts, num_chunks);
					atomic_fetch_add(&cc_state->total_tx_npkts, num_chunks);
					if (pcc_has_active_mi(cc_state, now)) {
						atomic_fetch_add(&cc_state->mi_tx_npkts_monitored,
										 num_chunks);
					}
				}
			}

			iterate_paths(pathset);
			tx_state->next_ack_due = next_ack_due;
		}
	}

	return NULL;
}

/// Event handler tasks

static int find_free_tx_slot(struct hercules_server *server){
	for (int i = 0; i < HERCULES_CONCURRENT_SESSIONS; i++){
		if (server->sessions_tx[i] == NULL){
			return i;
		}
	}
	return -1;
}


// Check if the monitor has new transfer jobs available and, if so, start one
static void new_tx_if_available(struct hercules_server *server) {
	int session_slot = find_free_tx_slot(server);
	if (session_slot == -1) {
		// no free tx slot
		return;
	}
	// We're the only thread adding/removing sessions, so if we found a free
	// slot it will still be free when we assign to it later on
	char *fname;
	char *destname;
	u64 jobid;
	u16 payloadlen;
	struct hercules_app_addr dest;
	int ret = monitor_get_new_job(server->usock, &fname, &destname, &jobid,
								  &dest, &payloadlen);
	if (!ret) {
		return;
	}
	fprintf(stderr, "Starting new transfer (%2d): %s -> %s\n", session_slot,
			fname, destname);
	fprintf(stderr, "Destination address: %u-%x:%x:%x %u.%u.%u.%u %u\n",
			ntohs(*((u16 *)&dest.ia + 0)), ntohs(*((u16 *)&dest.ia + 1)),
			ntohs(*((u16 *)&dest.ia + 2)), ntohs(*((u16 *)&dest.ia + 3)),
			*((u8 *)&dest.ip + 0), *((u8 *)&dest.ip + 1), *((u8 *)&dest.ip + 2),
			*((u8 *)&dest.ip + 3), ntohs(dest.port));

	// It's ok to ignore the return value of monitor_update_job here: Since
	// we're informing the monitor about an error we don't care if the
	// monitor wants us to stop the transfer.
	if (sizeof(struct rbudp_initial_pkt) + rbudp_headerlen >
		(size_t)payloadlen) {
		debug_printf("supplied payloadlen too small");
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_BAD_MTU, 0, 0);
		free(fname);
		free(destname);
		return;
	}
	if (!server->have_frags_support &&
		(size_t)payloadlen + HERCULES_MAX_HEADERLEN > HERCULES_FRAG_SIZE) {
		debug_printf(
			"MTU too large: would exceed %uB and running without frags support.",
			HERCULES_FRAG_SIZE);
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_BAD_MTU, 0, 0);
		free(fname);
		free(destname);
		return;
	}

	size_t filesize;
	void *index;
	u64 index_size;
	char *mem = tx_mmap(fname, destname, &filesize, &index, &index_size);
	FREE_NULL(fname);
	FREE_NULL(destname);
	if (mem == NULL) {
		debug_printf("mmap failed");
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_MAP_FAILED, 0, 0);
		return;
	}
	debug_printf("Index totals %llu bytes, data size %lu bytes", index_size,
				 filesize);
	u64 chunklen = payloadlen - rbudp_headerlen;

	struct hercules_session *session = make_session(payloadlen, jobid, &dest);
	if (session == NULL) {
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_INIT, 0, 0);
		int ret = munmap(mem, filesize);
		if (ret) {
			fprintf(stderr, "munmap error: %s\n", strerror(errno));
			exit_with_error(NULL, errno);
		}
		debug_printf("Error creating session!");
		return;
	}
	session->state = SESSION_STATE_PENDING;

	int n_paths;
	struct hercules_path *paths;
	ret = monitor_get_paths(server->usock, jobid, payloadlen, &n_paths, &paths);
	if (!ret || n_paths == 0) {
		debug_printf("error getting paths");
		int ret = munmap(mem, filesize);
		if (ret) {
			fprintf(stderr, "munmap error: %s\n", strerror(errno));
			exit_with_error(NULL, errno);
		}
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_NO_PATHS, 0, 0);
		return;
	}
	debug_printf("received %d paths", n_paths);

	u16 src_port = server->config.port_min + session_slot + 1;
	struct sender_state *tx_state =
		init_tx_state(session, filesize, chunklen, index, index_size,
					  server->config.rate_limit, mem, paths, n_paths,
					  server->config.n_threads, src_port);
	free(paths);
	if (tx_state == NULL) {
		debug_printf("Error setting up tx_state");
		int ret = munmap(mem, filesize);
		if (ret) {
			fprintf(stderr, "munmap error: %s\n", strerror(errno));
			exit_with_error(NULL, errno);
		}
		monitor_update_job(server->usock, jobid, SESSION_STATE_DONE,
						   SESSION_ERROR_INIT, 0, 0);
		return;
	}

	session->tx_state = tx_state;
	atomic_store(&server->sessions_tx[session_slot], session);
}

// Bytes acknowledged by the receiver so far. Both factors are u32, so widen
// before multiplying: the product exceeds 32 bits for files of 4 GiB or more.
static u64 tx_bytes_acked(const struct sender_state *tx_state) {
	return (u64)tx_state->chunklen * (u64)tx_state->acked_chunks.num_set;
}

// Seconds the transfer has been running: from the start of the data transfer
// until it stopped (end_time), or until now if it is still running. 0 if the
// transfer never got past the handshake.
static u64 tx_seconds_elapsed(const struct sender_state *tx_state, u64 now) {
	if (tx_state->start_time == 0) {
		return 0;
	}
	u64 end = tx_state->end_time != 0 ? tx_state->end_time : now;
	return (end - tx_state->start_time) / (u64)1e9;
}

// Remove and free finished sessions
static void cleanup_finished_sessions(struct hercules_server *server, int s, u64 now) {
	// Wait for twice the session timeout before removing the finished
	// session (and thus before accepting new sessions). This ensures the
	// other party has also quit or timed out its session and won't send
	// packets that would then be mixed into future sessions.
	struct hercules_session *session_tx = atomic_load(&server->sessions_tx[s]);
	if (session_tx && session_tx->state == SESSION_STATE_DONE) {
		if (now > session_tx->last_pkt_rcvd + session_timeout * 2) {
			u64 sec_elapsed = tx_seconds_elapsed(session_tx->tx_state, now);
			u64 bytes_acked = tx_bytes_acked(session_tx->tx_state);
			// OK to ignore return value: We're done with the transfer and don't
			// care if the monitor wants us to stop it
			monitor_update_job(server->usock, session_tx->jobid,
							   session_tx->state, session_tx->error,
							   sec_elapsed, bytes_acked);
			struct hercules_session *current = session_tx;
			atomic_store(&server->sessions_tx[s], NULL);
			debug_printf("Cleaning up TX session %d", s);
			// At this point we don't know if some other thread still has a
			// pointer to the session that it might dereference, so we
			// cannot safely free it. So, we record the pointer and defer
			// freeing it until after the next session has completed. At
			// that point, no references to the deferred session should be
			// around, so we then free it.
			destroy_session_tx(server, server->deferreds_tx[s]);
			server->deferreds_tx[s] = current;
		}
	}
	struct hercules_session *session_rx = atomic_load(&server->sessions_rx[s]);
	if (session_rx && session_rx->state == SESSION_STATE_DONE) {
		if (now > session_rx->last_pkt_rcvd + session_timeout * 2) {
			struct hercules_session *current = session_rx;
			atomic_store(&server->sessions_rx[s], NULL);
			debug_printf("Cleaning up RX session %d", s);
			// See the note above on deferred freeing
			destroy_session_rx(server, server->deferreds_rx[s]);
			server->deferreds_rx[s] = current;
		}
	}
}

// Time out if no packets received for a while
static void mark_timed_out_sessions(struct hercules_server *server, int s,
									u64 now) {
	struct hercules_session *session_tx = server->sessions_tx[s];
	if (session_tx && session_tx->state != SESSION_STATE_DONE) {
		if (now > session_tx->last_pkt_rcvd + session_timeout) {
			quit_session(session_tx, SESSION_ERROR_TIMEOUT);
			fprintf(stderr, "Session (TX %2d) timed out!\n", s);
		}
#ifdef PCC_BENCH
		if (session_tx->tx_state->start_time != 0 &&
			now > session_tx->tx_state->start_time + PCC_BENCH_SEC * 1e9) {
			quit_session(session_tx, SESSION_ERROR_OK);
		}
#endif
	}
	struct hercules_session *session_rx = server->sessions_rx[s];
	if (session_rx && session_rx->state != SESSION_STATE_DONE) {
		if (now > session_rx->last_pkt_rcvd + session_timeout) {
			quit_session(session_rx, SESSION_ERROR_TIMEOUT);
			fprintf(stderr, "Session (RX %2d) timed out!\n", s);
		} else if (now >
				   session_rx->last_new_pkt_rcvd + session_stale_timeout) {
			quit_session(session_rx, SESSION_ERROR_STALE);
			fprintf(stderr, "Session (RX %2d) stale!\n", s);
		}
#ifdef PCC_BENCH
		if (session_rx->rx_state->start_time != 0 &&
			now > session_rx->rx_state->start_time + PCC_BENCH_SEC * 1e9) {
			quit_session(session_rx, SESSION_ERROR_OK);
		}
#endif
	}
}

// Ask the monitor for new paths for the session and swap them in.
// The paths may or may not be identical to the old ones; for those that have
// changed the congestion control state is also reset, for those that remain
// unchanged it carries over.
static void tx_update_paths(struct hercules_server *server, int s, u64 now) {
	struct hercules_session *session_tx = server->sessions_tx[s];
	if (session_tx && session_state_is_running(session_tx->state) &&
		now > session_tx->last_path_update + path_update_interval) {
		debug_printf("Updating paths for TX %d", s);
		struct sender_state *tx_state = session_tx->tx_state;
		struct path_set *old_pathset = tx_state->pathset;

		int n_paths;
		struct hercules_path *paths;
		bool ret = monitor_get_paths(server->usock, session_tx->jobid,
									 session_tx->payloadlen, &n_paths, &paths);
		if (!ret) {
			debug_printf("error getting paths");
			return;
		}
		debug_printf("received %d paths", n_paths);
    if (n_paths == 0) {
      debug_printf("Sticking to the old path set for now...");
      session_tx->last_path_update =
        session_tx->last_path_update + 60e9 * 1;  // try again in 1 minute
      return;
    }

		struct path_set *new_pathset = calloc(1, sizeof(*new_pathset));
		if (new_pathset == NULL) {
			free(paths);
			return;
		}

		u32 new_epoch = tx_state->next_epoch;
		new_pathset->epoch = new_epoch;
		tx_state->next_epoch++;
		new_pathset->n_paths = n_paths;
		new_pathset->path_index = 0;
		memcpy(new_pathset->paths, paths, sizeof(*paths) * n_paths);
		u32 path_lim = (old_pathset->n_paths > (u32)n_paths)
						   ? (u32)n_paths
						   : old_pathset->n_paths;
		bool replaced_return_path = false;
		struct ccontrol_state **replaced_cc =
			calloc(old_pathset->n_paths, sizeof(*replaced_cc));
		if (replaced_cc == NULL) {
			free(paths);
			free(new_pathset);
			return;
		}

		for (u32 i = 0; i < old_pathset->n_paths; i++) {
			replaced_cc[i] = old_pathset->paths[i].cc_state;
		}
		for (u32 i = 0; i < path_lim; i++) {
			// Set these two values before the comparison or it would fail
			// even if paths are the same.
			new_pathset->paths[i].next_handshake_at =
				old_pathset->paths[i].next_handshake_at;
			new_pathset->paths[i].cc_state = old_pathset->paths[i].cc_state;

			// XXX This works, but it means we restart CC even if the path
			// has not changed (but the header has, eg. because the old one
			// expired). We could avoid this by having the monitor tell us
			// whether the path changed, as it used to.
			if (memcmp(&old_pathset->paths[i], &new_pathset->paths[i],
					   sizeof(struct hercules_path)) == 0) {
				// Old and new path are the same, CC state carries over.
				// Since we copied the CC state before just leave as-is.
				debug_printf("Path %d not changed", i);
				replaced_cc[i] = NULL;
			} else {
				debug_printf("Path %d changed, resetting CC", i);
				if (i == 0) {
					// Return path is always idx 0
					replaced_return_path = true;
				}
				if (server->config.enable_pcc) {
					// The new path is different, restart CC
					new_pathset->paths[i].cc_state = init_ccontrol_state(
						server->config.rate_limit, new_pathset->n_paths);
					// Re-send a handshake to update path rtt
					new_pathset->paths[i].next_handshake_at = 0;
				}
			}
			if (replaced_return_path) {
				// If we changed the return path we re-send the handshake on
				// all paths to update RTT.
				debug_printf(
					"Re-sending HS on path %d because return path changed", i);
				new_pathset->paths[i].next_handshake_at = 0;
			}
		}
		// Finally, swap in the new pathset
		tx_state->pathset = new_pathset;
		free(paths);  // These were *copied* into the new pathset
		for (int i = 0; i < server->config.n_threads + 1; i++) {
			// We have n_threads worker threads (tx_send_p) + 1 tx_p thread
			do {
				// Wait until the thread has seen the new pathset
			} while (tx_state->epochs[i].epoch != new_epoch);
		}
		for (u32 i = 0; i < old_pathset->n_paths; i++) {
			// If CC was replaced, this contains the pointer to the old CC
			// state. Otherwise it contains NULL, and we don't need to free
			// anything (but it's ok to pass NULL to free).
			free(replaced_cc[i]);
		}
		free(replaced_cc);
		free(old_pathset);
		session_tx->last_path_update = now;
		debug_printf("done with update");
	}
}

struct print_info {
	u64 ts;
	u32 rx_received;
	u32 rx_chunks;
	u32 tx_sent;
};

static void print_session_stats(struct hercules_server *server, u64 now,
								struct print_info *tx, struct print_info *rx) {
	double send_rate_total = 0;
	double recv_rate_total = 0;
	bool active_session = false;
	for (int s = 0; s < HERCULES_CONCURRENT_SESSIONS; s++) {
		struct hercules_session *session_tx = server->sessions_tx[s];
		if (session_tx && session_tx->state != SESSION_STATE_DONE) {
			active_session = true;
			struct print_info *p = &tx[s];
			u32 sent_now = session_tx->tx_npkts;
			u32 acked_count = session_tx->tx_state->acked_chunks.num_set;
			u32 total = session_tx->tx_state->acked_chunks.num;
			u64 tdiff = now - p->ts;
			u64 elapsed = (now - session_tx->tx_state->start_time) / 1e9;
			p->ts = now;
			double send_rate_pps =
				(sent_now - p->tx_sent) / ((double)tdiff / 1e9);
			p->tx_sent = sent_now;
			double send_rate =
				8 * send_rate_pps * session_tx->tx_state->chunklen / 1e6;
			double progress_percent = acked_count / (double)total * 100;
			send_rate_total += send_rate;
			fprintf(
				stdout,
				"(TX %2d) [%4.1f%%] %5llus Chunks: %9u/%9u, rx: %9ld, tx:%9ld, rate "
				"%8.2f "
				"Mbps\n",
				s, progress_percent, elapsed, acked_count, total, session_tx->rx_npkts,
				session_tx->tx_npkts, send_rate);
		}

		struct hercules_session *session_rx = server->sessions_rx[s];
		if (session_rx && session_rx->state != SESSION_STATE_DONE) {
			active_session = true;
			struct print_info *p = &rx[s];
			u32 rec_count = session_rx->rx_state->received_chunks.num_set;
			u32 total = session_rx->rx_state->received_chunks.num;
			u32 rcvd_now = session_rx->rx_npkts;
			u64 tdiff = now - p->ts;
			u64 elapsed = (now - session_rx->rx_state->start_time) / 1e9;
			p->ts = now;
			double recv_rate_pps =
				(rcvd_now - p->rx_received) / ((double)tdiff / 1e9);
			double goodput_pps = (rec_count - p->rx_chunks) / ((double) tdiff / 1e9);
			p->rx_received = rcvd_now;
			p->rx_chunks = rec_count;
			double recv_rate =
				8 * recv_rate_pps * session_rx->rx_state->chunklen / 1e6;
			double goodput_rate =
				8 * goodput_pps * session_rx->rx_state->chunklen / 1e6;
			recv_rate_total += recv_rate;
			double progress_percent = rec_count / (double)total * 100;
			fprintf(stdout,
					"(RX %2d) [%4.1f%%] %5llus Chunks: %9u/%9u, rx: %9ld, tx:%9ld, "
					"rate %8.2f (%8.2f)"
					"Mbps\n",
					s, progress_percent, elapsed, rec_count, total, session_rx->rx_npkts,
					session_rx->tx_npkts, recv_rate, goodput_rate);
			/* fprintf(stdout, "(RX %2d) 1: %u | 2: %u | 3: %u | 4: %u\n", */
			/* 		s, */
			/* 		session_rx->rx_state->path_state[0].rx_npkts, */
			/* 		session_rx->rx_state->path_state[1].rx_npkts, */
			/* 		session_rx->rx_state->path_state[2].rx_npkts, */
			/* 		session_rx->rx_state->path_state[3].rx_npkts); */
		}
	}
	if (active_session) {
		fprintf(stdout, "TX Total Rate: %.2f Mbps\n", send_rate_total);
		fprintf(stdout, "RX Total Rate: %.2f Mbps\n", recv_rate_total);
		fprintf(stdout, "\n");
		fflush(stdout);
	}
}

// Inform the monitor about the sessions current status (time elapsed and bytes
// transferred). If the monitor wants to cancel the ongoing transfer, stop it.
static void tx_update_monitor(struct hercules_server *server, int s, u64 now) {
	struct hercules_session *session_tx = server->sessions_tx[s];
	if (session_tx != NULL && session_state_is_running(session_tx->state) &&
		now > session_tx->last_monitor_update + monitor_update_interval) {
		session_tx->last_monitor_update = now;
		bool ret = monitor_update_job(
			server->usock, session_tx->jobid, session_tx->state, 0,
			(now - session_tx->tx_state->start_time) / (int)1e9,
			(u64) session_tx->tx_state->chunklen *
				(u64) session_tx->tx_state->acked_chunks.num_set);
		if (!ret) {
			quit_session(session_tx, SESSION_ERROR_CANCELLED);
		}
	}
}

// Send a CTS ACK (empty ACK), if necessary.
static void rx_send_cts(struct hercules_server *server, int s) {
	struct hercules_session *session_rx = server->sessions_rx[s];
	if (session_rx != NULL && session_rx->state == SESSION_STATE_INDEX_READY) {
		struct receiver_state *rx_state = session_rx->rx_state;
		rx_state->mem =
			rx_mmap(rx_state->index, rx_state->index_size, rx_state->filesize);
		if (rx_state->mem == NULL) {
			quit_session(session_rx, SESSION_ERROR_MAP_FAILED);
			return;
		}
		rx_send_cts_ack(server, rx_state);
		session_rx->state = SESSION_STATE_RUNNING_DATA;
	}
}

// Send an error if rx_p has received a packet for a closed session.
static void rx_send_err(struct hercules_server *server, int s) {
	struct hercules_session *session_rx = server->sessions_rx[s];
	if (session_rx != NULL && session_rx->state == SESSION_STATE_DONE) {
		struct receiver_state *rx_state = session_rx->rx_state;
		if (rx_state->send_err) {
			rx_send_error(server, session_rx);
			rx_state->send_err = false;
		}
	}
}

// To stop a session, any thread may set its error to something other than
// ERROR_NONE (generally via quit_session()). If the error is set, this changes
// the sessions state to DONE. The state update needs to happen in the events_p
// thread, otherwise there's a chance of getting stuck (e.g. in update_paths).
static void stop_finished_sessions(struct hercules_server *server, int slot,
								   u64 now) {
	struct hercules_session *session_tx = server->sessions_tx[slot];
	if (session_tx != NULL && session_tx->state != SESSION_STATE_DONE &&
		session_tx->error != SESSION_ERROR_NONE) {
		fprintf(stderr, "Stopping TX %d\n", slot);
		session_tx->state = SESSION_STATE_DONE;
		session_tx->tx_state->end_time = now;
		u64 sec_elapsed = tx_seconds_elapsed(session_tx->tx_state, now);
		u64 bytes_acked = tx_bytes_acked(session_tx->tx_state);
		// OK to ignore return value: We're done with the transfer and don't
		// care if the monitor wants us to stop it
		monitor_update_job(server->usock, session_tx->jobid, session_tx->state,
						   session_tx->error, sec_elapsed, bytes_acked);
	}
	struct hercules_session *session_rx = server->sessions_rx[slot];
	if (session_rx != NULL && session_rx->state != SESSION_STATE_DONE &&
		session_rx->error != SESSION_ERROR_NONE) {
		fprintf(stderr, "Stopping RX %d. Time elapsed: %.2fs\n", slot, (now - session_rx->rx_state->start_time)/1e9);
		session_rx->state = SESSION_STATE_DONE;
		int ret =
			msync(session_rx->rx_state->mem, session_rx->rx_state->filesize,
				  MS_ASYNC);  // XXX do we need SYNC here?
		if (ret) {
			fprintf(stderr, "msync err? %s\n", strerror(errno));
		}
	}
}

// Read control packets from the control socket and process them; also handles
// interaction with the monitor
static void events_p(void *arg) {
	debug_printf("event listener thread started");
	struct hercules_server *server = arg;

	struct sockaddr_ll addr;
	socklen_t addr_size = sizeof(addr);
	char buf[HERCULES_MAX_PKTSIZE];
	const struct scionaddrhdr_ipv4 *scionaddrhdr;
	const struct udphdr *udphdr;

	u64 lastprint = 0;
	struct print_info tx_stats[HERCULES_CONCURRENT_SESSIONS];
	struct print_info rx_stats[HERCULES_CONCURRENT_SESSIONS];
	memset(tx_stats, 0, sizeof(tx_stats));
	memset(rx_stats, 0, sizeof(rx_stats));
	int current_slot = 0;
	while (!wants_shutdown) {
		u64 now = get_nsecs();
		current_slot = (current_slot + 1) % HERCULES_CONCURRENT_SESSIONS;

		mark_timed_out_sessions(server, current_slot, now);
		stop_finished_sessions(server, current_slot, now);
		tx_update_monitor(server, current_slot, now);
		tx_update_paths(server, current_slot, now);
		cleanup_finished_sessions(server, current_slot, now);
		new_tx_if_available(server);
		tx_retransmit_initial(server, current_slot, now);
		rx_send_cts(server, current_slot);
		rx_send_err(server, current_slot);
#ifdef PRINT_STATS
		if (now > lastprint + print_stats_interval) {
			print_session_stats(server, now, tx_stats, rx_stats);
			lastprint = now;
		}
#endif

		// We want to handle received packets more frequently than we poll the
		// monitor or check for expired sessions, so try to receive 1000 times
		// (non-blocking) before doing anything else.
		// XXX 1000 is an arbitrary value
		for (int i = 0; i < 1000; i++) {
			ssize_t len =
				recvfrom(server->control_sockfd, buf, sizeof(buf), MSG_DONTWAIT,
						 (struct sockaddr *)&addr, &addr_size);
			u64 pkt_received_at = get_nsecs();
			if (len == -1) {
				if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
					continue;
				}
				exit_with_error(server,
								errno);	 // XXX: are there situations where we
										 // want to try again?
			}

			// Check the packet was received on an interface used by Hercules
			if (get_interface_by_id(server, addr.sll_ifindex) == NULL) {
				continue;
			}

			// Drop packets larger than a single fragment if running without frags support
			if (len > HERCULES_FRAG_SIZE && !server->have_frags_support) {
				continue;
			}

			u8 scmp_bad_path = PCC_NO_PATH;
			u16 scmp_bad_port = 0;
			const char *rbudp_pkt =
				parse_pkt(server, buf, len, true, &scionaddrhdr, &udphdr,
						  &scmp_bad_path, &scmp_bad_port);
			if (rbudp_pkt == NULL) {
				// SCMP messages are ignored for sessions running without PCC
				if (scmp_bad_path != PCC_NO_PATH) {
					debug_printf(
						"Received SCMP error on path %d, dst port %u, "
						"disabling",
						scmp_bad_path, scmp_bad_port);
					// XXX We disable the path that received an SCMP error. The
					// next time we fetch new paths from the monitor it will be
					// re-enabled, if it's still present. It may be desirable to
					// retry a disabled path earlier, depending on how often we
					// update paths and on the exact SCMP error. Also, should
					// "destination unreachable" be treated as a permanent
					// failure and the session abandoned immediately?
					// XXX Nothing happens if we receive an SCMP error for a
					// session where we're the receiver, i.e the SCMP error is
					// a response to an ACK/NACK we sent
					struct hercules_session *session_tx =
						lookup_session_tx(server, scmp_bad_port);
					if (session_tx != NULL &&
						session_state_is_running(session_tx->state)) {
						struct path_set *pathset =
							session_tx->tx_state->pathset;
						if (scmp_bad_path < pathset->n_paths) {
							pathset->paths[scmp_bad_path].enabled = false;
						}
					}
				}
				continue;
			}

			u16 pkt_dst_port = ntohs(*(u16 *)(rbudp_pkt - 6));
			struct hercules_app_addr pkt_source = {.port = udphdr->uh_sport,
												   .ip = scionaddrhdr->src_ip,
												   .ia = scionaddrhdr->src_ia};

			const size_t rbudp_len = len - (rbudp_pkt - buf);
			if (rbudp_len < sizeof(u32)) {
				debug_printf("Ignoring, length too short");
				continue;
			}

			u32 chunk_idx;
			memcpy(&chunk_idx, rbudp_pkt, sizeof(u32));
			if (chunk_idx != UINT_MAX) {
				// Only data packets can have another value and we don't handle
				// them here
				debug_printf(
					"Ignoring, chunk_idx != UINT_MAX. Data packet on control "
					"socket?");
				continue;
			}

			debug_print_rbudp_pkt(rbudp_pkt, true);

			struct hercules_header *h = (struct hercules_header *)rbudp_pkt;
			const char *pl = rbudp_pkt + rbudp_headerlen;
			struct hercules_control_packet *cp =
				(struct hercules_control_packet *)pl;
			u32 control_pkt_payloadlen = rbudp_len - rbudp_headerlen;
			struct hercules_session *session_rx =
				lookup_session_rx(server, pkt_dst_port);
			struct hercules_session *session_tx =
				lookup_session_tx(server, pkt_dst_port);
			if (session_rx != NULL && session_rx->state == SESSION_STATE_DONE &&
				cp->type != CONTROL_PACKET_TYPE_ERR) {
				rx_send_error(server, session_rx);
			}
			if (session_tx != NULL && session_tx->state == SESSION_STATE_DONE &&
				cp->type != CONTROL_PACKET_TYPE_ERR) {
				tx_send_error(server, session_tx);
				continue;
			}

			switch (cp->type) {
				case CONTROL_PACKET_TYPE_INITIAL:;
					struct rbudp_initial_pkt *parsed_pkt = NULL;
					rbudp_check_initial(cp, rbudp_len - rbudp_headerlen,
										&parsed_pkt);
					if (parsed_pkt->flags & HANDSHAKE_FLAG_HS_CONFIRM) {
						// This is a confirmation for a handshake packet
						// we sent out earlier
						debug_printf("HS confirm packet");
						tx_handle_hs_confirm(server, parsed_pkt, pkt_dst_port,
											 h->path, &pkt_source);
						break;	// Make sure we don't process this further
					}

					// Otherwise, we process and reflect the packet
					if (session_rx != NULL &&
						session_state_is_running(session_rx->state)) {
						if (!(parsed_pkt->flags &
							  HANDSHAKE_FLAG_NEW_TRANSFER)) {
							// This is a handshake that tries to open a new
							// path for the running transfer
							debug_printf(
								"Handling initial packet for existing session");
							count_received_pkt(session_rx, h->path);
							rx_handle_initial(server, session_rx->rx_state,
											  parsed_pkt, pkt_received_at, buf,
											  rbudp_pkt + rbudp_headerlen, len);
						} else {
							debug_printf(
								"Not allowed: Initial packet with NEW_TRANSFER "
								"flag set in existing session");
						}
						break;
					}
					int rx_slot = find_free_rx_slot(server);
					if (rx_slot != -1 &&
						(parsed_pkt->flags & HANDSHAKE_FLAG_NEW_TRANSFER)) {
						// We don't have a running session and this is an
						// attempt to start a new one, go ahead and start a
						// new rx session
						rx_accept_new_session(server, parsed_pkt, &pkt_source,
											  pkt_received_at, buf, pl, len,
											  rx_slot);
					}
					break;

				case CONTROL_PACKET_TYPE_ACK:
					if (control_pkt_payloadlen < ack__len(&cp->payload.ack)) {
						debug_printf("ACK packet too short");
						break;
					}
#ifdef CHECK_SRC_ADDRESS
					if (session_tx != NULL &&
						!src_matches_address(session_tx, &pkt_source)) {
						debug_printf("Dropping packet with unexpected source");
						break;
					}
#endif
					if (session_tx != NULL &&
						session_tx->state == SESSION_STATE_WAIT_CTS) {
						if (cp->payload.ack.num_acks == 0) {
							debug_printf("CTS received");
							count_received_pkt(session_tx, h->path);
							atomic_store(&session_tx->state,
										 SESSION_STATE_RUNNING_DATA);
						}
					}
					if (session_tx != NULL &&
						session_tx->state == SESSION_STATE_RUNNING_DATA) {
						tx_register_acks(&cp->payload.ack,
										 session_tx->tx_state);
						count_received_pkt(session_tx, h->path);
						if (tx_acked_all(session_tx->tx_state)) {
							debug_printf(
								"TX done, received all acks (%d)",
								pkt_dst_port - server->config.port_min - 1);
							quit_session(session_tx, SESSION_ERROR_OK);
						}
					}
					if (session_tx != NULL &&
						session_tx->state == SESSION_STATE_RUNNING_IDX) {
						tx_register_acks_index(&cp->payload.ack,
											   session_tx->tx_state);
						count_received_pkt(session_tx, h->path);
						if (tx_acked_all_index(session_tx->tx_state)) {
							debug_printf(
								"Index transfer done, received all acks");
							reset_tx_state(session_tx->tx_state);
							session_tx->state = SESSION_STATE_WAIT_CTS;
						}
					}
					break;

				case CONTROL_PACKET_TYPE_NACK:
					if (control_pkt_payloadlen < ack__len(&cp->payload.ack)) {
						debug_printf("NACK packet too short");
						break;
					}
#ifdef CHECK_SRC_ADDRESS
					if (session_tx != NULL &&
						!src_matches_address(session_tx, &pkt_source)) {
						debug_printf("Dropping packet with unexpected source");
						break;
					}
#endif
					if (session_tx != NULL &&
						session_state_is_running(session_tx->state)) {
						count_received_pkt(session_tx, h->path);
						nack_trace_push(cp->payload.ack.timestamp,
										cp->payload.ack.ack_nr);
						struct path_set *pathset =
							session_tx->tx_state->pathset;
						if (h->path > pathset->n_paths) {
							// The pathset was updated in the meantime and
							// there are now fewer paths, so ignore this
							break;
						}
						bool nack_track_ok = tx_register_nacks(
							&cp->payload.ack, pathset->paths[h->path].cc_state);
						if (!nack_track_ok) {
							pathset->paths[h->path].nack_errs++;
							if (pathset->paths[h->path].nack_errs >
								NACK_ERRS_ALLOWED) {
								debug_printf("Nack track errs exceeded, resending handshake");
								pathset->paths[h->path].next_handshake_at = now;
								pathset->paths[h->path].nack_errs = 0;
							}
						}
					}
					break;

				case CONTROL_PACKET_TYPE_RTT:;
					debug_printf("RTT received");
					if (session_rx &&
						src_matches_address(session_rx, &pkt_source)) {
						struct receiver_state *rx_state = session_rx->rx_state;
						rx_state->handshake_rtt =
							pkt_received_at - rx_state->sent_initial_at;
						// XXX Could simply include the RTT value for the
						// receiver in this packet, instead of computing it
						debug_printf("Updating RTT to %fs",
									 rx_state->handshake_rtt / 1e9);
					}
					break;

				case CONTROL_PACKET_TYPE_ERR:
					debug_printf("ERR received");
					debug_print_rbudp_pkt(rbudp_pkt, true);
					if (session_rx && src_matches_address(session_rx, &pkt_source)) {
						quit_session(session_rx, cp->payload.err.hercules_error);
						count_received_pkt(session_rx, h->path);
					}
					if (session_tx && src_matches_address(session_tx, &pkt_source)) {
						quit_session(session_tx, cp->payload.err.hercules_error);
						count_received_pkt(session_tx, h->path);
					}
					break;

				default:
					debug_printf("Received control packet of unknown type");
					break;
			}
			if (session_tx) {
				pcc_monitor(session_tx->tx_state);
			}
		}
	}
}

static pthread_t start_thread(struct hercules_server *server, void *(start_routine), void *arg)
{
	pthread_t pt;
	int ret = pthread_create(&pt, NULL, start_routine, arg);
	if(ret)
		exit_with_error(server, ret);
	return pt;
}

static void join_thread(struct hercules_server *server, pthread_t pt)
{
	int ret = pthread_join(pt, NULL);
	if(ret) {
		exit_with_error(server, ret);
	}
}


/// Hercules main
void hercules_main(struct hercules_server *server) {
  debug_printf("Hercules main");

  int ret = xdp_setup(server);
  if (ret != 0){
	  fprintf(stderr, "Error in XDP setup!\n%s\n", strerror(errno));
	  exit(1);
  }

  // Chroot
  if (server->config.chroot_dir){
	  ret = chroot(server->config.chroot_dir);
	  if (ret != 0) {
		  fprintf(stderr, "Error in chroot\n%s\n", strerror(errno));
		  exit(1);
	  }
	  ret = chdir("/");
	  if (ret != 0) {
		  fprintf(stderr, "Error changing to chroot dir\n%s\n", strerror(errno));
		  exit(1);
	  }
  }

  // Drop privileges
  ret = setgid(server->config.drop_gid);
  if (ret != 0) {
    fprintf(stderr, "Error in setgid\n%s\n", strerror(errno));
    exit(1);
  }
  ret = setuid(server->config.drop_uid);
  if (ret != 0) {
    fprintf(stderr, "Error in setuid\n%s\n", strerror(errno));
    exit(1);
  }

  pthread_t trickle_nacks;
  pthread_t trickle_acks;
  pthread_t rx_workers[server->config.n_threads];
  if (!server->config.tx_only) {
	  // Start the NACK sender thread
	  debug_printf("starting NACK trickle thread");
	  trickle_nacks = start_thread(NULL, rx_trickle_nacks, server);

	  // Start the ACK sender thread
	  debug_printf("starting ACK trickle thread");
	  trickle_acks = start_thread(NULL, rx_trickle_acks, server);

	  // Start the RX worker threads
	  for (int i = 0; i < server->config.n_threads; i++) {
		  debug_printf("starting thread rx_p %d", i);
		  rx_workers[i] = start_thread(NULL, rx_p, server->worker_args[i]);
	  }
  }

  pthread_t tx_p_thread;
  pthread_t tx_workers[server->config.n_threads];
  if (!server->config.rx_only) {
	  // Start the TX worker threads
	  for (int i = 0; i < server->config.n_threads; i++) {
		  debug_printf("starting thread tx_send_p %d", i);
		  tx_workers[i] = start_thread(NULL, tx_send_p, server->worker_args[i]);
	  }

	  // Start the TX scheduler thread
	  debug_printf("starting thread tx_p");
	  tx_p_thread = start_thread(NULL, tx_p, server);
  }

  events_p(server);

  if (!server->config.tx_only) {
	  join_thread(server, trickle_acks);
	  join_thread(server, trickle_nacks);
  }
  if (!server->config.rx_only) {
	  join_thread(server, tx_p_thread);
  }
  for (int i = 0; i < server->config.n_threads; i++) {
	  if (!server->config.tx_only) {
		  join_thread(server, rx_workers[i]);
	  }
	  if (!server->config.rx_only) {
		  join_thread(server, tx_workers[i]);
	  }
  }

  xdp_teardown(server);
  exit(0);
}

void usage(){
	fprintf(stderr, "usage: hercules-server [-c config.toml]\n");
	exit(1);
}

#ifndef HERCULES_VERSION
#define HERCULES_VERSION "Version ??"
#endif

#define HERCULES_MAX_INTERFACES 3
int main(int argc, char *argv[]) {
	printf("Starting Hercules server [%s]\n", HERCULES_VERSION);
	unsigned int if_idxs[HERCULES_MAX_INTERFACES];
	int n_interfaces = 0;
	char *config_path = NULL;
	struct hercules_config config;
	memset(&config, 0, sizeof(config));
	// Set defaults
	config.monitor_socket = HERCULES_DEFAULT_MONITOR_SOCKET;
	config.server_socket = HERCULES_DEFAULT_DAEMON_SOCKET;
	config.drop_uid = 0;
	config.drop_gid = 0;
	config.queue = 0;
	config.configure_queues = true;
	config.enable_pcc = true;
	config.enable_multibuf = true;
	config.rate_limit = 3333333;
	config.n_threads = 1;
	config.xdp_mode = XDP_MODE_UNSPEC;

	// Parse command line args (there is only one)
	int opt;
	while ((opt = getopt(argc, argv, "c:")) != -1) {
		switch (opt) {
			case 'c':
				config_path = optarg;
				break;
			default:
				usage();
		}
	}

	// Open and parse config file
	// We use the command line option, if supplied, otherwise look for
	// the files specified by HERCULES_CWD_CONFIG_PATH,
	// and then HERCULES_DEFAULT_CONFIG_PATH.
	FILE *config_file;
	char errbuf[200];
	if (config_path != NULL) {
		config_file = fopen(config_path, "r");
		fprintf(stderr, "Using config file %s\n", config_path);
	} else {
		char *config_paths[2] = {HERCULES_CWD_CONFIG_PATH,
								 HERCULES_DEFAULT_CONFIG_PATH};
		for (int p = 0; p < 2; p++) {
			config_file = fopen(config_paths[p], "r");
			if (config_file) {
				fprintf(stderr, "Using config file %s\n", config_paths[p]);
				break;
			}
		}
	}
	if (!config_file) {
		fprintf(stderr, "Cannot open config file!\n");
		exit(1);
	}

	toml_table_t *conf = toml_parse_file(config_file, errbuf, sizeof(errbuf));
	fclose(config_file);
	if (!conf) {
		fprintf(stderr, "Error parsing config file: %s", errbuf);
		exit(1);
	}

	// Socket paths
	toml_datum_t monitor_socket = toml_string_in(conf, "MonitorSocket");
	if (monitor_socket.ok) {
		config.monitor_socket = monitor_socket.u.s;
	} else {
		if (toml_key_exists(conf, "MonitorSocket")) {
			fprintf(stderr, "Error parsing MonitorSocket\n");
			exit(1);
		}
	}
	toml_datum_t server_socket = toml_string_in(conf, "ServerSocket");
	if (server_socket.ok) {
		config.server_socket = server_socket.u.s;
	} else {
		if (toml_key_exists(conf, "ServerSocket")) {
			fprintf(stderr, "Error parsing ServerSocket\n");
			exit(1);
		}
	}

	// User/group to drop privileges
	toml_datum_t drop_user = toml_string_in(conf, "DropUser");
	if (drop_user.ok) {
		struct passwd *user = getpwnam(drop_user.u.s);
		if (!user){
			fprintf(stderr, "Error looking up user\n");
			exit(1);
		}
		config.drop_uid = user->pw_uid;
		config.drop_gid = user->pw_gid;
	} else {
		if (toml_key_exists(conf, "DropUser")) {
			fprintf(stderr, "Error parsing DropUser\n");
			exit(1);
		}
	}

	toml_datum_t chroot_dir = toml_string_in(conf, "ChrootDir");
	if (chroot_dir.ok) {
		config.chroot_dir = chroot_dir.u.s;
	} else {
		if (toml_key_exists(conf, "ChrootDir")) {
			fprintf(stderr, "Error parsing ChrootDir\n");
			exit(1);
		}
	}

	if (config.drop_uid == 0 && config.chroot_dir == NULL) {
		fprintf(stderr,
				"WARNING: DropUser or ChrootDir config option not set."
				"Running Hercules as root is not secure!\n"
				"See the documentation for more information.\n");
	}

	// Listening address
	toml_datum_t listen_addr = toml_string_in(conf, "ListenAddress");
	if (!listen_addr.ok) {
		fprintf(stderr, "Missing required ListenAddress in config file?\n");
		exit(1);
	}
	// Expect something of the form: 17-ffaa:1:fe2,192.168.50.2:123
	u64 ia;
	u16 *ia_ptr = (u16 *)&ia;
	char ip_str[100];
	u16 port;
	int ret = sscanf(listen_addr.u.s, "%hu-%hx:%hx:%hx,%99[^:]:%hu", ia_ptr + 3,
					 ia_ptr + 2, ia_ptr + 1, ia_ptr + 0, ip_str, &port);
	if (ret != 6) {
		fprintf(stderr, "Error parsing listen address\n");
		exit(1);
	}
	config.local_addr.ia = htobe64(ia);
	config.local_addr.port = htons(port);
	ret = inet_pton(AF_INET, ip_str, &config.local_addr.ip);
	if (ret != 1) {
		fprintf(stderr, "Error parsing listen address\n");
		exit(1);
	}

	// NIC Queue
	toml_datum_t queue = toml_int_in(conf, "Queue");
	if (queue.ok) {
		config.queue = queue.u.i;
	} else {
		if (toml_key_exists(conf, "Queue")) {
			fprintf(stderr, "Error parsing Queue\n");
			exit(1);
		}
	}

	// Automatic queue configuration
	toml_datum_t configure_queues = toml_bool_in(conf, "ConfigureQueues");
	if (configure_queues.ok) {
		config.configure_queues = (configure_queues.u.b);
	} else {
		if (toml_key_exists(conf, "ConfigureQueues")) {
			fprintf(stderr, "Error parsing ConfigureQueues\n");
			exit(1);
		}
	}

	// PCC enable
	toml_datum_t enable_pcc = toml_bool_in(conf, "EnablePCC");
	if (enable_pcc.ok) {
		config.enable_pcc = (enable_pcc.u.b);
	} else {
		if (toml_key_exists(conf, "EnablePCC")) {
			fprintf(stderr, "Error parsing EnablePCC\n");
			exit(1);
		}
	}

	// XDP Zerocopy
	toml_datum_t zerocopy_enabled = toml_bool_in(conf, "XDPZeroCopy");
	if (zerocopy_enabled.ok) {
		config.xdp_mode = (zerocopy_enabled.u.b) ? XDP_MODE_NATIVE : XDP_MODE_SKB;
	} else {
		if (toml_key_exists(conf, "XDPZeroCopy")) {
			fprintf(stderr, "Error parsing XDPZeroCopy\n");
			exit(1);
		}
	}

	// XDP multibuf enable
	toml_datum_t enable_multibuf = toml_bool_in(conf, "XDPMultiBuffer");
	if (enable_multibuf.ok) {
		config.enable_multibuf = (enable_multibuf.u.b);
	} else {
		if (toml_key_exists(conf, "XDPMultiBuffer")) {
			fprintf(stderr, "Error parsing XDPMultiBuffer\n");
			exit(1);
		}
	}

	// RX/TX only
	toml_datum_t tx_only = toml_bool_in(conf, "TxOnly");
	if (tx_only.ok) {
		config.tx_only = tx_only.u.b;
	} else {
		if (toml_key_exists(conf, "TxOnly")) {
			fprintf(stderr, "Error parsing TxOnly\n");
			exit(1);
		}
	}
	toml_datum_t rx_only = toml_bool_in(conf, "RxOnly");
	if (rx_only.ok) {
		config.rx_only = rx_only.u.b;
	} else {
		if (toml_key_exists(conf, "RxOnly")) {
			fprintf(stderr, "Error parsing RxOnly\n");
			exit(1);
		}
	}
	if (config.tx_only && config.rx_only) {
		fprintf(stderr, "Error: Both TxOnly and RxOnly set");
		exit(1);
	}

	// Worker threads
	toml_datum_t nthreads = toml_int_in(conf, "NumThreads");
	if (nthreads.ok) {
		config.n_threads = nthreads.u.i;
	} else {
		if (toml_key_exists(conf, "NumThreads")) {
			fprintf(stderr, "Error parsing NumThreads\n");
			exit(1);
		}
	}

	// Worker threads
	toml_datum_t rate_limit = toml_int_in(conf, "RateLimit");
	if (rate_limit.ok) {
		config.rate_limit = rate_limit.u.i;
	} else {
		if (toml_key_exists(conf, "RateLimit")) {
			fprintf(stderr, "Error parsing RateLimit\n");
			exit(1);
		}
	}

	// Interfaces
	toml_array_t *interfaces = toml_array_in(conf, "Interfaces");
	if (!interfaces || toml_array_nelem(interfaces) == 0) {
		fprintf(stderr, "Missing required Interfaces in config file?\n");
		exit(1);
	}

	for (int i = 0; i < toml_array_nelem(interfaces); i++) {
		toml_datum_t this_if = toml_string_at(interfaces, i);
		if (!this_if.ok){
			fprintf(stderr, "Error parsing interfaces?\n");
			exit(1);
		}
		debug_printf("Using interface %s", this_if.u.s);
		if (n_interfaces >= HERCULES_MAX_INTERFACES) {
			fprintf(stderr, "Too many interfaces specified\n");
			exit(1);
		}
		if_idxs[n_interfaces] = if_nametoindex(this_if.u.s);
		if (if_idxs[n_interfaces] == 0) {
			fprintf(stderr, "No such interface: %s\n", this_if.u.s);
			exit(1);
		}
		n_interfaces++;
	}

	struct sockaddr_un dummy;
	if (strlen(config.monitor_socket) >= sizeof(dummy.sun_path)) {
		fprintf(stderr, "Monitor socket path too long (max %ld)",
				sizeof(dummy.sun_path) - 1);
	}
	if (strlen(config.server_socket) >= sizeof(dummy.sun_path)) {
		fprintf(stderr, "Server socket path too long (max %ld)",
				sizeof(dummy.sun_path) - 1);
	}

	// The strings allocated by the toml parser (socket paths) are
	// intentionally not freed, as pointers to them still exist in the
	// server config.

	debug_printf(
		"Starting Hercules using queue %d, queue config %d, %d worker "
		"threads, "
		"xdp mode 0x%x, "
		"Rate limit %d, PCC %d",
		config.queue, config.configure_queues, config.n_threads,
		config.xdp_mode, config.rate_limit, config.enable_pcc);

	struct hercules_server *server =
		hercules_init_server(config, if_idxs, n_interfaces);

	// Register a handler for SIGINT/SIGTERM for clean shutdown
	struct sigaction act = {0};
	act.sa_handler = hercules_stop;
	act.sa_flags = SA_RESETHAND;
	ret = sigaction(SIGINT, &act, NULL);
	if (ret == -1) {
		fprintf(stderr, "Error registering signal handler\n%s\n", strerror(errno));
		exit(1);
	}
	ret = sigaction(SIGTERM, &act, NULL);
	if (ret == -1) {
		fprintf(stderr, "Error registering signal handler\n%s\n", strerror(errno));
		exit(1);
	}

	hercules_main(server);
}

/// Local Variables:
/// outline-regexp: "/// "
/// eval:(outline-minor-mode 1)
/// End:
