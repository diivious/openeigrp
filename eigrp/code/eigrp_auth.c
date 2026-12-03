/*
 * EIGRP Authnication functions to support sending and receiving of EIGRP
 * Packets. Copyright (C) 2023, 2026 Authors: Donnie Savage
 */
#include <arpa/inet.h>
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "eigrp.h"
#include "eigrp_log.h"
#include "eigrp_structs.h"
#include "eigrp_interface.h"
#include "eigrp_neighbor.h"
#include "eigrp_packet.h"
#include "eigrp_auth.h"
#include "eigrp_sys.h"
#include "eigrp_rib.h"
#include "eigrp_checksum.h"
static const unsigned char zeropad[16] = {0};


static bool eigrp_auth_sequence_newer(uint32_t received_wire,
				      uint32_t stored_wire)
{
	uint32_t received = ntohl(received_wire);
	uint32_t stored = ntohl(stored_wire);
	uint32_t delta = received - stored;

	/* A new neighbor has no prior sequence: accept any nonzero start,
	 * including values above INT32_MAX. Thereafter use half-range serial
	 * arithmetic to reject stale packets and permit 32-bit wraparound. */
	if (received == 0)
		return false;
	if (stored == 0)
		return true;
	return delta != 0 && delta < 0x80000000U;
}

/* Cisco IOS XE sends zero in the MD5 and SHA256 key sequence fields,
 * including SHA256 with a keychain. Permit that profile
 * only until a nonzero cryptographic sequence is observed. Zero-sequence
 * peers have no sequence-based replay defense; the digest remains mandatory. */
static bool eigrp_auth_sequence_accept(uint32_t received_wire,
				       uint32_t stored_wire, bool allow_zero)
{
	if (received_wire == 0)
		return allow_zero && stored_wire == 0;
	return eigrp_auth_sequence_newer(received_wire, stored_wire);
}

/* Each actual interface transmission receives a fresh cryptographic sequence.
 * RTP retransmissions preserve their RTP sequence, not their auth sequence.
 * Packet construction places a placeholder TLV; paced dequeue signs it. */
static uint32_t eigrp_auth_sequence_next(eigrp_intf_t *ei)
{
	if (++ei->crypt_seqnum == 0)
		++ei->crypt_seqnum;
	return htonl(ei->crypt_seqnum);
}

/* Complete admission for Hellos that entered ingress before the AF created
 * the neighbor. Caller holds peer_lock. This is not a second authentication
 * path: the packet was signed and admitted by the receiver already. */
bool eigrp_auth_discovery_sequence_accept(eigrp_nbr_t *nbr,
					  const struct eigrp_header *header)
{
	const struct TLV_MD5_Authentication_Type *auth;
	bool accepted;

	if (!nbr || !header)
		return false;
	if (nbr->ei->params.auth_type == EIGRP_AUTH_TYPE_NONE)
		return true;
	auth = (const struct TLV_MD5_Authentication_Type *)header->tlv;
	accepted = eigrp_auth_sequence_accept(
		auth->key_sequence, nbr->crypt_seqnum,
		nbr->ei->params.auth_type == EIGRP_AUTH_TYPE_MD5
			|| (nbr->ei->params.auth_type == EIGRP_AUTH_TYPE_SHA256
			    && nbr->ei->params.auth_password));
	if (!accepted)
		return false;
	nbr->crypt_seqnum = auth->key_sequence;
	return true;
}

bool eigrp_auth_material_available(const eigrp_intf_t *ei)
{
	if (!ei)
		return false;
	if (ei->params.auth_type == EIGRP_AUTH_TYPE_SHA256)
		return ei->params.auth_password != NULL;
	return ei->params.auth_password || ei->params.auth_keychain;
}

static bool eigrp_auth_key_get(eigrp_intf_t *ei, uint32_t *key_id, char *key,
			       size_t key_size)
{
	if (!ei || !key || key_size == 0)
		return false;

	if (ei->params.auth_type == EIGRP_AUTH_TYPE_SHA256
	    && ei->params.auth_password) {
		size_t len = strlen(ei->params.auth_password);
		if (len >= key_size)
			return false;
		memcpy(key, ei->params.auth_password, len + 1);
		if (key_id)
			*key_id = 0;
		return true;
	}

	return ei->params.auth_keychain
	       && eigrp_sys_auth_key_lookup(ei->params.auth_keychain, key_id,
					    key, key_size);
}

/* Cisco SHA256 requires the direct password even when a keychain is
 * configured. A keychain supplies an additional secret and the on-wire ID.
 * The host selects a valid send key or accepts the exact received key ID.
 * Without a keychain the direct-password profile uses key ID zero.
 */
static bool eigrp_auth_sha256_key_get(eigrp_intf_t *ei, bool receive,
				      uint32_t *key_id, char *secret,
				      size_t size)
{
	if (!ei || !key_id || !secret || !size || !ei->params.auth_password
	    || !ei->params.auth_password[0])
		return false;
	secret[0] = '\0';
	if (!ei->params.auth_keychain) {
		if (receive)
			return *key_id == 0;
		*key_id = 0;
		return true;
	}
	if (receive)
		return *key_id != 0
		       && eigrp_sys_auth_key_accept(ei->params.auth_keychain,
						    *key_id, secret, size);
	return eigrp_sys_auth_key_lookup(ei->params.auth_keychain, key_id,
					 secret, size)
	       && *key_id != 0;
}

/* IOS XE SHA256 HMAC key: keychain secret (when configured), newline,
 * direct password, and printable source address. Verified against CSR1000v
 * IPv4 Hello and UPDATE captures using key IDs 17 and 18. */
static bool eigrp_auth_sha256_key_build(const eigrp_intf_t *ei,
					const char *secret, const char *source,
					unsigned char *buffer, size_t capacity,
					size_t *length)
{
	size_t prefix, password, address;

	if (!ei || !ei->params.auth_password || !secret || !source || !buffer
	    || !length)
		return false;
	prefix = strlen(secret);
	password = strlen(ei->params.auth_password);
	address = strlen(source);
	if (prefix >= capacity || password >= capacity - prefix
	    || address > capacity - prefix - password - 1)
		return false;
	memcpy(buffer, secret, prefix);
	buffer[prefix] = '\n';
	memcpy(buffer + prefix + 1, ei->params.auth_password, password);
	memcpy(buffer + prefix + 1 + password, source, address);
	*length = prefix + 1 + password + address;
	return true;
}

/* MD5 receive keys are selected by the exact on-wire ID, not by the
 * locally active send key. The host enforces the independent accept lifetime.
 */
static bool eigrp_auth_md5_key_accept(eigrp_intf_t *ei, uint32_t key_id,
				      char *key, size_t size)
{
	return ei && ei->params.auth_keychain
	       && eigrp_sys_auth_key_accept(ei->params.auth_keychain, key_id,
					    key, size);
}

static bool eigrp_auth_sha256_source(eigrp_intf_t *ei, eigrp_nbr_t *nbr,
				     char *text, size_t text_size)
{
	const void *address;
	int af;

	if (nbr) {
		af = nbr->src.afi;
		address = af == AF_INET6 ? (const void *)&nbr->src.ip.v6
					 : (const void *)&nbr->src.ip.v4;
	} else if (ei && ei->address.address.afi == EIGRP_AFI_IPV6) {
		af = AF_INET6;
		address = ei->address.address.bytes;
	} else if (ei) {
		af = AF_INET;
		address = ei->address.address.bytes;
	} else {
		return false;
	}

	if (!inet_ntop(af, address, text, text_size))
		return false;

	/* Cisco encodes the compressed IPv6 source as uppercase ASCII for
	 * direct-password SHA256. The IPv6 keychain profile is not yet
	 * verified. */
	if (af == AF_INET6 && ei && ei->params.auth_password) {
		for (char *p = text; *p; ++p)
			if (*p >= 'a' && *p <= 'f')
				*p += 'A' - 'a';
	}
	return true;
}

/*
 * Cisco MD5 covers the first packet_length - EIGRP_HEADER_LEN bytes,
 * with the checksum cleared and the digest slot replaced by the key padded
 * to 16 bytes. This includes only the first 40 bytes of a 60-byte INIT and
 * excludes the final 20 bytes of all packets. Confirmed by Cisco captures.
 * Keep the historical OpenEIGRP calculation for keys longer than 16 bytes;
 * Cisco handling of these keys has not been established by capture.
 */
_Static_assert(EIGRP_MD5_BASIC_COMPUTE
		       == EIGRP_HEADER_LEN
				  + offsetof(struct TLV_MD5_Authentication_Type,
					     digest),
	       "MD5 prefix must end at the digest field");
_Static_assert(sizeof(struct TLV_MD5_Authentication_Type)
		       == EIGRP_AUTH_MD5_TLV_SIZE,
	       "MD5 TLV size mismatch");

static bool
eigrp_auth_md5_compute(const uint8_t *packet, size_t packet_len,
		       const char *key, uint8_t flags,
		       unsigned char digest[EIGRP_AUTH_TYPE_MD5_LEN])
{
	const size_t tlv_end = EIGRP_HEADER_LEN + EIGRP_AUTH_MD5_TLV_SIZE;
	size_t key_len, covered, prefix, remaining, count;
	eigrp_md5_ctx_t ctx;

	if (!packet || !key || !digest || packet_len < tlv_end
	    || packet_len > UINT_MAX
	    || !(flags
		 & (EIGRP_AUTH_BASIC_HELLO_FLAG | EIGRP_AUTH_UPDATE_INIT_FLAG
		    | EIGRP_AUTH_UPDATE_FLAG)))
		return false;

	key_len = strlen(key);
	memset(&ctx, 0, sizeof(ctx));
	eigrp_md5_init(&ctx);

	if (key_len > sizeof(zeropad)) {
		/* Preserve existing OpenEIGRP behavior for unverified long
		 * keys. */
		eigrp_md5_update(&ctx, packet, EIGRP_MD5_BASIC_COMPUTE);
		eigrp_md5_update(&ctx, key, (unsigned int)key_len);
		if (!(flags & EIGRP_AUTH_BASIC_HELLO_FLAG)
		    && packet_len > tlv_end)
			eigrp_md5_update(&ctx, packet + tlv_end,
					 (unsigned int)(packet_len - tlv_end));
	} else {
		covered = packet_len - EIGRP_HEADER_LEN;
		prefix = covered < EIGRP_MD5_BASIC_COMPUTE
				 ? covered
				 : EIGRP_MD5_BASIC_COMPUTE;
		eigrp_md5_update(&ctx, packet, (unsigned int)prefix);
		remaining = covered - prefix;
		if (remaining) {
			count = remaining < key_len ? remaining : key_len;
			eigrp_md5_update(&ctx, key, (unsigned int)count);
			remaining -= count;
			if (remaining && count < sizeof(zeropad)) {
				size_t zeros = sizeof(zeropad) - count;
				if (zeros > remaining)
					zeros = remaining;
				eigrp_md5_update(&ctx, zeropad,
						 (unsigned int)zeros);
				remaining -= zeros;
			}
			if (remaining)
				eigrp_md5_update(&ctx, packet + tlv_end,
						 (unsigned int)remaining);
		}
	}

	eigrp_md5_final(digest, &ctx);
	return true;
}

int eigrp_make_md5_digest(eigrp_intf_t *ei, eigrp_stream_t *s, uint8_t flags)
{
	char key_string[PLAINTEXT_LENGTH + 1] = {0};
	unsigned char digest[EIGRP_AUTH_TYPE_MD5_LEN];
	struct TLV_MD5_Authentication_Type *auth_tlv;
	uint32_t key_id = 0;
	bool valid;

	if (!ei || !s || !s->data
	    || s->endp < EIGRP_HEADER_LEN + EIGRP_AUTH_MD5_TLV_SIZE
	    || s->endp > s->size)
		return 0;

	if (!eigrp_auth_key_get(ei, &key_id, key_string, sizeof(key_string)))
		return 0;

	/* Selection may change between packet construction and paced send. */
	auth_tlv = (struct TLV_MD5_Authentication_Type *)(s->data
							  + EIGRP_HEADER_LEN);
	auth_tlv->key_id = htonl(key_id);
	valid = eigrp_auth_md5_compute(s->data, s->endp, key_string, flags,
				       digest);
	memset(key_string, 0, sizeof(key_string));
	if (!valid)
		return 0;

	memcpy(auth_tlv->digest, digest, sizeof(digest));
	return EIGRP_AUTH_TYPE_MD5_LEN;
}

int eigrp_check_md5_digest(eigrp_stream_t *s,
			   struct TLV_MD5_Authentication_Type *authTLV,
			   eigrp_nbr_t *nbr, uint8_t flags)
{
	unsigned char digest[EIGRP_AUTH_TYPE_MD5_LEN];
	unsigned char original[EIGRP_AUTH_TYPE_MD5_LEN];
	char key_string[PLAINTEXT_LENGTH + 1] = {0};
	struct eigrp_header *header;
	uint16_t saved_checksum;
	bool valid;

	if (!s || !s->data || !authTLV || !nbr || !nbr->ei
	    || s->endp < EIGRP_HEADER_LEN + EIGRP_AUTH_MD5_TLV_SIZE
	    || s->endp > s->size
	    || (uint8_t *)authTLV != s->data + EIGRP_HEADER_LEN)
		return 0;

	if (ntohs(authTLV->type) != EIGRP_TLV_AUTH
	    || ntohs(authTLV->length) != EIGRP_AUTH_MD5_TLV_SIZE
	    || ntohs(authTLV->auth_type) != EIGRP_AUTH_TYPE_MD5
	    || ntohs(authTLV->auth_length) != EIGRP_AUTH_TYPE_MD5_LEN)
		return 0;

	if (!eigrp_auth_sequence_accept(authTLV->key_sequence,
					nbr->crypt_seqnum, true)) {
		eigrp_log(
			EIGRP_LOG_WARNING,
			"interface %s: eigrp_check_md5 bad sequence %u (expect %u)",
			eigrp_intf_name_string(nbr->ei),
			ntohl(authTLV->key_sequence), ntohl(nbr->crypt_seqnum));
		return 0;
	}

	if (!eigrp_auth_md5_key_accept(nbr->ei, ntohl(authTLV->key_id),
				       key_string, sizeof(key_string))) {
		eigrp_log(
			EIGRP_LOG_WARNING,
			"Interface %s: Expected key value not found in config",
			nbr->ei->name);
		return 0;
	}

	header = (struct eigrp_header *)s->data;
	saved_checksum = header->checksum;
	header->checksum = 0;
	memcpy(original, authTLV->digest, sizeof(original));
	memset(authTLV->digest, 0, sizeof(original));

	valid = eigrp_auth_md5_compute(s->data, s->endp, key_string, flags,
				       digest);
	memcpy(authTLV->digest, original, sizeof(original));
	header->checksum = saved_checksum;
	memset(key_string, 0, sizeof(key_string));

	if (!valid || memcmp(original, digest, sizeof(original)) != 0) {
		eigrp_log(EIGRP_LOG_WARNING,
			  "interface %s: eigrp_check_md5 checksum mismatch",
			  eigrp_intf_name_string(nbr->ei));
		return 0;
	}

	nbr->crypt_seqnum = authTLV->key_sequence;
	return 1;
}

int eigrp_make_sha256_digest(eigrp_intf_t *ei, eigrp_stream_t *s, uint8_t flags)
{
	char secret[PLAINTEXT_LENGTH + 1] = {0};
	uint32_t key_id = 0;
	char source_ip[INET6_ADDRSTRLEN] = {0};
	unsigned char digest[EIGRP_AUTH_TYPE_SHA256_LEN];
	unsigned char key_buffer[2 * PLAINTEXT_LENGTH + 1 + INET6_ADDRSTRLEN] =
		{0};
	eigrp_hmac_sha256_ctx_t ctx;
	size_t backup_get, backup_end, key_len;
	struct TLV_SHA256_Authentication_Type *auth_tlv;
	int result = 0;

	(void)flags;
	if (!ei || !s || !s->data
	    || s->endp < EIGRP_HEADER_LEN + EIGRP_AUTH_SHA256_TLV_SIZE
	    || s->endp > s->size)
		return 0;
	backup_end = s->endp;
	backup_get = s->getp;
	auth_tlv = eigrp_auth_tlv_sha256_create();
	if (!auth_tlv)
		return 0;

	eigrp_stream_set_getp(s, EIGRP_HEADER_LEN);
	eigrp_stream_get(auth_tlv, s, EIGRP_AUTH_SHA256_TLV_SIZE);
	eigrp_stream_set_getp(s, backup_get);
	if (!eigrp_auth_sha256_key_get(ei, false, &key_id, secret,
				       sizeof(secret))
	    || !eigrp_auth_sha256_source(ei, NULL, source_ip, sizeof(source_ip))
	    || !eigrp_auth_sha256_key_build(ei, secret, source_ip, key_buffer,
					    sizeof(key_buffer), &key_len))
		goto out;

	/* Send-key lifetime may have changed since the TLV was queued. */
	auth_tlv->key_id = htonl(key_id);
	memset(auth_tlv->digest, 0, sizeof(auth_tlv->digest));
	eigrp_stream_set_endp(s, EIGRP_HEADER_LEN);
	eigrp_stream_put(s, auth_tlv, EIGRP_AUTH_SHA256_TLV_SIZE);
	eigrp_stream_set_endp(s, backup_end);

	eigrp_hmac_sha256_init(&ctx, key_buffer, key_len);
	eigrp_hmac_sha256_update(&ctx, s->data, backup_end);
	eigrp_hmac_sha256_final(digest, &ctx);

	memcpy(auth_tlv->digest, digest, sizeof(digest));
	eigrp_stream_set_endp(s, EIGRP_HEADER_LEN);
	eigrp_stream_put(s, auth_tlv, EIGRP_AUTH_SHA256_TLV_SIZE);
	eigrp_stream_set_endp(s, backup_end);
	result = EIGRP_AUTH_TYPE_SHA256_LEN;
out:
	eigrp_auth_tlv_sha256_delete(auth_tlv);
	memset(secret, 0, sizeof(secret));
	memset(key_buffer, 0, sizeof(key_buffer));
	return result;
}

int eigrp_check_sha256_digest(eigrp_stream_t *s,
			      struct TLV_SHA256_Authentication_Type *authTLV,
			      eigrp_nbr_t *nbr, uint8_t flags)
{
	char secret[PLAINTEXT_LENGTH + 1] = {0};
	char source_ip[INET6_ADDRSTRLEN] = {0};
	unsigned char digest[EIGRP_AUTH_TYPE_SHA256_LEN];
	unsigned char original[EIGRP_AUTH_TYPE_SHA256_LEN];
	unsigned char key_buffer[2 * PLAINTEXT_LENGTH + 1 + INET6_ADDRSTRLEN] =
		{0};
	eigrp_hmac_sha256_ctx_t ctx;
	struct eigrp_header *header;
	uint32_t key_id;
	uint16_t saved_checksum;
	size_t key_len;
	int valid;

	(void)flags;
	if (!s || !s->data || !authTLV || !nbr || !nbr->ei
	    || s->endp < EIGRP_HEADER_LEN + EIGRP_AUTH_SHA256_TLV_SIZE
	    || s->endp > s->size
	    || (uint8_t *)authTLV != s->data + EIGRP_HEADER_LEN)
		return 0;
	if (ntohs(authTLV->type) != EIGRP_TLV_AUTH
	    || ntohs(authTLV->length) != EIGRP_AUTH_SHA256_TLV_SIZE
	    || ntohs(authTLV->auth_type) != EIGRP_AUTH_TYPE_SHA256
	    || ntohs(authTLV->auth_length) != EIGRP_AUTH_TYPE_SHA256_LEN)
		return 0;
	if (!eigrp_auth_sequence_accept(authTLV->key_sequence,
					nbr->crypt_seqnum,
					nbr->ei->params.auth_password != NULL))
		return 0;
	key_id = ntohl(authTLV->key_id);
	if (!eigrp_auth_sha256_key_get(nbr->ei, true, &key_id, secret,
				       sizeof(secret))
	    || !eigrp_auth_sha256_source(nbr->ei, nbr, source_ip,
					 sizeof(source_ip))
	    || !eigrp_auth_sha256_key_build(nbr->ei, secret, source_ip,
					    key_buffer, sizeof(key_buffer),
					    &key_len)) {
		memset(secret, 0, sizeof(secret));
		memset(key_buffer, 0, sizeof(key_buffer));
		return 0;
	}

	header = (struct eigrp_header *)s->data;
	saved_checksum = header->checksum;
	header->checksum = 0;
	memcpy(original, authTLV->digest, sizeof(original));
	memset(authTLV->digest, 0, sizeof(authTLV->digest));

	eigrp_hmac_sha256_init(&ctx, key_buffer, key_len);
	eigrp_hmac_sha256_update(&ctx, s->data, s->endp);
	eigrp_hmac_sha256_final(digest, &ctx);

	memcpy(authTLV->digest, original, sizeof(original));
	header->checksum = saved_checksum;
	valid = memcmp(original, digest, sizeof(original)) == 0;
	if (valid)
		nbr->crypt_seqnum = authTLV->key_sequence;
	memset(secret, 0, sizeof(secret));
	memset(key_buffer, 0, sizeof(key_buffer));
	return valid;
}

uint16_t eigrp_auth_tlv_md5_encode(eigrp_stream_t *s, eigrp_intf_t *ei)
{
	char key_string[PLAINTEXT_LENGTH + 1] = {0};
	uint32_t key_id = 0;
	struct TLV_MD5_Authentication_Type *authTLV;

	if (!s || !ei)
		return 0;
	authTLV = eigrp_auth_tlv_md5_create();
	if (!authTLV)
		return 0;

	authTLV->type = htons(EIGRP_TLV_AUTH);
	authTLV->length = htons(EIGRP_AUTH_MD5_TLV_SIZE);
	authTLV->auth_type = htons(EIGRP_AUTH_TYPE_MD5);
	authTLV->auth_length = htons(EIGRP_AUTH_TYPE_MD5_LEN);
	memset(authTLV->Nullpad, 0, sizeof(authTLV->Nullpad));

	if (eigrp_auth_key_get(ei, &key_id, key_string, sizeof(key_string))) {
		authTLV->key_id = htonl(key_id);
		authTLV->key_sequence = 0;
		memset(authTLV->digest, 0, EIGRP_AUTH_TYPE_MD5_LEN);
		eigrp_stream_put(s, authTLV,
				 sizeof(struct TLV_MD5_Authentication_Type));
		eigrp_auth_tlv_md5_delete(authTLV);
		return EIGRP_AUTH_MD5_TLV_SIZE;
	}

	eigrp_auth_tlv_md5_delete(authTLV);

	return 0;
}

uint16_t eigrp_auth_tlv_sha256_encode(eigrp_stream_t *s, eigrp_intf_t *ei)
{
	char secret[PLAINTEXT_LENGTH + 1] = {0};
	uint32_t key_id = 0;
	struct TLV_SHA256_Authentication_Type *authTLV;

	if (!s || !ei)
		return 0;
	authTLV = eigrp_auth_tlv_sha256_create();
	if (!authTLV)
		return 0;

	authTLV->type = htons(EIGRP_TLV_AUTH);
	authTLV->length = htons(EIGRP_AUTH_SHA256_TLV_SIZE);
	authTLV->auth_type = htons(EIGRP_AUTH_TYPE_SHA256);
	authTLV->auth_length = htons(EIGRP_AUTH_TYPE_SHA256_LEN);
	memset(authTLV->Nullpad, 0, sizeof(authTLV->Nullpad));

	if (eigrp_auth_sha256_key_get(ei, false, &key_id, secret,
				      sizeof(secret))) {
		authTLV->key_id = htonl(key_id);
		authTLV->key_sequence = 0;
		memset(authTLV->digest, 0, EIGRP_AUTH_TYPE_SHA256_LEN);
		eigrp_stream_put(s, authTLV,
				 sizeof(struct TLV_SHA256_Authentication_Type));
		memset(secret, 0, sizeof(secret));
		eigrp_auth_tlv_sha256_delete(authTLV);
		return EIGRP_AUTH_SHA256_TLV_SIZE;
	}

	memset(secret, 0, sizeof(secret));
	eigrp_auth_tlv_sha256_delete(authTLV);
	return 0;
}

struct TLV_MD5_Authentication_Type *eigrp_auth_tlv_md5_create(void)
{
	struct TLV_MD5_Authentication_Type *new;

	new = calloc(1, sizeof(struct TLV_MD5_Authentication_Type));

	return new;
}

void eigrp_auth_tlv_md5_delete(struct TLV_MD5_Authentication_Type *authTLV)
{
	free(authTLV);
}

struct TLV_SHA256_Authentication_Type *eigrp_auth_tlv_sha256_create(void)
{
	struct TLV_SHA256_Authentication_Type *new;

	new = calloc(1, sizeof(struct TLV_SHA256_Authentication_Type));

	return new;
}

void eigrp_auth_tlv_sha256_delete(
	struct TLV_SHA256_Authentication_Type *authTLV)
{
	free(authTLV);
}


/* Runtime credentials are read by packet ingress with peer_lock held.
 * Writers prepare copies first and publish pointers and mode together under
 * that same lock. Retired material is unreachable after the lock is released.
 * Never acquire work_lock or dispatch to the AF while holding peer_lock.
 */
static void eigrp_auth_password_free(char *password)
{
	volatile unsigned char *ptr;
	size_t length;

	if (!password)
		return;
	length = strlen(password);
	ptr = (volatile unsigned char *)password;
	while (length--)
		*ptr++ = 0;
	free(password);
}

static void eigrp_auth_runtime_mode_set(eigrp_intf_t *ei, int mode,
					char *password)
{
	char *old;

	pthread_mutex_lock(&ei->eigrp->peer_lock);
	old = ei->params.auth_password;
	ei->params.auth_password = password;
	ei->params.auth_type = mode;
	pthread_mutex_unlock(&ei->eigrp->peer_lock);
	eigrp_auth_password_free(old);
}

static void eigrp_auth_runtime_keychain_set(eigrp_intf_t *ei, char *keychain)
{
	char *old;

	pthread_mutex_lock(&ei->eigrp->peer_lock);
	old = ei->params.auth_keychain;
	ei->params.auth_keychain = keychain;
	pthread_mutex_unlock(&ei->eigrp->peer_lock);
	free(old);
}

static char *eigrp_auth_string_dup(const char *value)
{
	size_t len;
	char *copy;

	if (!value)
		return NULL;
	len = strlen(value) + 1;
	copy = malloc(len);
	if (!copy)
		return NULL;
	memcpy(copy, value, len);
	return copy;
}

/*
 * Syntax:
 *   Classic: `ip authentication mode eigrp AS <md5|hmac-sha-256>` / `no ip
 * authentication mode eigrp AS [...]` Named: `authentication mode
 * <md5|hmac-sha-256 ...>` / `no authentication mode` Supported: Classic / Named
 * Placement:
 *   Classic: interface mode through the FRR northbound adapter
 *   Named: af-interface mode through the same EIGRP target
 * Description:
 * Selects or removes packet authentication for a named EIGRP interface.
 * MD5 and plaintext HMAC-SHA-256 (direct password, optionally with
 * keychain send/accept selection) have live runtime paths.
 */
typedef enum eigrp_auth_message_type {
	EIGRP_AUTH_MESSAGE_MODE,
	EIGRP_AUTH_MESSAGE_KEYCHAIN,
} eigrp_auth_message_type_t;

typedef struct eigrp_auth_message_args {
	eigrp_auth_message_type_t type;
	eigrp_operation_t operation;
	eigrp_intf_context_t *context;
	eigrp_authentication_mode_t mode;
	const eigrp_auth_hmac_config_t *hmac;
	const char *keychain;
} eigrp_auth_message_args_t;

static eigrp_result_t eigrp_auth_message_process(eigrp_instance_t *eigrp,
						 void *arg);

/* Reconcile retained named authentication into independently owned runtime
 * material. An unsupported encoded secret must not downgrade to cleartext
 * EIGRP: keep its configured authentication mode with no usable key.
 */
eigrp_result_t eigrp_auth_runtime_apply(eigrp_intf_t *runtime,
					const eigrp_intf_config_t *auth,
					const char *keychain)
{
	char *password = NULL, *chain = NULL;
	char *old_password, *old_chain;
	int mode = EIGRP_AUTH_TYPE_NONE;
	eigrp_result_t result = EIGRP_RESULT_SUCCESS;

	if (!runtime)
		return EIGRP_RESULT_INVALID_ARGUMENT;
	if (auth && auth->authentication_mode_configured) {
		switch (auth->authentication_mode) {
		case EIGRP_AUTHENTICATION_MD5:
			mode = EIGRP_AUTH_TYPE_MD5;
			break;
		case EIGRP_AUTHENTICATION_HMAC_SHA256:
			mode = EIGRP_AUTH_TYPE_SHA256;
			if (auth->authentication_encryption_type == 7) {
				result = EIGRP_RESULT_UNSUPPORTED;
				keychain = NULL;
			} else if (auth->authentication_encryption_type != 0
				   || !auth->authentication_password
				   || !auth->authentication_password[0]) {
				result = EIGRP_RESULT_INVALID_ARGUMENT;
				keychain = NULL;
			} else {
				password = eigrp_auth_string_dup(
					auth->authentication_password);
				if (!password)
					result = EIGRP_RESULT_INTERNAL_FAILURE;
			}
			break;
		default:
			/* Never treat an unknown configured mode as no auth. */
			mode = -1;
			result = EIGRP_RESULT_UNSUPPORTED;
			keychain = NULL;
			break;
		}
	}
	if (keychain && result == EIGRP_RESULT_SUCCESS) {
		chain = eigrp_auth_string_dup(keychain);
		if (!chain)
			result = EIGRP_RESULT_INTERNAL_FAILURE;
	}
	if (result != EIGRP_RESULT_SUCCESS) {
		eigrp_auth_password_free(password);
		password = NULL;
		free(chain);
		chain = NULL;
	}

	pthread_mutex_lock(&runtime->eigrp->peer_lock);
	old_password = runtime->params.auth_password;
	old_chain = runtime->params.auth_keychain;
	runtime->params.auth_password = password;
	runtime->params.auth_keychain = chain;
	runtime->params.auth_type = mode;
	pthread_mutex_unlock(&runtime->eigrp->peer_lock);
	eigrp_auth_password_free(old_password);
	free(old_chain);
	return result;
}

eigrp_result_t eigrp_auth_mode_update(eigrp_operation_t operation,
				      eigrp_intf_context_t *context,
				      eigrp_authentication_mode_t mode,
				      const eigrp_auth_hmac_config_t *hmac)
{
	eigrp_instance_t *instance =
		context && context->runtime
			? context->runtime->eigrp
			: (context && context->address_family
				   ? context->address_family->runtime
				   : NULL);
	eigrp_auth_message_args_t message = {
		.type = EIGRP_AUTH_MESSAGE_MODE,
		.operation = operation,
		.context = context,
		.mode = mode,
		.hmac = hmac,
	};

	if (eigrp_instance_thread_dispatch_needed(instance))
		return eigrp_instance_message_call(
			instance, eigrp_auth_message_process, &message);
	char *config_password = NULL;
	char *runtime_password = NULL;

	if (!context || (!context->config && !context->runtime))
		return EIGRP_RESULT_NOT_FOUND;

	if (operation == EIGRP_RESET) {
		if (context->config) {
			context->config->authentication_mode =
				EIGRP_AUTHENTICATION_NONE;
			context->config->authentication_mode_configured = false;
			context->config->authentication_encryption_type = 0;
			eigrp_auth_password_free(
				context->config->authentication_password);
			context->config->authentication_password = NULL;
		}
		if (context->runtime)
			eigrp_auth_runtime_mode_set(context->runtime,
						    EIGRP_AUTH_TYPE_NONE, NULL);
		eigrp_intf_config_rebind(context);
		return EIGRP_RESULT_SUCCESS;
	}

	if (operation != EIGRP_SET)
		return EIGRP_RESULT_INVALID_ARGUMENT;
	if (mode != EIGRP_AUTHENTICATION_MD5
	    && mode != EIGRP_AUTHENTICATION_HMAC_SHA256)
		return EIGRP_RESULT_INVALID_ARGUMENT;

	if (mode == EIGRP_AUTHENTICATION_HMAC_SHA256) {
		if (context->config
		    && (!hmac || !hmac->password || !hmac->password[0]
			|| strlen(hmac->password) > 32))
			return EIGRP_RESULT_INVALID_ARGUMENT;
		if (context->config && hmac->encryption_type != 0
		    && hmac->encryption_type != 7)
			return EIGRP_RESULT_INVALID_ARGUMENT;

		if (context->config) {
			config_password = eigrp_auth_string_dup(hmac->password);
			if (!config_password)
				return EIGRP_RESULT_INTERNAL_FAILURE;
		}
		/* Type 7 is retained configuration only until Cisco type-7
		 * decoding and named HMAC-SHA256 runtime key handling are
		 * completed.  Never use the encoded text as HMAC key material.
		 */
		if (context->runtime && context->config
		    && hmac->encryption_type == 0) {
			runtime_password =
				eigrp_auth_string_dup(hmac->password);
			if (!runtime_password) {
				eigrp_auth_password_free(config_password);
				return EIGRP_RESULT_INTERNAL_FAILURE;
			}
		}
	} else if (hmac) {
		return EIGRP_RESULT_INVALID_ARGUMENT;
	}

	if (context->config) {
		context->config->authentication_mode = (uint8_t)mode;
		context->config->authentication_mode_configured = true;
		eigrp_auth_password_free(
			context->config->authentication_password);
		context->config->authentication_password = config_password;
		context->config->authentication_encryption_type =
			mode == EIGRP_AUTHENTICATION_HMAC_SHA256
				? hmac->encryption_type
				: 0;
	}
	if (context->runtime && mode == EIGRP_AUTHENTICATION_HMAC_SHA256
	    && context->config && hmac && hmac->encryption_type == 7) {
		/* Retain Cisco type-7 configuration, but do not treat the
		 * encoded text as HMAC key material until type-7 decoding is
		 * implemented. */
		eigrp_auth_password_free(runtime_password);
		(void)eigrp_auth_runtime_apply(context->runtime,
					       context->config, NULL);
		eigrp_intf_config_rebind(context);
		return EIGRP_RESULT_UNSUPPORTED;
	}

	if (context->runtime)
		eigrp_auth_runtime_mode_set(
			context->runtime,
			mode == EIGRP_AUTHENTICATION_HMAC_SHA256
				? EIGRP_AUTH_TYPE_SHA256
				: EIGRP_AUTH_TYPE_MD5,
			runtime_password);
	eigrp_intf_config_rebind(context);
	return EIGRP_RESULT_SUCCESS;
}

/*
 * Syntax:
 *   Classic: `ip authentication mode eigrp AS <md5|hmac-sha-256>` / `no ip
 * authentication mode eigrp AS [...]` Named: `authentication mode
 * <md5|hmac-sha-256 ...>` / `no authentication mode` Supported: Classic / Named
 * Placement:
 *   Classic: interface mode through the FRR northbound adapter
 *   Named: af-interface mode through the same EIGRP target
 * Description:
 * Selects or removes packet authentication for a named EIGRP interface.
 * MD5 and plaintext HMAC-SHA-256 (direct password, optionally with
 * keychain send/accept selection) have live runtime paths.
 */


/*
 * Syntax:
 *   Classic: `ip authentication key-chain eigrp AS NAME` / `no ip
 * authentication key-chain eigrp AS [NAME]` Named: `authentication key-chain
 * NAME` / `no authentication key-chain NAME` Supported: Classic / Named
 * Placement:
 *   Classic: interface mode through the FRR northbound adapter
 *   Named: af-interface mode through the same EIGRP target
 * Description:
 * Selects or removes the EIGRP authentication key chain.
 * Classic and named adapters converge on this EIGRP-owned target.
 */
eigrp_result_t eigrp_auth_keychain_update(eigrp_operation_t operation,
					  eigrp_intf_context_t *context,
					  const char *keychain)
{
	eigrp_instance_t *instance =
		context && context->runtime
			? context->runtime->eigrp
			: (context && context->address_family
				   ? context->address_family->runtime
				   : NULL);
	eigrp_auth_message_args_t message = {
		.type = EIGRP_AUTH_MESSAGE_KEYCHAIN,
		.operation = operation,
		.context = context,
		.keychain = keychain,
	};

	if (eigrp_instance_thread_dispatch_needed(instance))
		return eigrp_instance_message_call(
			instance, eigrp_auth_message_process, &message);
	if (operation == EIGRP_RESET) {
		if (!context || (!context->config && !context->runtime))
			return EIGRP_RESULT_NOT_FOUND;
		if (context->config) {
			free(context->config->keychain);
			context->config->keychain = NULL;
		}
		if (context->runtime)
			eigrp_auth_runtime_keychain_set(context->runtime, NULL);
		eigrp_intf_config_rebind(context);
		return EIGRP_RESULT_SUCCESS;
	}

	if (operation != EIGRP_SET)
		return EIGRP_RESULT_INVALID_ARGUMENT;

	char *config_copy = NULL;
	char *runtime_copy = NULL;

	if (!keychain || !keychain[0])
		return EIGRP_RESULT_INVALID_ARGUMENT;
	if (!context || (!context->config && !context->runtime))
		return EIGRP_RESULT_NOT_FOUND;

	/* Configuration and runtime have independent ownership.  Allocate both
	 * copies before replacing either value so an allocation failure cannot
	 * leave retained named configuration and the active interface out of
	 * sync. */
	if (context->config) {
		config_copy = eigrp_auth_string_dup(keychain);
		if (!config_copy)
			return EIGRP_RESULT_INTERNAL_FAILURE;
	}
	if (context->runtime) {
		runtime_copy = eigrp_auth_string_dup(keychain);
		if (!runtime_copy) {
			free(config_copy);
			return EIGRP_RESULT_INTERNAL_FAILURE;
		}
	}

	if (context->config) {
		free(context->config->keychain);
		context->config->keychain = config_copy;
	}
	if (context->runtime)
		eigrp_auth_runtime_keychain_set(context->runtime, runtime_copy);
	eigrp_intf_config_rebind(context);
	return EIGRP_RESULT_SUCCESS;
}

/*
 * Syntax:
 *   Classic: `ip authentication key-chain eigrp AS NAME` / `no ip
 * authentication key-chain eigrp AS [NAME]` Named: `authentication key-chain
 * NAME` / `no authentication key-chain NAME` Supported: Classic / Named
 * Placement:
 *   Classic: interface mode through the FRR northbound adapter
 *   Named: af-interface mode through the same EIGRP target
 * Description:
 * Selects or removes the EIGRP authentication key chain.
 * Classic and named adapters converge on this EIGRP-owned target.
 */


static eigrp_result_t eigrp_auth_message_process(eigrp_instance_t *eigrp,
						 void *arg)
{
	eigrp_auth_message_args_t *message = arg;

	(void)eigrp;
	switch (message->type) {
	case EIGRP_AUTH_MESSAGE_MODE:
		return eigrp_auth_mode_update(message->operation,
					      message->context, message->mode,
					      message->hmac);
	case EIGRP_AUTH_MESSAGE_KEYCHAIN:
		return eigrp_auth_keychain_update(message->operation,
						  message->context,
						  message->keychain);
	}
	return EIGRP_RESULT_INVALID_ARGUMENT;
}

/* Called only when the paced interface output queue actually sends the packet.
 * Queued canonical RTP packets are unsigned templates.  A retransmission is a
 * copy of that template, with its own cryptographic sequence and digest. */
bool eigrp_auth_transmit_finalize(eigrp_intf_t *ei, eigrp_stream_t *stream,
				  uint16_t packet_length)
{
	struct eigrp_header *header;
	struct TLV_MD5_Authentication_Type *auth;
	char key[PLAINTEXT_LENGTH + 1] = {0};
	uint32_t key_id = 0;
	size_t auth_size;
	uint8_t flags;
	bool success;

	if (!ei || !stream || !stream->data || packet_length < EIGRP_HEADER_LEN
	    || stream->endp != packet_length || stream->size < packet_length)
		return false;
	header = (struct eigrp_header *)stream->data;
	if (ei->params.auth_type == EIGRP_AUTH_TYPE_NONE) {
		header->checksum = 0;
		header->checksum = htons(eigrp_checksum(header, packet_length));
		return true;
	}
	if (ei->params.auth_type == EIGRP_AUTH_TYPE_MD5)
		auth_size = EIGRP_AUTH_MD5_TLV_SIZE;
	else if (ei->params.auth_type == EIGRP_AUTH_TYPE_SHA256)
		auth_size = EIGRP_AUTH_SHA256_TLV_SIZE;
	else
		return false;
	if (packet_length < EIGRP_HEADER_LEN + auth_size)
		return false;
	if (ei->params.auth_type == EIGRP_AUTH_TYPE_SHA256) {
		if (!eigrp_auth_sha256_key_get(ei, false, &key_id, key,
					       sizeof(key)))
			return false;
	} else if (!eigrp_auth_key_get(ei, &key_id, key, sizeof(key))) {
		return false;
	}
	memset(key, 0, sizeof(key));
	auth = (struct TLV_MD5_Authentication_Type *)(stream->data
						      + EIGRP_HEADER_LEN);
	if (ntohs(auth->type) != EIGRP_TLV_AUTH
	    || ntohs(auth->length) != auth_size
	    || ntohs(auth->auth_type) != ei->params.auth_type)
		return false;

	auth->key_sequence = eigrp_auth_sequence_next(ei);
	header->checksum = 0;
	flags = header->opcode == EIGRP_OPC_HELLO ? EIGRP_AUTH_BASIC_HELLO_FLAG
		: (header->opcode == EIGRP_OPC_UPDATE
		   && (ntohl(header->flags) & EIGRP_INIT_FLAG))
			? EIGRP_AUTH_UPDATE_INIT_FLAG
			: EIGRP_AUTH_UPDATE_FLAG;
	if (ei->params.auth_type == EIGRP_AUTH_TYPE_MD5) {
		memset(auth->digest, 0, EIGRP_AUTH_TYPE_MD5_LEN);
		success = eigrp_make_md5_digest(ei, stream, flags)
			  == EIGRP_AUTH_TYPE_MD5_LEN;
	} else {
		struct TLV_SHA256_Authentication_Type *sha =
			(struct TLV_SHA256_Authentication_Type *)auth;
		memset(sha->digest, 0, EIGRP_AUTH_TYPE_SHA256_LEN);
		success = eigrp_make_sha256_digest(ei, stream, flags)
			  == EIGRP_AUTH_TYPE_SHA256_LEN;
	}
	if (!success)
		return false;
	header->checksum = htons(eigrp_checksum(header, packet_length));
	return true;
}
