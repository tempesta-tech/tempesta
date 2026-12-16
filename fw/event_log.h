/**
 *		Tempesta FW
 *
 * Copyright (C) 2026 Tempesta Technologies, Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License,
 * or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.
 * See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program; if not, write to the Free Software Foundation, Inc., 59
 * Temple Place - Suite 330, Boston, MA 02111-1307, USA.
 */

#ifndef __EVENT_LOG_H__
#define __EVENT_LOG_H__

#ifdef __KERNEL__

#include "http_types.h"
#include "addr.h"
#include <linux/types.h>

#else /* __KERNEL__ */

#include <stdint.h>

#define u16 uint16_t
#define u32 uint32_t
#define u64 uint64_t
#define s32 uint32_t
#define s64 uint64_t

#endif /* __KERNEL__ */

extern int access_log_type;

typedef enum {
#define DEFINE_EVENT(name, proto, assign, text_fmt, description)	\
	name,
#define DEFINE_EVENT_NO_PARAMS(name, text_str, description)		\
	name,
	TFW_LOG_EVENT_INVALID = 0,
#include "event_types.h"
	TFW_LOG_EVENT_MAX
#undef DEFINE_EVENT
#undef DEFINE_EVENT_NO_PARAMS
} TfwLogEventType;

#ifdef __KERNEL__

DECLARE_PER_CPU_ALIGNED(u64[TFW_LOG_EVENT_MAX], log_event_counters);

typedef struct {
	unsigned int type;
	unsigned int fields_max;
	unsigned int body_field;
	unsigned int dropped_field;
} TfwEventParams;

#define EV_PROTO(...) __VA_ARGS__
#define DEFINE_EVENT(name, proto, assign, text_fmt, description)	\
	void name##_log(TfwEventParams params, const TfwAddr *addr,	\
			unsigned short local_port, bool ip_block, proto);
#define DEFINE_EVENT_NO_PARAMS(name, text_str, description)		\
	void name##_log(TfwEventParams params, const TfwAddr *addr,	\
			unsigned short local_port, bool ip_block);
#include "event_types.h"
#undef DEFINE_EVENT
#undef DEFINE_EVENT_NO_PARAMS

void
__tfw_event_log_dmesg(const TfwAddr *addr, const char *fmt, ...) __printf(2, 3);

/*
 * Reinterpret writer lists as printf arguments for dmesg logging.
 * The generated helpers also check event formats at declaration time.
 * This checks printf types and argument counts, not the supported format
 * grammar: string conversions must still use %.*s, never %s or %*s.
 */
#define EV_PRINTF_ARGS(...) __VA_ARGS__
#define EV_ASSIGN(...) EV_PRINTF_ARGS(__VA_ARGS__)
#define EV_LONG(value) ((long)(value))
#define EV_ULONG(value) ((unsigned long)(value))
#define EV_INT(value) ((int)(value))
#define EV_UINT(value) ((unsigned int)(value))
#define EV_CHAR(value) ((int)(unsigned char)(value))
#define EV_STR(str, size) EV_PRINTF_ARGS((size), (str))
#define DEFINE_EVENT(name, proto, assign, text_fmt, description)	\
	static inline void name##_log_dmesg(const TfwAddr *_addr, proto) \
	{								\
		__tfw_event_log_dmesg(_addr, text_fmt, assign);		\
	}
#define DEFINE_EVENT_NO_PARAMS(name, text_str, description)		\
	static inline void name##_log_dmesg(const TfwAddr *_addr)	\
	{								\
		__tfw_event_log_dmesg(_addr, text_str);			\
	}
#include "event_types.h"
#undef DEFINE_EVENT
#undef DEFINE_EVENT_NO_PARAMS
#undef EV_PROTO
#undef EV_ASSIGN
#undef EV_PRINTF_ARGS
#undef EV_LONG
#undef EV_ULONG
#undef EV_INT
#undef EV_UINT
#undef EV_CHAR
#undef EV_STR

typedef unsigned short TfwLogFieldLen;
#endif /* __KERNEL__ */

#define ACCESS_LOG_OFF   0
#define ACCESS_LOG_DMESG 1
#define ACCESS_LOG_MMAP  2
#define ACCESS_LOG_NO_REQ_LOG 4

#define TFW_EVENT_LOG_MAX_BIN_LEN 65535U

#define TFW_MMAP_LOG_TYPE_LEN 3
#define TFW_MMAP_FILDS_BITS (16 - TFW_MMAP_LOG_TYPE_LEN)

/*
 * @type	- The type of the event, look at TfwBinLogType;
 * @timestamp	- the time when the event occurred;
 * @fields	- bits of fields presence.
 */
typedef struct __attribute__((packed)) {
	u16	type : TFW_MMAP_LOG_TYPE_LEN;
	u16	fields : TFW_MMAP_FILDS_BITS;
	u64	timestamp;
} TfwBinLogEvent;

typedef enum {
	TFW_MMAP_LOG_TYPE_ACCESS,
	TFW_MMAP_LOG_TYPE_SECURITY,
	TFW_MMAP_LOG_TYPE_WEB_ATTACK,
	TFW_MMAP_LOG_TYPE_SUSPICIOUS,
} TfwBinLogType;

typedef enum {
	TFW_MMAP_LOG_ADDR,
	TFW_MMAP_LOG_METHOD,
	TFW_MMAP_LOG_VERSION,
	TFW_MMAP_LOG_STATUS,
	TFW_MMAP_LOG_RESP_CONT_LEN,
	TFW_MMAP_LOG_RESP_TIME,
	TFW_MMAP_LOG_VHOST,
	TFW_MMAP_LOG_URI,
	TFW_MMAP_LOG_REFERER,
	TFW_MMAP_LOG_USER_AGENT,
	TFW_MMAP_LOG_TFT,
	TFW_MMAP_LOG_TFH,
	TFW_MMAP_LOG_DROPPED,
	TFW_MMAP_LOG_MAX
} TfwAccessLogFields;

typedef enum {
	TFW_DOS_LOG_ADDR,
	TFW_DOS_LOG_CLIENT_PORT,
	TFW_DOS_LOG_LOCAL_PORT,
	TFW_DOS_LOG_EVENT_TYPE,
	TFW_DOS_LOG_EVENT_BODY,
	TFW_DOS_LOG_IP_BLOCK,
	TFW_DOS_LOG_DROPPED,
	TFW_DOS_LOG_MAX
} TfwDosLogFields;

typedef enum {
	TFW_WA_LOG_ADDR,
	TFW_WA_LOG_CLIENT_PORT,
	TFW_WA_LOG_LOCAL_PORT,
	TFW_WA_LOG_EVENT_TYPE,
	TFW_WA_LOG_EVENT_BODY,
	TFW_WA_LOG_IP_BLOCK,
	TFW_WA_LOG_DROPPED,
	TFW_WA_LOG_MAX
} TfwWebAttackLogFields;

typedef enum {
	TFW_SU_LOG_ADDR,
	TFW_SU_LOG_CLIENT_PORT,
	TFW_SU_LOG_LOCAL_PORT,
	TFW_SU_LOG_EVENT_TYPE,
	TFW_SU_LOG_EVENT_BODY,
	TFW_SU_LOG_IP_BLOCK,
	TFW_SU_LOG_DROPPED,
	TFW_SU_LOG_MAX
} TfwSuspiciousLogFields;

#define TFW_MMAP_LOG_FIELD_IS_SET(event, field)				\
	((event)->fields >> field & 1)
#define TFW_MMAP_LOG_FIELD_SET(event, field)				\
	((event)->fields |= 1 << (field))
#define TFW_MMAP_LOG_FIELD_RESET(event, field)				\
	((event)->fields &= ~((u16)1 << (field)))
#define TFW_MMAP_LOG_ENABLE_ALL_FIELDS(type) ((1 << type) - 1)

#ifdef __KERNEL__

int tfw_event_log_init(void);
void tfw_event_log_exit(void);
void do_access_log_req(TfwHttpReq *req, int status, unsigned long content_length);
void do_access_log(TfwHttpResp *resp);
static inline bool
access_log_mmap_enabled(void)
{
	return access_log_type & ACCESS_LOG_MMAP;
}

static inline bool
access_log_dmesg_enabled(void)
{
	return access_log_type & ACCESS_LOG_DMESG;
}

/*
 * A NULL @addr_override selects the socket address.
 * The local port is zero when @sk is NULL.
 */
#define __log_event_if_enabled(event_type, log_type, field_prefix,	\
			       sk, addr_override, ip_block, ...)	\
do {									\
	this_cpu_inc(log_event_counters[event_type]);			\
	if (!(access_log_type & (ACCESS_LOG_MMAP | ACCESS_LOG_DMESG)))	\
		break;							\
	TfwAddr __tfw_log_addr;						\
	const TfwAddr *__tfw_log_addr_ptr = &__tfw_log_addr;		\
	unsigned short __tfw_log_local_port;				\
									\
	if ((sk)) {							\
		__tfw_log_local_port = inet_sk((sk))->inet_sport;	\
		if (!(addr_override))					\
			ss_getpeername((sk), &__tfw_log_addr);		\
		else							\
			__tfw_log_addr_ptr = (addr_override);		\
	} else {							\
		if (!(addr_override))					\
			__tfw_log_addr = (TfwAddr){};			\
		else							\
			__tfw_log_addr_ptr = (addr_override);		\
		__tfw_log_local_port = 0;				\
	}								\
	if (access_log_type & ACCESS_LOG_MMAP) {			\
		TfwEventParams __tfw_log_params = {			\
			.type = log_type,				\
			.fields_max =					\
				TFW_MMAP_LOG_ENABLE_ALL_FIELDS(field_prefix##_MAX),\
			.body_field = field_prefix##_EVENT_BODY,	\
			.dropped_field = field_prefix##_DROPPED		\
		};							\
									\
		event_type##_log(__tfw_log_params, __tfw_log_addr_ptr,	\
				 __tfw_log_local_port, ip_block,	\
				 ##__VA_ARGS__);			\
	}								\
	if (access_log_type & ACCESS_LOG_DMESG)				\
		event_type##_log_dmesg(((sk) || (addr_override)) ?	\
				       __tfw_log_addr_ptr : NULL,	\
				       ##__VA_ARGS__);			\
} while (0)

#define log_dos_event_addr(event_type, sk, addr_override, ip_block, ...) \
	__log_event_if_enabled(event_type, TFW_MMAP_LOG_TYPE_SECURITY,	\
			       TFW_DOS_LOG, sk, addr_override, ip_block, \
			       ##__VA_ARGS__)

#define log_dos_event(event_type, sk, ip_block, ...)			\
	log_dos_event_addr(event_type, sk, NULL, ip_block, ##__VA_ARGS__)

#define log_web_attack_event(event_type, sk, ip_block, ...)		\
	__log_event_if_enabled(event_type, TFW_MMAP_LOG_TYPE_WEB_ATTACK, \
			       TFW_WA_LOG, sk, NULL, ip_block, ##__VA_ARGS__)

#define log_suspicious_event(event_type, sk, ip_block, ...)		\
	__log_event_if_enabled(event_type, TFW_MMAP_LOG_TYPE_SUSPICIOUS, \
			       TFW_SU_LOG, sk, NULL, ip_block, ##__VA_ARGS__)

#endif

#endif /* __EVENT_LOG_H__ */
