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

/*
 * **** WARNING: Add new events to the end of the file. ****
 *
 * DEFINE_EVENT() declares a typed event logger.
 *
 * EV_PROTO() - lists logger event parameters.
 * EV_ASSIGN() - serializes them in binary form.
 *
 * The writers are:
 * EV_LONG(long), EV_ULONG(unsigned long), EV_INT(int), EV_UINT(unsigned int),
 * EV_CHAR(unsigned char), and EV_STR(data, size). Strings require an explicit
 * int length; only %.*s is allowed.
 *
 * The text format must consume the same serialized values, with each string
 * represented by its length followed by its pointer. Its arguments are checked
 * at compile time by expanding EV_ASSIGN() as a printf argument list.
 *
 * Writer lists run left to right, preserving the first error and skipping all
 * later writers and their argument expressions.
 *
 * DEFINE_EVENT_NO_PARAMS() has fixed printable text and no binary body. Its
 * text is also checked as a printf format without arguments.
 *
 * Example:
 * DEFINE_EVENT(TFW_VALUE_EXCEEDED,
 *              EV_PROTO(long value, long limit),
 *              EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
 *              "value exceeded: %ld (lim=%ld)", "Value limit exceeded")
 *
 * DEFINE_EVENT_NO_PARAMS(TFW_VALUE_EXCEEDED, "value exceeded",
 *			  "Value limit exceeded")
 */
DEFINE_EVENT(TFW_LOG_EVENT_MAX_CONN_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: connections max num. exceeded: %ld (lim=%ld)",
	     "Maximum concurrent client connections exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CONN_BURST_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: new connections burst exceeded: %ld (lim=%ld)",
	     "New client connection burst exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CONN_RATE_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: new connections rate exceeded: %ld (lim=%ld)",
	     "New client connection rate exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CL_HEADER_TIMEOUT_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: client header timeout exceeded: %ld (lim=%ld)",
	     "Client request header timeout exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CL_HEADER_CHUNK_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP header chunk count exceeded: %ld (lim=%ld)",
	     "Client request header chunk limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CL_BODY_TIMEOUT_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: client body timeout exceeded: %ld (lim=%ld)",
	     "Client request body timeout exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_CL_BODY_CHUNK_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP body chunk count exceeded: %ld (lim=%ld)",
	     "Client request body chunk limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_BODY_LENGTH_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP body length exceeded: %ld (lim=%ld)",
	     "Client request body length limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_REQ_BURST_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: request burst exceeded: %ld (lim=%ld)",
	     "Client request burst exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_REQ_RATE_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: request rate exceeded: %ld (lim=%ld)",
	     "Client request rate exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_URI_LEN_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP URI length exceeded: %ld (lim=%ld)",
	     "Request URI length limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_RESTRICTED_HTTP_METHOD,
	     EV_PROTO(unsigned int method, unsigned long methods),
	     EV_ASSIGN(EV_UINT(method), EV_ULONG(methods)),
	     "frang: restricted HTTP method: %u method=(%lu)",
	     "Request used a restricted HTTP method")
DEFINE_EVENT(TFW_LOG_EVENT_RESTRICTED_OVERR_HTTP_METHOD,
	     EV_PROTO(unsigned int method, unsigned long methods),
	     EV_ASSIGN(EV_UINT(method), EV_ULONG(methods)),
	     "frang: restricted overridden HTTP method: %u (%lu)",
	     "Request used a restricted overridden HTTP method")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_UPGRADE_NO_CONN_OPTION,
		       "frang: upgrade request without connection option. Protocol websocket",
		       "WebSocket upgrade missing the Connection option")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_MISSED_CT_HDR,
		       "frang: Content-Type header field is missed",
		       "Request missing a required Content-Type header")
DEFINE_EVENT(TFW_LOG_EVENT_RESTRICTED_CT_HDR,
	     EV_PROTO(int size, const char *str),
	     EV_ASSIGN(EV_STR(str, size)),
	     "frang: restricted Content-Type: %.*s",
	     "Request used a restricted Content-Type")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_EMPTY_CT_HDR,
		       "frang: restricted empty Content-Type",
		       "Request contained an empty Content-Type header")
DEFINE_EVENT(TFW_LOG_EVENT_VHOST_SNI_NOT_MATCH_AUTH,
	     EV_PROTO(int first_size, const char *first,
		      int second_size, const char *second),
	     EV_ASSIGN(EV_STR(first, first_size), EV_STR(second, second_size)),
	     "frang: vhost by SNI doesn't match vhost by authority ('%.*s' vs '%.*s')",
	     "TLS SNI and request authority selected different virtual hosts")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_REQ_AUTH_DIFF_HOST,
		       "frang: request :authority differs from Host header",
		       "Request authority differed from the Host header")
DEFINE_EVENT(TFW_LOG_EVENT_PORT_HOST_DIFF,
	     EV_PROTO(unsigned int port, unsigned int expected_port),
	     EV_ASSIGN(EV_UINT(port), EV_UINT(expected_port)),
	     "frang: port from host header doesn't match port from uri %u (%u)",
	     "Host header port differed from the absolute URI port")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_REQ_HOST_DIFF_URI,
		       "frang: request host from absolute URI differs from Host header",
		       "Absolute URI host differed from the Host header")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_HOST_HDR_IN_OLD_PROTO,
		       "frang: Host header field in protocol prior to HTTP/1.1",
		       "Host header used with an HTTP version before HTTP/1.1")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_IP_ADDR_IN_HOST,
		       "frang: Host header field contains IP address",
		       "Host header contained an IP address")
DEFINE_EVENT(TFW_LOG_EVENT_HOST_PORT_N_MATCH_REAL_PORT,
	     EV_PROTO(unsigned int port, unsigned int expected_port),
	     EV_ASSIGN(EV_UINT(port), EV_UINT(expected_port)),
	     "frang: port from host header doesn't match real port %u (%u)",
	     "Request host port differed from the local connection port")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_DUP_HDR_FIELD,
		       "frang: duplicate header field found",
		       "Request contained a duplicate header field")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_DUP_HDR_FIELD_IN_TRAILER,
		       "frang: duplicate header field found in trailer",
		       "Request contained a duplicate trailer field")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_DUP_HDR_FIELD_IN_TRAILER_REG,
		       "frang: HTTP field appear in header and trailer of the request",
		       "Request repeated a header field in its trailers")
DEFINE_EVENT(TFW_LOG_EVENT_BODY_LEN_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP response body length exceeded: %ld (lim=%ld)",
	     "Response body length limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_BODY_LEN_EXCEEDED_HM,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP response body length exceeded for health monitor subsystem: %ld (lim=%ld)",
	     "Health monitor response body length limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_RESP_CODE_BLOCK_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: http_resp_code_block limit: %ld (lim=%ld)",
	     "Configured response status count limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_TLS_CONN_BURST_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: new TLS connection burst exceeded: %ld (lim=%ld)",
	     "New TLS connection burst exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_TLS_CONN_RATE_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: new TLS connection rate exceeded: %ld (lim=%ld)",
	     "New TLS connection rate exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_TLS_INCOMP_CONN_RATE_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: incomplete TLS connections rate exceeded: %ld (lim=%ld)",
	     "Incomplete TLS connection rate exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_HTTP_HDR_LEN_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP header length exceeded: %ld (lim=%ld)",
	     "HTTP header field length limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_HTTP_HDRS_COUNT_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP headers count exceeded: %ld (lim=%ld)",
	     "HTTP header count limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_HTTP_HDR_LIST_SIZE_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: HTTP header list size exceeded: %ld (lim=%ld)",
	     "HTTP header list size limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_STICKY_MAX_MISSES_EXCEEDED,
	     EV_PROTO(long value, long limit),
	     EV_ASSIGN(EV_LONG(value), EV_LONG(limit)),
	     "frang: sticky cookie max rmisses exceeded: %ld (lim=%ld)",
	     "Sticky cookie redirect miss limit exceeded")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_REQUEST_SMUGGLING,
		       "parser: Transfer-Encoding chunked and Content-Length in same request considered as attempt to Request smuggling attack.",
		       "Conflicting Transfer-Encoding and Content-Length in a request")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_RESPONSE_SPLITTING,
		       "parser: Transfer-Encoding chunked and Content-Length in same response considered as attempt to Response splitting attack.",
		       "Conflicting Transfer-Encoding and Content-Length in a response")
DEFINE_EVENT(TFW_LOG_EVENT_BAD_STICKY_COOKIE_HMAC,
	     EV_PROTO(unsigned char value, int pos, unsigned long ts,
		      int size, const char *str),
	     EV_ASSIGN(EV_CHAR(value), EV_INT(pos), EV_ULONG(ts),
		       EV_STR(str, size)),
	     "http_sess: bad received HMAC value %c(pos=%d)," \
	     " ts=%lu orig_hmac=[%.*s]",
	     "Sticky cookie authentication failed")
DEFINE_EVENT(TFW_LOG_EVENT_BAD_STICKY_COOKIE_LENGTH,
	     EV_PROTO(unsigned long value, unsigned long limit),
	     EV_ASSIGN(EV_ULONG(value), EV_ULONG(limit)),
	     "http_sess: bad sticky cookie length %lu(%lu)",
	     "Sticky cookie length was invalid")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_STICKY_COOKIE_CALC_FAILED,
		       "http_sess: cannot compute sticky cookie value",
		       "Sticky cookie calculation failed")
DEFINE_EVENT(TFW_LOG_EVENT_STICKY_COOKIE_EXPIRED,
	     EV_PROTO(unsigned long issued, unsigned long lifetime,
		      unsigned long now),
	     EV_ASSIGN(EV_ULONG(issued), EV_ULONG(lifetime), EV_ULONG(now)),
	     "http_sess: sticky cookie value expired" \
	     " (issued=%lu lifetime=%lu now=%lu)",
	     "Sticky cookie lifetime expired")
DEFINE_EVENT(TFW_LOG_EVENT_JSCH_EARLY_REDIRECT,
	     EV_PROTO(unsigned long value, unsigned long limit),
	     EV_ASSIGN(EV_ULONG(value), EV_ULONG(limit)),
	     "http_sess: jsch redirect received too early" \
	     " (%lu is not after %lu)",
	     "JavaScript challenge response arrived too early")
DEFINE_EVENT_NO_PARAMS(TFW_LOG_EVENT_SPLITTING_ATTACK,
		       "Paired request missing, HTTP Response Splitting attack?",
		       "Unpaired response indicated a possible response splitting attack")
DEFINE_EVENT(TFW_LOG_EVENT_REQ_PARSE_INCONSISTENCY,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "Request parsing inconsistency (status=%d)",
	     "Request parsing state was inconsistent")
DEFINE_EVENT(TFW_LOG_EVENT_BODYLESS_METHOD_HEADERS,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "Request contains Content-Length or Content-Type field"
	     " for bodyless method (status=%d)",
	     "Bodyless request method carried Content-Length or Content-Type")
DEFINE_EVENT(TFW_LOG_EVENT_POSTPONED_REQ_FILTERED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "postponed request has been filtered out (status=%d)",
	     "Request was filtered before parsing completed")
DEFINE_EVENT(TFW_LOG_EVENT_REQ_TFH_LIMIT_EXCEEDED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "parsed request exceeded tfh limit (status=%d)",
	     "Request fingerprint rate limit exceeded")
DEFINE_EVENT(TFW_LOG_EVENT_PIPELINED_REQ_AFTER_UPGRADE,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "Request dropped: Pipelined request received"
	     " after UPGRADE request (status=%d)",
	     "Pipelined request followed a protocol upgrade request")
DEFINE_EVENT(TFW_LOG_EVENT_PIPELINED_REQ_SPLIT_FAILED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "Can't split pipelined requests (status=%d)",
	     "Pipelined request buffer could not be split")
DEFINE_EVENT(TFW_LOG_EVENT_INVALID_AUTHORITY,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "Invalid authority (status=%d)",
	     "Request authority was invalid")
DEFINE_EVENT(TFW_LOG_EVENT_INVALID_X_FORWARDED_FOR,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "request dropped: incorrect X-Forwarded-For header (status=%d)",
	     "X-Forwarded-For header was invalid")
DEFINE_EVENT(TFW_LOG_EVENT_REQ_HTTP_TABLE_FILTERED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "request has been filtered out via http table (status=%d)",
	     "Request was rejected by HTTP table rules")
DEFINE_EVENT(TFW_LOG_EVENT_PARSED_REQ_FILTERED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "parsed request has been filtered out (status=%d)",
	     "Request was rejected after parsing completed")
DEFINE_EVENT(TFW_LOG_EVENT_UNSAFE_METHOD_OVERRIDE,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "request dropped: unsafe method override (status=%d)",
	     "Safe request method was overridden with an unsafe method")
DEFINE_EVENT(TFW_LOG_EVENT_STICKY_INTERNAL_ERROR,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "request dropped: internal error in Sticky module (status=%d)",
	     "Internal sticky session processing failed")
DEFINE_EVENT(TFW_LOG_EVENT_RESP_FILTERED,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "response blocked: filtered out (status=%d)",
	     "Response was rejected by a filter")
DEFINE_EVENT(TFW_LOG_EVENT_RESP_PROCESSING_ERROR,
	     EV_PROTO(int status),
	     EV_ASSIGN(EV_INT(status)),
	     "response dropped: processing error (status=%d)",
	     "Response processing failed")
DEFINE_EVENT(TFW_LOG_EVENT_PARSER_ERROR,
	     EV_PROTO(int state_size, const char *state, unsigned int back,
		      unsigned int value, int str_size, const char *str,
		      unsigned int data_len, unsigned long offset),
	     EV_ASSIGN(EV_STR(state, state_size), EV_UINT(back), EV_UINT(value),
		       EV_STR(str, str_size), EV_UINT(data_len),
		       EV_ULONG(offset)),
	     "Parser error: state=%.*s input(-%u)=%u('%.*s') data_len=%u off=%lu",
	     "HTTP parser rejected an invalid message")
