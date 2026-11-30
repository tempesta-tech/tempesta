/**
 *		Tempesta FW
 *
 * Copyright (C) 2024-2025 Tempesta Technologies, Inc.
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

#include <chrono>

#include "../../libtus/error.hh"
#include "../../fw/mmap_buffer.h"

#include "../clickhouse/clickhouse.hh"
#include "../plugin_processor_iface.hh"

#include "access_log_clickhouse.hh"
#include "dos_log_clickhouse.hh"
#include "suspicious_log_clickhouse.hh"
#include "web_attack_log_clickhouse.hh"


/**
 * Plugin processor that handles access-log events and writes them to ClickHouse.
 *
 * Now each instance manages its own connection and event buffer, ensuring
 * thread-local isolation and safe flushing to the ClickHouse client.
 * Implements the IPluginProcessor interface for ABI-safe plugin usage.
 */
class AccessLogProcessor final: public IPluginProcessor
{
public:
	explicit AccessLogProcessor(std::shared_ptr<IClickhouse> writer,
				    unsigned cpu_id, int device_fd,
				    std::string_view access_log_table_name,
				    std::string_view dos_log_table_name,
				    std::string_view web_attack_log_table_name,
				    std::string_view suspicious_log_table_name,
				    size_t max_events,
				    std::chrono::milliseconds max_wait);
	~AccessLogProcessor() override;

public:
	//Part of plugin API
	virtual int has_stopped() noexcept override;
	virtual void request_stop() noexcept override;

	virtual int consume(size_t *cnt) noexcept override;
	virtual int send(bool force) noexcept override;

	virtual std::string_view name() const noexcept override;

private:
	[[nodiscard]] tus::Error<size_t>
	process_events(std::span<const char> data) noexcept;
private:
	AccessLogClickhouseDecorator access_log_table_;
	DosLogClickhouseDecorator security_dos_log_table_;
	WebAttackLogClickhouseDecorator web_attack_log_table_;
	SuspiciousLogClickhouseDecorator suspicious_log_table_;

	int					device_fd_;
	TfwMmapBuffer				*buffer_;
	std::shared_ptr<IClickhouse> 		client_;
	size_t					size_;
	const std::chrono::milliseconds		max_wait_;
	std::chrono::steady_clock::time_point	last_forced_flush_;
};
