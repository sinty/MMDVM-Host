// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef P25DataNetwork_H
#define P25DataNetwork_H

#include "Defines.h"

#if defined(USE_P25)

#include <cstdint>
#include <vector>

// Single non-blocking loopback connection. No radio payload logging.
class CP25DataNetwork {
public:
	// P25D v1 operation numbers are part of the wire format.
	enum Op {
		HELLO = 1U,
		UP,
		IP,
		DOWN,
		RX,
		TX,
		STATUS,
		PING,
		PONG,
		POSITION,
		SNAPSHOT,
		RESTORE,
		FINISH,
		IP_POOL,
		RADIO_STATUS,
		STATUS_QUERY
	};
	// A Status Query response uses flag 2 without a UDP transaction.
	static constexpr unsigned int QUERY_RESPONSE = 2U;
	static constexpr unsigned int RF_ALIAS = 4U;
	enum Result {
		QUEUED = 1U,
		ACK,
		NACK,
		BUSY,
		INVALID,
		TIMEOUT
	};
	struct Frame {
		unsigned int op      = 0U;
		unsigned int flags   = 0U;
		unsigned int id      = 0U;
		unsigned int session = 0U;
		unsigned int request = 0U;
		unsigned int ip      = 0U;
		std::vector<unsigned char> data;
	};
	CP25DataNetwork()                                  = default;
	CP25DataNetwork(const CP25DataNetwork&)            = delete;
	CP25DataNetwork& operator=(const CP25DataNetwork&) = delete;
	~CP25DataNetwork();
	void configure(unsigned int port, unsigned int node);
	bool clock(unsigned int ms);
	bool read(Frame& frame);
	bool write(unsigned int op, unsigned int id = 0, unsigned int session = 0, unsigned int request = 0,
	           unsigned int ip = 0, unsigned int flags = 0, const unsigned char* payload = nullptr,
	           unsigned int size = 0);
	bool connected() const;

private:
	void openLink();
	bool finishConnect();
	void serviceLink();
	void closeLink();

	intptr_t m_fd        = -1;
	bool m_connected     = false;
	unsigned int m_port  = 0U;
	unsigned int m_node  = 0U;
	unsigned int m_delay = 0U;
	unsigned int m_idle  = 0U;
	std::vector<unsigned char> m_in;
	std::vector<unsigned char> m_out;
};
#endif

#endif
