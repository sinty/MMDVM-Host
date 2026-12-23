// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef P25PDU_H
#define P25PDU_H

#include "Defines.h"
#if defined(USE_P25)

#include "P25Defines.h"
#include <cstdint>

// One RF stream. The payload is valid only on COMPLETE, until the next reset.
class CP25PDU {
public:
	enum class Result {
		MORE,
		COMPLETE,
		BAD_HEADER,
		BAD_LENGTH,
		BAD_BLOCK,
		BAD_CRC,
		UNSUPPORTED,
		BAD_SERIAL,
		PARTIAL
	};

	// One outstanding confirmed UDP datagram per registered peer.
	static constexpr unsigned int REPAIR_BLOCKS = 32U;
	struct Repair {
		unsigned char header[12U]               = {};
		unsigned char body[REPAIR_BLOCKS * 16U] = {};
		uint32_t missing                        = 0U;
		unsigned int window = 0U, attempts = 0U;
	};

	Result append(const unsigned char* frame, unsigned int length, bool allowRepair = false);
	Result combine(Repair& saved);
	void reset();
	bool active() const;
	unsigned int llid() const;
	unsigned int mfid() const;
	const unsigned char* header() const;
	unsigned int sap() const;
	unsigned int format() const;
	unsigned int sequence() const;
	unsigned int blocks() const;
	unsigned int size() const;
	// TIA-102.BAAA-A 6.5. Zero means no valid request for this packet.
	uint32_t retryMask(unsigned int originalBlocks) const;
	const unsigned char* data() const;
	bool isResponse() const;
	bool matchesResponse(unsigned int sequence, unsigned int manufacturer) const;
	bool isACK() const;
	bool isNACK() const;
	bool isIP() const;
	bool isConnect() const;
	bool isDisconnect() const;
	static unsigned int blockCRC(const unsigned char* block);
	static unsigned int packetCRC(const unsigned char* data, unsigned int length);
	unsigned int distance() const;
	unsigned int candidates() const;
	unsigned int blockIndex() const;
	unsigned int recovered() const;

private:
	static constexpr unsigned int FRAME_BITS = P25_LDU_FRAME_LENGTH_BITS / 72U * 70U;
	static constexpr unsigned int MAX_BLOCKS =
	    (P25_MAX_PDU_COUNT * FRAME_BITS - P25_SYNC_LENGTH_BITS - P25_NID_LENGTH_BITS) / P25_PDU_BLOCK_BITS - 1U;
	unsigned int m_frames                               = 0U;
	unsigned int m_bits                                 = 0U;
	unsigned int m_size                                 = 0U;
	unsigned char m_header[P25_PDU_HEADER_LENGTH_BYTES] = {};
	unsigned char m_payload[MAX_BLOCKS * 16U]           = {};
	unsigned char m_fec[P25_PDU_BLOCK_BYTES]            = {};
	unsigned int m_index                                = 0U;
	unsigned int m_lastIndex = 0U, m_recovered = 0U;
	unsigned int m_distance = 0U, m_candidates = 0U;
	bool m_collect   = false;
	uint32_t m_valid = 0U;
	Result checkPacket(unsigned int stride);
	Result decodeHeader(const unsigned char (*list)[P25_PDU_CONFIRMED_LENGTH_BYTES]);
	Result decodeBlock();
	bool registration(unsigned int type) const;
};

#endif
#endif
