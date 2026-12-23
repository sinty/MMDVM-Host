// SPDX-License-Identifier: GPL-2.0-or-later

#include "P25UDP.h"

#if defined(USE_P25)

#include <cstring>

namespace {
uint16_t get16(const unsigned char* packet)
{
	return (packet[0U] << 8) | packet[1U];
}

uint32_t get32(const unsigned char* packet)
{
	return (uint32_t(get16(packet)) << 16) | get16(packet + 2U);
}

void set16(unsigned char* packet, uint16_t value)
{
	packet[0U] = value >> 8;
	packet[1U] = value & 255U;
}

void set32(unsigned char* packet, uint32_t value)
{
	set16(packet, uint16_t(value >> 16));
	set16(packet + 2U, uint16_t(value));
}

uint16_t checksum(const unsigned char* packet, unsigned int length, uint32_t sum = 0U)
{
	while (length >= 2U) {
		sum += get16(packet);
		packet += 2U;
		length -= 2U;
	}
	if (length != 0U)
		sum += uint32_t(*packet) << 8;
	while (sum >> 16)
		sum = (sum & 0xFFFFU) + (sum >> 16);
	return uint16_t(~sum);
}

uint16_t udpChecksum(const unsigned char* packet, unsigned int length)
{
	// Source and destination are contiguous with the UDP datagram.
	return checksum(packet + 12U, length - 12U, 17U + length - 20U);
}
}

unsigned int CP25UDP::inspectHeader(const unsigned char* packet, unsigned int available)
{
	*this = CP25UDP{};
	if (!packet || available < 28U)
		return 0U;

	// Require IPv4 without options or fragmentation and validate both lengths.
	const unsigned int length = get16(packet + 2U);
	if (length < available || packet[0U] != 0x45U || (get16(packet + 6U) & 0xBFFFU) != 0U || packet[8U] == 0U ||
	    packet[9U] != 17U || checksum(packet, 20U) != 0U || get16(packet + 22U) == 0U ||
	    get16(packet + 24U) != length - 20U)
		return 0U;
	src   = get32(packet + 12U);
	dst   = get32(packet + 16U);
	sport = get16(packet + 20U);
	dport = get16(packet + 22U);
	return length;
}

bool CP25UDP::decode(const unsigned char* packet, unsigned int length)
{
	// RFC 768 allows an omitted checksum on IPv4 only.
	if (!length || inspectHeader(packet, length) != length ||
	    (get16(packet + 26U) != 0U && udpChecksum(packet, length) != 0U)) {
		*this = CP25UDP{};
		return false;
	}
	payload = packet + 28U;
	size    = length - 28U;
	return true;
}

unsigned int CP25UDP::encode(unsigned char* packet, unsigned int capacity, uint16_t ident) const
{
	if (!packet || size > 65507U || capacity < 28U + size || (!payload && size) || !dport)
		return 0U;
	const uint16_t length = uint16_t(28U + size);

	// IPv4 header
	::memset(packet, 0, 28U);
	packet[0U] = 0x45U;
	set16(packet + 2U, length);
	set16(packet + 4U, ident);
	packet[8U] = 64U;
	packet[9U] = 17U;
	set32(packet + 12U, src);
	set32(packet + 16U, dst);
	set16(packet + 10U, checksum(packet, 20U));

	// UDP header and payload
	set16(packet + 20U, sport);
	set16(packet + 22U, dport);
	set16(packet + 24U, uint16_t(size + 8U));
	if (size)
		::memcpy(packet + 28U, payload, size);
	const uint16_t check = udpChecksum(packet, length);
	set16(packet + 26U, check ? check : 0xFFFFU);
	return length;
}
#endif
