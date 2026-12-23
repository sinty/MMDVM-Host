// SPDX-License-Identifier: GPL-2.0-or-later

#include "P25TMS.h"
#if defined(USE_P25)
namespace P25TMS {
bool valid(const std::u16string& text)
{
	if (text.empty() || text.size() > MAX_UNITS)
		return false;

	// Every UTF-16 high surrogate must be followed by a low surrogate.
	bool high = false;
	for (const auto c : text) {
		if (!c || high != (c >= 0xDC00U && c <= 0xDFFFU))
			return false;
		high = c >= 0xD800U && c <= 0xDBFFU;
	}
	return !high;
}

unsigned int encode(const std::u16string& text, unsigned int sequence, unsigned char* out, unsigned int capacity,
                    unsigned int sender)
{
	if (!out || !valid(text) || sequence > 31U || sender == 0U || sender >= 0xFFFFFFU)
		return 0U;
	const std::string address = std::to_string(sender);
	const unsigned int size   = 6U + 2U * (address.size() + text.size());
	if (size > capacity)
		return 0U;

	// Encode the sender as decimal digits in UTF-16LE.
	out[0U]          = (size - 2U) >> 8;
	out[1U]          = (size - 2U) & 255U;
	out[2U]          = 0xE0U;
	out[3U]          = 2U * address.size();
	unsigned int pos = 4U;
	for (const auto digit : address) {
		out[pos++] = digit;
		out[pos++] = 0U;
	}
	out[pos++] = 0x80U | sequence;
	out[pos++] = 4U;
	for (const auto c : text) {
		out[pos++] = c & 255U;
		out[pos++] = c >> 8;
	}
	return pos;
}

bool decode(const unsigned char* packet, unsigned int size, Message& message)
{
	message = Message{};
	if (!packet || size < 8U || size > MAX_BYTES || ((unsigned(packet[0U]) << 8) | packet[1U]) != size - 2U ||
	    (packet[2U] & 0x9FU) != 0x80U || packet[3U] > 16U || size < 8U + packet[3U])
		return false;
	// Missing address denotes the local service. Accept decimal ASCII or UTF-16LE.
	if (packet[3U]) {
		const unsigned int stride = packet[3U] >= 2U && !packet[5U] ? 2U : 1U;
		if (packet[3U] % stride || packet[3U] / stride > 8U || packet[4U] == '0')
			return false;
		unsigned int id = 0U;
		for (unsigned int i = 4U; i < 4U + packet[3U]; i += stride) {
			if (packet[i] < '0' || packet[i] > '9' || (stride == 2U && packet[i + 1U]))
				return false;
			id = id * 10U + (packet[i] - '0');
		}
		if (id >= 0xFFFFFFU)
			return false;
		message.address = id;
	}
	unsigned int pos = 4U + packet[3U];
	if ((packet[pos] & 0xE0U) != 0x80U || packet[pos + 1U] != 4U)
		return false;
	const unsigned int sequence = packet[pos] & 31U;
	pos += 2U;
	if ((size - pos) % 2U)
		return false;

	// Some radios add CRLF before the text and a trailing NUL.
	if (size - pos >= 4U && packet[pos] == 13U && !packet[pos + 1] && packet[pos + 2] == 10U && !packet[pos + 3])
		pos += 4U;
	std::u16string text;
	for (; pos < size; pos += 2U)
		text.push_back(char16_t(packet[pos] | (packet[pos + 1U] << 8)));
	if (!text.empty() && text.back() == 0U)
		text.pop_back();
	if (!valid(text))
		return false;
	message.text.swap(text);
	message.sequence  = sequence;
	message.operation = packet[2U];
	return true;
}

bool isAck(const unsigned char* packet, unsigned int size, unsigned int sequence)
{
	return packet && size == 5U && !packet[0U] && packet[1U] == 3U && (packet[2U] == 0x9FU || packet[2U] == 0xBFU) &&
	       !packet[3U] && packet[4U] == sequence;
}
}
#endif
