// SPDX-License-Identifier: GPL-2.0-or-later

#include "P25FNE.h"

#if defined(USE_P25)

#include "P25Trellis.h"
#include "P25TMS.h"
#include "P25Utils.h"
#include "CRC.h"
#include "Sync.h"
#include <cstring>
#include <cstdint>
#include <algorithm>

namespace {
constexpr unsigned int LEASE_TIME     = 3600000U;
constexpr unsigned int ACK_TIMEOUT    = 12000U;
constexpr unsigned int RENEWAL_WINDOW = 60000U;

// Finish on 70 information bits + 2 status bits. The two PDUs each
// have their own sync, NID, CRC and terminator, even in one modem write.
constexpr unsigned int ACK_BYTES    = 5U * 9U;
constexpr unsigned int ACCEPT_BYTES = 8U * 9U;
static_assert(ACK_BYTES + ACCEPT_BYTES + 2U * P25_TERM_FRAME_LENGTH_BYTES <= P25_LDU_FRAME_LENGTH_BYTES,
              "FNE response exceeds one modem frame");

void preamble(unsigned char* out, CP25NID& nid, unsigned char duid, unsigned int length)
{
	CSync::addP25Sync(out);
	nid.encode(out, duid);
	for (unsigned int i = 8U; i < length; i += 9U)
		out[i] |= (i / 9U) % 2U == 0U ? 3U : 2U; // idle / unknown
}

void put32(unsigned char* dst, unsigned int x)
{
	for (unsigned int i = 0U; i < 4U; ++i)
		dst[i] = static_cast<unsigned char>(x >> (24U - 8U * i));
}

constexpr unsigned int MAX_BLOCKS      = 6U;
constexpr unsigned int MAX_PACKET      = MAX_BLOCKS * 16U - 4U;
constexpr unsigned int FRAGMENT        = 4U * 16U - 4U; // leave room for two leading TDUs
constexpr unsigned int MAX_TEXT_PACKET = 28U + P25TMS::MAX_BYTES;
constexpr unsigned int MAX_TEXT_BLOCKS = (MAX_TEXT_PACKET + 4U + 15U) / 16U;
static_assert(MAX_TEXT_BLOCKS <= 32U, "selective retry mask too small");
static_assert(((112U + (MAX_TEXT_BLOCKS + 1U) * P25_PDU_BLOCK_BITS + 69U) / 70U) * 9U +
                      3U * P25_TERM_FRAME_LENGTH_BYTES <=
                  sizeof(CP25FNE::Reply::air),
              "TMS burst exceeds modem queue");
static_assert(MAX_TEXT_PACKET <= FRAGMENT * 8U, "FSN would wrap");
constexpr uint16_t TMS_PORT  = 4007U;
constexpr uint16_t ARS_PORT  = 4005U;
constexpr uint16_t LRRP_PORT = 4001U;

unsigned int airBit(unsigned int bit)
{
	return bit + 2U * (bit / 70U);
}

// Build one independently terminated RF PDU. Both header and body are
// interleaved at bit offsets, since a coded block spans 196 bits.
bool appendPDU(CP25FNE::Reply& reply, CP25NID& nid, unsigned char* header, const unsigned char* payload,
               unsigned int size, uint32_t selected = 0U)
{
	if (size > MAX_TEXT_PACKET || (size && !payload))
		return false;
	const unsigned int blocks = size ? (size + 4U + 15U) / 16U : 0U;
	// A selective retry keeps the original serials and sends only the requested blocks.
	unsigned int count = 0U;
	for (unsigned int i = 0U; i < blocks; ++i)
		if (!selected || (selected & (1U << i)))
			++count;
	if (selected && !count)
		return false;
	const unsigned int bits   = 112U + (count + 1U) * P25_PDU_BLOCK_BITS;
	const unsigned int length = ((bits + 69U) / 70U) * 9U;
	if (reply.length + length + P25_TERM_FRAME_LENGTH_BYTES > sizeof(reply.air))
		return false;
	header[6U] = (selected ? 0U : 0x80U) | count;
	header[7U] = blocks && !selected ? blocks * 16U - size - 4U : 0U;
	CCRC::addCCITT162(header, 12U);
	unsigned char* out                     = reply.air + reply.length;
	unsigned char fec[P25_PDU_BLOCK_BYTES] = {};
	CP25Trellis trellis;
	trellis.encode12(header, fec);
	CP25Utils::encode(fec, out, airBit(112U), airBit(308U));
	if (blocks) {
		unsigned char body[MAX_TEXT_BLOCKS * 16U] = {};
		::memcpy(body, payload, size);
		const unsigned int end = blocks * 16U - 4U;
		put32(body + end, CP25PDU::packetCRC(body, end));
		// Keep original serial numbers and packet CRC, compact only the
		// transmitted positions. The receiver already has the other blocks.
		unsigned int pos = 308U;
		for (unsigned int i = 0U; i < blocks; ++i) {
			if (selected && !(selected & (1U << i)))
				continue;
			unsigned char block[18U] = {};
			block[0U]                = i << 1;
			::memcpy(block + 2U, body + i * 16U, 16U);
			const unsigned int crc = CP25PDU::blockCRC(block);
			block[0U] |= crc >> 8;
			block[1U] = crc & 0xFFU;
			trellis.encode34(block, fec);
			CP25Utils::encode(fec, out, airBit(pos), airBit(pos + P25_PDU_BLOCK_BITS));
			pos += P25_PDU_BLOCK_BITS;
		}
	}
	preamble(out, nid, P25_DUID_PDU, length);
	preamble(out + length, nid, P25_DUID_TERM, P25_TERM_FRAME_LENGTH_BYTES);
	reply.length += length + P25_TERM_FRAME_LENGTH_BYTES;
	return true;
}

// A link ACK copies the incoming sequence. An ACCEPT starts a new exchange.
void encodeResponse(CP25FNE::Reply& reply, CP25NID& nid, const CP25PDU& req, bool accept, unsigned int ip)
{
	unsigned char header[12U] = {};
	header[0U]                = accept ? 0x76U : 0x23U;
	header[1U]                = accept ? 0xE0U : (0x08U | req.sequence());
	::memcpy(header + 2U, req.header() + 2U, 4U);
	unsigned char body[12U] = {};
	if (accept) {
		header[8U] = 0x88U | (reply.ns << 4);
		body[0U]   = 0x40U;
		::memcpy(body + 1U, header + 3U, 3U);
		put32(body + 8U, ip);
	}
	appendPDU(reply, nid, header, body, accept ? 12U : 0U);
}

void tick(unsigned int& remaining, unsigned int ms)
{
	remaining = remaining > ms ? remaining - ms : 0U;
}

bool privateAddress(const std::string& value, uint32_t& result)
{
	uint32_t ip        = 0U;
	unsigned int parts = 0U, digits = 0U, octet = 0U;
	for (char ch : value + ".") {
		if (ch == '.') {
			if (!digits || ++parts > 4U)
				return false;
			ip     = (ip << 8) | octet;
			digits = octet = 0U;
		} else {
			if (ch < '0' || ch > '9' || (digits && !octet) || ++digits > 3U)
				return false;
			octet = octet * 10U + (ch - '0');
			if (octet > 255U)
				return false;
		}
	}
	if (parts != 4U || !(ip & 255U) || (ip & 255U) == 255U)
		return false;
	result = ip;
	return (ip >> 24) == 10U || (ip >> 20) == 0xAC1U || (ip >> 16) == 0xC0A8U;
}
}

bool CP25FNE::configure(const std::string& ids, bool tmsProbe, bool ars, bool echo, bool route, const std::string& pool,
                        bool motorola)
{
	m_peers.clear();
	m_order.clear();
	m_firstIP = m_lastIP = 0U;
	m_motorola           = false;
	m_tmsProbe           = tmsProbe;
	m_ars                = ars;
	m_echo               = echo && ars && tmsProbe;
	m_route              = route && ars && tmsProbe;

	uint32_t first = 0U;
	uint32_t last  = 0U;
	if (!pool.empty()) {
		const auto dash = pool.find('-');
		if (dash == std::string::npos || !privateAddress(pool.substr(0, dash), first) ||
		    !privateAddress(pool.substr(dash + 1U), last) || first > last || (first >> 8) != (last >> 8) ||
		    (first <= SERVER && SERVER <= last))
			return false;
	} else if (motorola)
		return false;
	if (ids.empty())
		return true;

	// Validate the full list before making any ID eligible for replies.
	std::map<unsigned int, Peer> peers;
	std::vector<unsigned int> order;
	unsigned int id = 0U;
	for (char ch : ids + ",") {
		if (ch == ',') {
			if (id == 0U || id >= 0xFFFFFFU || peers.size() >= 32U || !peers.emplace(id, Peer{}).second)
				return false;
			if (first && (id == 2U || order.size() > last - first))
				return false;
			order.push_back(id);
			id = 0U;
		} else if (ch >= '0' && ch <= '9' && id <= 0xFFFFFFU / 10U) {
			id = id * 10U + (ch - '0');
		} else {
			return false;
		}
	}
	m_peers.swap(peers);
	if (first) {
		m_order.swap(order);
		m_firstIP  = first;
		m_lastIP   = last;
		m_motorola = motorola;
	}
	return true;
}

unsigned int CP25FNE::reservedIP(unsigned int id) const
{
	const auto it = std::find(m_order.begin(), m_order.end(), id);
	return it == m_order.end() ? 0U : m_firstIP + static_cast<unsigned int>(it - m_order.begin());
}

uint32_t CP25FNE::logicalIP(unsigned int id, const Peer& peer) const
{
	return m_firstIP ? reservedIP(id) : peer.ip;
}

void CP25FNE::reset()
{
	for (auto& pair : m_peers)
		release(pair.first, pair.second);
}

using Link = CP25DataNetwork;

void CP25FNE::release(unsigned int id, Peer& peer)
{
	if (m_link && peer.session)
		m_link->write(Link::DOWN, id, peer.session);
	peer                = Peer{};
	peer.restoreBlocked = true;
}

bool CP25FNE::reportAddress(unsigned int id, const Peer& peer, bool changed)
{
	const uint32_t ip  = logicalIP(id, peer);
	unsigned int flags = changed ? 0U : (peer.recovering ? 3U : unsigned(peer.arsReady));
	if (ip != peer.ip)
		flags |= Link::RF_ALIAS;
	return m_link->write(changed ? Link::IP : Link::UP, id, peer.session, peer.lease, ip, flags);
}

void CP25FNE::snapshot()
{
	m_restoreWindow = m_firstSnapshot ? 10000U : 0U;
	if (m_firstIP) {
		// Publish the full assignment before UP/RESTORE, including offline IDs.
		unsigned char ids[32U * 4U] = {};
		for (unsigned int i = 0U; i < m_order.size(); ++i)
			put32(ids + 4U * i, m_order[i]);
		if (!m_link->write(Link::IP_POOL, 0U, 0U, m_lastIP, m_firstIP, m_motorola, ids, 4U * m_order.size()))
			return;
	}
	for (auto& item : m_peers) {
		Peer& peer     = item.second;
		peer.requestID = 0U;
		peer.arq       = RetryState{};
		peer.inbound   = CP25PDU::Repair{};
		if (peer.lease)
			reportAddress(item.first, peer, false);
	}
	m_link->write(Link::SNAPSHOT, 0U, 0U, 0U, 0U, m_firstSnapshot);
	m_firstSnapshot = false;
}

// Only the first snapshot of a new host may request recovery. A reconnect
// to a running host must never resurrect a peer that has left the channel.
bool CP25FNE::restore(const Link::Frame& frame)
{
	auto it = m_peers.find(frame.id);
	if (!m_link || !m_restoreWindow || frame.op != Link::RESTORE || it == m_peers.end() || frame.id == 2U ||
	    frame.session || !frame.data.empty() || !frame.request || frame.request > LEASE_TIME ||
	    (frame.flags && (!m_motorola || frame.flags != Link::RF_ALIAS)))
		return false;
	const uint32_t automatic = 0xD0000001U | (frame.id << 4);
	if (frame.ip != (m_firstIP ? reservedIP(frame.id) : automatic))
		return false;
	const uint32_t rfIP = frame.flags ? automatic : frame.ip;
	Peer& peer          = it->second;
	if (peer.lease || peer.pending || peer.cooldown || peer.restoreBlocked)
		return false;
	for (const auto& pair : m_peers)
		if ((pair.second.lease || pair.second.pending) && pair.second.ip == rfIP)
			return false;
	peer                = Peer{};
	peer.session        = ++m_session;
	peer.ip             = rfIP;
	peer.mfid           = 0x90U; // Motorola auto-address profile, standard MFID 0 also accepted
	peer.lease          = frame.request;
	peer.recovering     = true;
	peer.recoveryWindow = 50000U;
	peer.next           = 1U;
	if (reportAddress(frame.id, peer, false))
		return true;
	peer = Peer{};
	return false;
}

// An application receipt can arrive before (or instead of) the RF ACK.
// Retire only that transaction. Never manufacture a link-layer ACK.
bool CP25FNE::finish(const Link::Frame& frame)
{
	auto it = m_peers.find(frame.id);
	if (!m_link || frame.op != Link::FINISH || !frame.request || frame.flags || !frame.data.empty() ||
	    it == m_peers.end())
		return false;
	Peer& peer = it->second;
	if (!peer.lease || !peer.udpPending || peer.arsPending || frame.session != peer.session ||
	    frame.ip != logicalIP(frame.id, peer) || frame.request != peer.requestID)
		return false;
	peer.udpPending = peer.requestID = 0U;
	peer.arq                         = RetryState{};
	return true;
}

void CP25FNE::status(unsigned int id, Peer& peer, unsigned int result)
{
	peer.arq = RetryState{};
	if (m_link && peer.requestID)
		m_link->write(Link::STATUS, id, peer.session, peer.requestID, logicalIP(id, peer), result);
	peer.requestID = 0U;
}

void CP25FNE::setEchoGreeting(const std::u16string& text)
{
	m_greeting = text;
}

void CP25FNE::setSinglePDU(bool enabled)
{
	m_singlePDU = enabled;
}

void CP25FNE::attach(CP25DataNetwork* link)
{
	m_link = link;
}

void CP25FNE::clock(unsigned int ms)
{
	tick(m_restoreWindow, ms);
	for (auto& pair : m_peers) {
		Peer& peer = pair.second;
		tick(peer.recoveryWindow, ms);
		if (peer.recovering && !peer.recoveryWindow) {
			release(pair.first, peer);
			continue;
		}
		if (peer.pending && ms >= peer.pending)
			peer.ip = 0U;
		tick(peer.pending, ms);
		if (peer.lease && ms >= peer.lease) {
			release(pair.first, peer);
			continue;
		}
		tick(peer.lease, ms);
		tick(peer.cooldown, ms);
		tick(peer.arq.cooldown, ms);
		if (peer.inbound.window && ms >= peer.inbound.window)
			peer.inbound = CP25PDU::Repair{};
		tick(peer.inbound.window, ms);
		tick(peer.probeDelay, ms);
		tick(peer.probeWindow, ms);
		const bool timeout = peer.udpPending && ms >= peer.udpPending;
		if (timeout) {
			status(pair.first, peer, Link::TIMEOUT);
			peer.arsPending = false;
		}
		tick(peer.udpPending, ms);
		tick(peer.arsDelay, ms);
		tick(peer.tmsWindow, ms);
		TextState& textState = peer.text;
		tick(textState.delay, ms);
		tick(textState.expiry, ms);
		tick(textState.ackWindow, ms);
		tick(textState.rxWindow, ms);
		tick(textState.rx.window, ms);
		if (!textState.rx.window)
			textState.rx.data.clear();
		if (timeout && !textState.packet.empty()) {
			if (textState.retried)
				textState.expiry = 0U;
			else
				textState.retry = true;
		}
		if (!textState.expiry) {
			textState.retry = false;
			textState.queued.clear();
			textState.packet.clear();
		}
		if (!textState.rxWindow)
			textState.lastRx.clear();
	}
}

unsigned int CP25FNE::registeredIP(unsigned int id) const
{
	auto it = m_peers.find(id);
	return it != m_peers.end() && it->second.lease && !it->second.recovering ? logicalIP(id, it->second) : 0U;
}

CP25FNE::Event CP25FNE::receiveConnect(Peer& peer, const CP25PDU& pdu, CP25NID& nid, Reply& reply)
{
	const unsigned int id = pdu.llid();
	if (peer.cooldown)
		return Event::NONE;
	const unsigned char* addr = pdu.data() + 8U;
	uint32_t ip               = (uint32_t(addr[0U]) << 24) | (addr[1U] << 16) | (addr[2U] << 8) | addr[3U];
	const bool assigned       = ip == 0U || (m_motorola && ip == (0xD0000001U | (id << 4)));
	if (m_firstIP) {
		const uint32_t reserved = reservedIP(id);
		if (!reserved || (!assigned && ip != reserved))
			return Event::CONFLICT;
		ip = reserved;
	} else if (assigned)
		ip = 0x0A000000U | id; // local RF namespace only
	if (m_link && (id == 2U || ip == SERVER || ip == 0xD0000021U))
		return Event::CONFLICT;
	for (const auto& pair : m_peers) {
		const Peer& other = pair.second;
		if (pair.first != id && (other.lease || other.pending) && other.ip == ip)
			return Event::CONFLICT;
	}
	if (peer.lease)
		release(id, peer);
	// A repeated CONNECT while awaiting the mobile's ACK reuses the same N(S).
	if (!peer.pending || peer.request != pdu.sequence() || peer.ip != ip || peer.mfid != pdu.mfid()) {
		peer.ns   = peer.next;
		peer.next = (peer.next + 1U) & 7U;
	}
	peer.mfid       = pdu.mfid();
	peer.assignedIP = assigned;
	peer.arsPending = false;
	peer.arsDelay   = 0U;
	peer.probeDelay = peer.probeWindow = peer.udpPending = peer.tmsWindow = 0U;
	peer.tmsReady                                                         = false;
	peer.text                                                             = TextState{};
	peer.request                                                          = pdu.sequence();
	peer.ip                                                               = ip;
	peer.pending                                                          = ACK_TIMEOUT;
	peer.cooldown                                                         = 1000U;
	peer.lease                                                            = 0U;
	reply.ns                                                              = peer.ns;
	reply.expectedIP                                                      = ip;
	encodeResponse(reply, nid, pdu, false, 0U);
	encodeResponse(reply, nid, pdu, true, ip);
	return Event::OFFER;
}

CP25FNE::Event CP25FNE::receiveDisconnect(Peer& peer, const CP25PDU& pdu, CP25NID& nid, bool canSend, Reply& reply)
{
	const unsigned int id = pdu.llid();
	// A conventional unconfirmed DISCONNECT releases the session locally.
	// It needs no TX slot and must never trigger an ACK.
	if (pdu.format() == P25_PDU_FORMAT_UNCONFIRMED) {
		if (!peer.lease && !peer.pending)
			return Event::NONE;
		release(id, peer);
		return Event::DISCONNECT;
	}
	if (!canSend)
		return Event::NONE;

	if (peer.cooldown && !peer.lease && !peer.pending)
		return Event::NONE;
	release(id, peer);
	peer.cooldown = 1000U;
	encodeResponse(reply, nid, pdu, false, 0U);
	return Event::DISCONNECT;
}

CP25FNE::Event CP25FNE::receiveAcceptResponse(Peer& peer, const CP25PDU& pdu, Reply& reply)
{
	const unsigned int id = pdu.llid();
	// Only the matching ACK for our ACCEPT starts a new registration.
	if (!peer.pending || !pdu.matchesResponse(peer.ns, peer.mfid))
		return Event::NONE;

	reply.ns = peer.ns;
	if (pdu.isACK()) {
		peer.pending = 0U;
		peer.lease   = LEASE_TIME;
		peer.session = ++m_session;
		if (m_link)
			reportAddress(id, peer, false);
		if (!m_link && m_tmsProbe && !m_ars) {
			peer.probeDelay  = 2800U;
			peer.probeWindow = 15000U;
		}
		return Event::REGISTERED;
	}
	if (pdu.isNACK()) {
		peer.pending = peer.ip = 0U;
		return Event::REJECTED;
	}
	return Event::NONE;
}

CP25FNE::Event CP25FNE::process(const CP25PDU& pdu, CP25NID& nid, bool canSend, Reply& reply)
{
	reply                 = Reply{};
	const unsigned int id = pdu.llid();
	auto it               = m_peers.find(id);
	if (it == m_peers.end())
		return Event::NONE;
	Peer& peer = it->second;

	if (pdu.isResponse()) {
		return receiveAcceptResponse(peer, pdu, reply);
	}

	// Explicit registration traffic takes precedence over a saved snapshot.
	if (pdu.isDisconnect()) {
		peer.restoreBlocked = true;
		return receiveDisconnect(peer, pdu, nid, canSend, reply);
	}

	if (pdu.isConnect()) {
		peer.restoreBlocked = true;
		if (canSend)
			return receiveConnect(peer, pdu, nid, reply);
	}

	return Event::NONE;
}

bool CP25FNE::external() const
{
	return m_link != nullptr;
}

#endif
