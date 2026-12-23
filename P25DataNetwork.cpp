// SPDX-License-Identifier: GPL-2.0-or-later

#include "P25DataNetwork.h"

#if defined(USE_P25)

#include <cstring>
#if defined(_WIN32)
#include <winsock2.h>

static bool wouldBlock()
{
	return WSAGetLastError() == WSAEWOULDBLOCK;
}
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <cerrno>
#include <unistd.h>

static bool wouldBlock()
{
	return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == EINPROGRESS;
}
#endif
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
namespace {
const unsigned int P25D_MAGIC         = 0x50323544U; // "P25D"
const unsigned int P25D_HEADER_LENGTH = 24U;
const unsigned int P25D_PREFIX_LENGTH = 4U;
const unsigned int P25D_MAX_PAYLOAD   = 1024U;

void writeUInt32(std::vector<unsigned char>& buffer, uint32_t value)
{
	for (int i = 24; i >= 0; i -= 8)
		buffer.push_back((value >> i) & 255U);
}

uint32_t readUInt32(const unsigned char* data)
{
	return uint32_t(data[0U]) << 24 | uint32_t(data[1U]) << 16 | uint32_t(data[2U]) << 8 | data[3U];
}
}

CP25DataNetwork::~CP25DataNetwork()
{
	closeLink();
}

void CP25DataNetwork::closeLink()
{
	if (m_fd != -1) {
#if defined(_WIN32)
		::closesocket(m_fd);
#else
		::close(m_fd);
#endif
	}
	m_fd        = -1;
	m_connected = false;
	m_in.clear();
	m_out.clear();
	m_delay = 2000U;
	m_idle  = 0U;
}

void CP25DataNetwork::configure(unsigned int port, unsigned int node)
{
	closeLink();
	m_port  = port;
	m_node  = node;
	m_delay = 0U;
}

bool CP25DataNetwork::clock(unsigned int ms)
{
	if (!m_port || m_port > 65535U)
		return false;
	if (m_delay > ms) {
		m_delay -= ms;
		return false;
	}
	m_delay = 0U;
	if (m_fd == -1) {
		openLink();
		return false;
	}

	m_idle += ms;
	if (m_idle > 30000U) {
		closeLink();
		return false;
	}

	// Only address new connection starts address snapshot.
	if (!m_connected)
		return finishConnect();

	serviceLink();
	return false;
}

void CP25DataNetwork::openLink()
{
	m_fd = ::socket(AF_INET, SOCK_STREAM, 0);
	if (m_fd == -1) {
		closeLink();
		return;
	}
#if defined(_WIN32)
	u_long one = 1;
	if (::ioctlsocket(m_fd, FIONBIO, &one) != 0) {
		closeLink();
		return;
	}
#else
	if (::fcntl(m_fd, F_SETFL, O_NONBLOCK) < 0 || m_fd >= FD_SETSIZE) {
		closeLink();
		return;
	}
#ifdef SO_NOSIGPIPE
	int one = 1;
	::setsockopt(m_fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#endif
	sockaddr_in address     = {};
	address.sin_family      = AF_INET;
	address.sin_port        = htons(m_port);
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (::connect(m_fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 && !wouldBlock())
		closeLink();
}

bool CP25DataNetwork::finishConnect()
{
	// A writable socket may still have address pending connection error.
	fd_set writeSet;
	fd_set errorSet;
	FD_ZERO(&writeSet);
	FD_SET(m_fd, &writeSet);
	errorSet        = writeSet;
	timeval timeout = {};
	int count       = ::select(int(m_fd + 1), nullptr, &writeSet, &errorSet, &timeout);
	if (!count)
		return false;
	int error = 0;
#if defined(_WIN32)
	int len = sizeof(error);
#else
	socklen_t len = sizeof(error);
#endif
	if (count < 0 || FD_ISSET(m_fd, &errorSet) ||
	    ::getsockopt(m_fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &len) || error) {
		closeLink();
		return false;
	}
	m_connected = true;
	write(HELLO, m_node);
	return true;
}

void CP25DataNetwork::serviceLink()
{
	// Keep any unsent bytes for the next clock tick.
	if (!m_out.empty()) {
		int count = ::send(m_fd, reinterpret_cast<const char*>(m_out.data()), int(m_out.size()), MSG_NOSIGNAL);
		if (count > 0)
			m_out.erase(m_out.begin(), m_out.begin() + count);
		else if (!count || !wouldBlock()) {
			closeLink();
			return;
		}
	}
	unsigned char buffer[2048U];
	int count = ::recv(m_fd, reinterpret_cast<char*>(buffer), sizeof(buffer), 0);
	if (count > 0 && m_in.size() + count <= 16384U) {
		m_in.insert(m_in.end(), buffer, buffer + count);
		m_idle = 0U;
	} else if (count >= 0 || !wouldBlock())
		closeLink();
}

bool CP25DataNetwork::write(unsigned int op, unsigned int id, unsigned int session, unsigned int request,
                            unsigned int ip, unsigned int flags, const unsigned char* data, unsigned int size)
{
	if (!m_connected || size > P25D_MAX_PAYLOAD || (size != 0U && data == nullptr))
		return false;
	if (m_out.size() + P25D_PREFIX_LENGTH + P25D_HEADER_LENGTH + size > 65536U) {
		closeLink();
		return false;
	}
	writeUInt32(m_out, P25D_HEADER_LENGTH + size);
	writeUInt32(m_out, P25D_MAGIC);
	writeUInt32(m_out, 0x01000000U | (op << 16) | (flags << 8));
	writeUInt32(m_out, id);
	writeUInt32(m_out, session);
	writeUInt32(m_out, request);
	writeUInt32(m_out, ip);
	if (size)
		m_out.insert(m_out.end(), data, data + size);
	return true;
}

bool CP25DataNetwork::read(Frame& frame)
{
	if (m_in.size() < 4U)
		return false;

	// Wait for the complete frame before consuming the length prefix.
	const unsigned char* buffer = m_in.data();
	unsigned int len            = readUInt32(buffer);
	if (len < P25D_HEADER_LENGTH || len > P25D_HEADER_LENGTH + P25D_MAX_PAYLOAD) {
		closeLink();
		return false;
	}
	if (m_in.size() < len + 4U)
		return false;
	if (readUInt32(buffer + 4U) != P25D_MAGIC || buffer[8U] != 1U || buffer[11U]) {
		closeLink();
		return false;
	}

	// The fixed offsets below include the four-byte length prefix.
	frame.op      = buffer[9U];
	frame.flags   = buffer[10U];
	frame.id      = readUInt32(buffer + 12U);
	frame.session = readUInt32(buffer + 16U);
	frame.request = readUInt32(buffer + 20U);
	frame.ip      = readUInt32(buffer + 24U);
	frame.data.assign(buffer + 28U, buffer + 4U + len);
	m_in.erase(m_in.begin(), m_in.begin() + 4 + len);
	return true;
}

bool CP25DataNetwork::connected() const
{
	return m_connected;
}

#endif
