# P25 Conventional development

The user creates and submits all GitHub pull requests manually. Keep commits local unless explicitly asked to push. Keep this fork independent of the P25DataGateway checkout. In the shared lab tree read the parent AGENTS.md for deployment and the tested pair of revisions.

## Code boundaries

- P25Control.cpp owns modem framing, duplex and network activity checks, the modem queue, and event reporting. Preserve existing voice, Soft ID and APRS behavior. RF packet replies require an explicitly allowed ID, duplex, RemoteGateway off and an idle channel. Keep the sample configuration silent by default.
- P25PDU.cpp and P25Trellis.cpp validate the header, decode blocks and check packet integrity. A coded block is **196 bits** stored in 25 bytes. Carry the bit offset across 216-byte LDUs. Skip two status bits every 70 data bits and strip modem RSSI separately. Do not treat continuation LDUs as new sync frames.
- P25FNE.cpp owns per-LLID registration, radio IP ownership, confirmation, timers and selective retry. P25UDP.cpp and P25TMS.cpp parse application envelopes. The optional built-in services support offline testing. External mode delegates application handling to the gateway.
- P25DataNetwork.cpp is the nonblocking loopback TCP client, default port 42030. Keep the P25D v1 opcodes, network byte order, flags and request correlation in sync with the gateway's wire.go. Never log text, tokens or packet payloads. P25Gateway is a separate voice service.

## Invariants confirmed on APX 6000

- CONNECT requires the matching radio ACK for ACCEPT. An active lease lasts one hour. RESTORE is allowed only after the new host's first snapshot. A candidate may exchange a TMS service probe, with normal traffic blocked until a valid application response arrives. Never reinstate a disconnected peer via a subsequent snapshot.
- A valid ARS device registration may promote the fallback address to the Motorola automatic address for the same LLID. Check conflicts first and notify the gateway of the IP change before RX. Do not route these addresses into the LAN.
- For long texts, a single confirmed PDU across consecutive modem writes worked up to 200 UTF-16 units. Fragmented downlink tests on this radio were unreliable. Preserve the final status symbol and TDU. Embedded probes may reduce leading TDUs to fit one LDU. Gateway transmissions use two leading TDUs.
- Class 2 type 0 means selective retry. A zero flag requests the original block number, starting at the low bit. Cache one packet per peer per direction. Limit masks to 32 blocks and two requests within the original timeout. Verify serials, CRC9 and the reconstructed CRC32 before delivery. A short FMF=0 retry keeps the original serial numbers. Clear state on expiry, release or link resynchronization.
- An application receipt can precede the radio ACK. FINISH releases only the exact pending request for the matching ID, session and IP. Never synthesize a radio ACK.

## Verification

Build with C++17 and run `make -j3 all test-p25-pdu` from this checkout on Linux or WSL with the normal host dependencies. See [tests/README.md](tests/README.md). The vector file is binary and synthetic. Keep bench fault injection, private modem logs, device IDs and Pi-Star runtime switches out of the fork. The Pi-Star lab overlay has a different P25Control and supervisor integration. Review changes in both places without copying one implementation over the other.
