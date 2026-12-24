package device

import (
	"encoding/binary"

	"github.com/sagernet/wireguard-go/conn"
)

// WARP's refusal of a session.
//
// Many machines serve one WARP address, and a session lives on the one that made the handshake.
// After the client's source port changes (a NAT that gave it another one, a socket opened again),
// its packets may reach another machine, which answers each of them with 16 bytes:
//
//	byte  0     0xcf
//	bytes 1-3   zero
//	bytes 4-7   the receiver index of the packet, its first byte moved to the end
//	bytes 8-15  the counter of the packet
//
// The receive loop dropped it unread, as shorter than any WireGuard message, and the tunnel was
// silent for 15 seconds, until the keepalive and rekey timers started a handshake. A refusal of
// the session in use now starts it at once, within the usual limit of one in RekeyTimeout. The
// session is kept: the refusal is not authenticated.
// Ported from Leadaxe/sing-box-lx SPEC 195.

const (
	warpRefusalSize = 16
	warpRefusalType = 0xcf
)

// warpRefuses reports whether packet refuses the session with the receiver index, in which sent
// packets went out. Byte 4 is not compared: it was zero whatever the index was.
func warpRefuses(packet []byte, index uint32, sent uint64) bool {
	if len(packet) != warpRefusalSize || packet[0] != warpRefusalType {
		return false
	}
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], index)
	refused := [4]byte(packet[4:8])
	moved := refused[1] == ours[1] && refused[2] == ours[2] && refused[3] == ours[0]
	return (moved || refused == ours) && binary.LittleEndian.Uint64(packet[8:]) <= sent
}

// receiveWarpRefusal is called by the receive loop for each datagram of warpRefusalSize.
func (device *Device) receiveWarpRefusal(packet []byte, endpoint conn.Endpoint) {
	if packet[0] != warpRefusalType || endpoint == nil {
		return
	}
	device.peers.RLock()
	defer device.peers.RUnlock()
	for _, peer := range device.peers.keyMap {
		keypair := peer.keypairs.Current()
		if keypair == nil || !warpRefuses(packet, keypair.remoteIndex, keypair.sendNonce.Load()) {
			continue
		}
		peer.endpoint.Lock()
		same := peer.endpoint.val != nil && peer.endpoint.val.DstIP().Unmap() == endpoint.DstIP().Unmap()
		peer.endpoint.Unlock()
		if same {
			peer.renewRefusedSession()
		}
	}
}

// renewRefusedSession starts a handshake in a goroutine of its own, one at a time: closing the
// bind waits for the receive loop with the lock that a send needs.
func (peer *Peer) renewRefusedSession() {
	if !peer.timersActive() || !peer.warpRefusalPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer peer.warpRefusalPending.Store(false)
		if peer.timersActive() {
			peer.device.log.Verbosef("%v - WARP refused the session, starting a handshake", peer)
			peer.SendHandshakeInitiation(false)
		}
	}()
}
