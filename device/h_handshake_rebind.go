package device

import (
	"time"
)

// A handshake that keeps failing from the same socket rarely recovers: the NAT mapping of its
// 5-tuple may have expired (after the device slept) or DPI may have flagged it, and every retry
// goes out the same way. Reopening the bind gives a new ephemeral port, a new 5-tuple (and on a
// detour, a new dial). It happens when a handshake cycle gives up, and earlier, after
// earlyRebindAttempts unanswered initiations, when the session is already dead. At most one
// rebind per RekeyAttemptTime covers both. A configured listen_port is kept.
// Ported from Leadaxe/sing-box-lx SPEC 041 (triggers 1 and 2).

const earlyRebindAttempts = 3

// sessionStale reports whether the peer has no session to lose: no current keypair, or a last
// handshake older than RejectAfterTime, past which its keys are invalid anyway.
func (peer *Peer) sessionStale() bool {
	if peer.keypairs.Current() == nil {
		return true
	}
	last := peer.lastHandshakeNano.Load()
	return last == 0 || time.Since(time.Unix(0, last)) > RejectAfterTime
}

// handshakeAwaitsRetry reports whether a handshake is on its way and its retry timer runs. A packet
// that waits for the tunnel then leaves the handshake to the timer. It used to send a new one as
// soon as RekeyTimeout was over, a moment before the timer (which has a jitter on top), and moved
// the timer on: under steady traffic no retry was ever counted, and the bind of a dead 5-tuple was
// never reopened. Past the timer's time (the keys were expired, or the device slept) it goes.
// Ported from Leadaxe/sing-box-lx SPEC 041.
func (peer *Peer) handshakeAwaitsRetry() bool {
	const retryBy = RekeyTimeout + RekeyTimeoutJitterMaxMs*time.Millisecond + 500*time.Millisecond
	if !peer.timers.retransmitHandshake.IsPending() {
		return false
	}
	peer.handshake.mutex.RLock()
	defer peer.handshake.mutex.RUnlock()
	return sinceIncludingSleep(peer.handshake.lastSentHandshake) < retryBy
}

// rebindAfterFailedHandshake reopens the bind, and reports whether it will. The early rebind then
// sends the retry it was called for: sent next to it, the retry could leave from the old socket,
// where its answer no longer arrives.
func (peer *Peer) rebindAfterFailedHandshake(trigger string) bool {
	device := peer.device
	now := time.Now().UnixNano()
	last := device.net.lastHandshakeRebind.Load()
	if last != 0 && time.Duration(now-last) < RekeyAttemptTime {
		return false
	}
	if !device.net.lastHandshakeRebind.CompareAndSwap(last, now) {
		return false
	}
	if !device.net.rebindPending.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer device.net.rebindPending.Store(false)
		if device.isClosed() || !device.isUp() {
			return
		}
		device.net.Lock()
		oldPort := device.net.port
		device.net.port = device.net.configuredPort
		device.net.Unlock()
		err := device.BindUpdate()
		if trigger == "early" {
			peer.SendHandshakeInitiation(true) // also after an error: it keeps the retries going
		}
		if err != nil {
			device.log.Errorf("%v - Failed to reopen bind after failed handshakes (%s): %v", peer, trigger, err)
			return
		}
		device.net.RLock()
		newPort := device.net.port
		device.net.RUnlock()
		device.log.Verbosef("%v - Reopened bind after failed handshakes (%s), port %d -> %d", peer, trigger, oldPort, newPort)
	}()
	return true
}
