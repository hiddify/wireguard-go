package conn

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// paceClock is a test's clock: only the test and the waits of the pacing move it.
type paceClock struct{ now time.Time }

// usePaceClock runs the pacing as on goos by a clock of its own. keep is how long the system makes
// a wait last.
func usePaceClock(t *testing.T, goos string, keep func(wait time.Duration) time.Duration) *paceClock {
	clock := &paceClock{now: time.Unix(1700000000, 0)}
	sleep, now, minWait, disabled := receivePaceSleep, receivePaceNow, receivePaceMinWait, receivePacingDisabled
	t.Cleanup(func() {
		receivePaceSleep, receivePaceNow, receivePaceMinWait, receivePacingDisabled = sleep, now, minWait, disabled
		receivePacingOff.Store(0)
	})
	receivePaceSleep = func(wait time.Duration) { clock.now = clock.now.Add(keep(wait)) }
	receivePaceNow = func() time.Time { return clock.now }
	receivePaceMinWait = receivePaceMinWaitOn(goos)
	receivePacingDisabled = false
	receivePacingOff.Store(0)
	return clock
}

func keepExactly(wait time.Duration) time.Duration { return wait }

// keepAsLinux is what was measured on Linux: waits of 250 µs, 500 µs and 1 ms all took about 1.1 ms.
func keepAsLinux(wait time.Duration) time.Duration {
	return max(wait.Truncate(time.Millisecond), time.Millisecond) + 125*time.Microsecond
}

// receiveFor receives the datagrams that come at rate a second for duration, as a socket's receive
// loop does. longest is how long one of them lay in the socket at most.
func (c *paceClock) receiveFor(pace *receivePace, rate int, duration time.Duration) (datagrams int, receives int, longest time.Duration) {
	between := time.Second / time.Duration(rate)
	next, end := c.now.Add(between), c.now.Add(duration)
	for next.Before(end) {
		pace.before()
		if c.now.Before(next) {
			c.now = next // the receive blocks until a datagram comes
		}
		longest = max(longest, c.now.Sub(next))
		n := 0
		for ; n < IdealBatchSize && !next.After(c.now); n++ {
			next = next.Add(between)
		}
		pace.after(n, IdealBatchSize)
		datagrams += n
		receives++
	}
	return
}

// A busy socket's receives wait for datagrams to gather; a calm one's never do.
func TestH_ReceivePaceFollowsTheRate(t *testing.T) {
	for _, goos := range []string{"linux", "darwin"} {
		clock := usePaceClock(t, goos, keepExactly)
		var pace receivePace
		clock.receiveFor(&pace, 20000, 3*receivePaceWindow)
		if pace.wait < receivePaceMinWait || pace.wait > receivePaceMaxWait {
			t.Fatalf("%s: a busy socket's wait is %v, want between %v and %v", goos, pace.wait, receivePaceMinWait, receivePaceMaxWait)
		}
		if !pace.drained {
			t.Fatal("a receive that returned less than it had room for emptied the socket")
		}
		// a full receive left datagrams behind: the next one does not wait
		pace.after(128, 128)
		if pace.drained {
			t.Fatal("a receive that filled its room did not empty the socket")
		}
		started := clock.now
		pace.before()
		if clock.now != started {
			t.Fatal("waited though datagrams were left in the socket")
		}
	}
}

// Pacing does not hold up a tunnel that is not busy: its datagrams are received as they come. After
// a busy time that lasts for the rest of a window only, and a datagram is never later than the
// longest wait.
func TestH_ReceivePaceDoesNotDelayACalmTunnel(t *testing.T) {
	clock := usePaceClock(t, "linux", keepAsLinux)
	for _, rate := range []int{1, 50, 1000, 3900} {
		var pace receivePace
		if _, _, longest := clock.receiveFor(&pace, rate, 3*time.Second); longest != 0 {
			t.Fatalf("a datagram of a tunnel with %d a second waited %v", rate, longest)
		}
	}
	var pace receivePace
	clock.receiveFor(&pace, 20000, time.Second)
	if pace.wait == 0 {
		t.Fatal("a busy tunnel is not paced")
	}
	if _, _, longest := clock.receiveFor(&pace, 1000, 2*receivePaceWindow); longest > keepAsLinux(receivePaceMaxWait) {
		t.Fatalf("a datagram waited %v as the tunnel calmed down", longest)
	}
	if _, _, longest := clock.receiveFor(&pace, 1000, time.Second); longest != 0 {
		t.Fatalf("a datagram waited %v after the tunnel calmed down", longest)
	}
}

// Linux keeps no wait shorter than a millisecond, so pacing uses none there: they came late, and
// three of them turned pacing off for every socket.
func TestH_ReceivePaceStaysOnWithLinuxTimers(t *testing.T) {
	clock := usePaceClock(t, "linux", keepAsLinux)
	for _, rate := range []int{5000, 20000, 60000, 80000, 100000, 200000} {
		var pace receivePace
		clock.receiveFor(&pace, rate, time.Second)
		if receivePacingOff.Load() != 0 {
			t.Fatalf("a tunnel with %d datagrams a second turned pacing off", rate)
		}
	}
	var pace receivePace
	clock.receiveFor(&pace, 50000, 2*receivePaceWindow)
	datagrams, receives, _ := clock.receiveFor(&pace, 50000, time.Second)
	if datagrams < receives*receivePaceBatch {
		t.Fatalf("%d receives for %d datagrams: they did not gather", receives, datagrams)
	}
}

// Where the system holds timers back, a short wait turns into a long one: after a few of those
// pacing goes off for every socket, and receives return at once.
func TestH_ReceivePaceGoesOffWhenWaitsComeLate(t *testing.T) {
	clock := usePaceClock(t, "linux", func(wait time.Duration) time.Duration {
		return 2*wait + receivePaceSlack + time.Millisecond
	})
	pace := receivePace{wait: receivePaceMinWait, drained: true}
	for range receivePaceLateMax {
		pace.before()
	}
	if pace.wait != 0 || receivePacingOff.Load() <= clock.now.UnixNano() {
		t.Fatal("pacing stayed on though its waits came late")
	}
	other := receivePace{wait: receivePaceMinWait, drained: true}
	started := clock.now
	other.before()
	if clock.now != started || other.wait != 0 {
		t.Fatal("another socket still waited while pacing is off")
	}
}

// A tunnel that sends at least as many datagrams as it receives is not paced: what it receives
// answers what it sends, the acknowledgements of an upload, which its sender waits for. Held back,
// they cost an upload over loopback 13% of its speed. The same datagrams that come with nothing
// sent, a download, are paced.
func TestH_ReceivePaceLeavesAnUploadAlone(t *testing.T) {
	clock := usePaceClock(t, "linux", keepExactly)
	sent := new(atomic.Int64)
	pace := receivePace{sent: sent}
	const between = 50 * time.Microsecond
	for range 3 * int(receivePaceWindow/between) {
		clock.now = clock.now.Add(between)
		sent.Add(2) // two data packets out for each acknowledgement in
		pace.after(1, 128)
	}
	if pace.wait != 0 {
		t.Fatalf("the acknowledgements of an upload wait %v", pace.wait)
	}
	clock.receiveFor(&pace, 20000, 3*receivePaceWindow)
	if pace.wait == 0 {
		t.Fatal("a download as busy is not paced")
	}
}

// A tunnel so busy that the shortest wait would gather more than a socket buffer of the default
// size holds is not paced: its receives take a batch anyway.
func TestH_ReceivePaceLeavesAVeryBusyTunnelAlone(t *testing.T) {
	for _, testCase := range []struct {
		goos string
		rate float64
		wait time.Duration
	}{
		{"darwin", 300000, 0},
		{"darwin", 200000, 250 * time.Microsecond},
		{"darwin", 48000, 500 * time.Microsecond},
		{"darwin", 3000, 0},
		{"linux", 100000, 0},
		{"linux", 48000, time.Millisecond},
		{"linux", 3000, 0},
	} {
		usePaceClock(t, testCase.goos, keepExactly)
		if wait := receiveWait(testCase.rate); wait != testCase.wait {
			t.Fatalf("%s: %v datagrams a second wait %v, want %v", testCase.goos, testCase.rate, wait, testCase.wait)
		}
	}
}

// The bind counts what it sends, for the pacing of its receives.
func TestH_BindCountsWhatItSends(t *testing.T) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	bind.blackhole4 = true
	if err := bind.Send([][]byte{make([]byte, 100), make([]byte, 100)}, &StdNetEndpoint{AddrPort: netip.MustParseAddrPort("192.0.2.1:51820")}, 0); err != nil {
		t.Fatal(err)
	}
	if sent := bind.hSent.Load(); sent != 2 {
		t.Fatalf("%d datagrams counted, want 2", sent)
	}
}
