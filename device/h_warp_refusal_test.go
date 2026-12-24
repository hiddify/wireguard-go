package device

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/tun"
)

// hRecordBind counts the handshake initiations sent, by the opening of the bind they left from,
// and hands the receive loop what the test puts into incoming.
type hRecordBind struct {
	conn.Bind
	access   sync.Mutex
	closed   chan struct{}
	opens    int
	sent     []int
	incoming chan []byte
}

var hRecordPeer = &conn.StdNetEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:2408")}

func (b *hRecordBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.access.Lock()
	defer b.access.Unlock()
	b.opens++
	closed := make(chan struct{})
	b.closed = closed
	return []conn.ReceiveFunc{func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-closed:
			return 0, net.ErrClosed
		case packet := <-b.incoming:
			packets[0] = conn.ReceivedPacket{Size: copy(slab, packet), Endpoint: hRecordPeer}
			return 1, nil
		}
	}}, 12345, nil
}

func (b *hRecordBind) Close() error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	return nil
}

func (b *hRecordBind) Send(buffers [][]byte, _ conn.Endpoint, offset int) error {
	b.access.Lock()
	defer b.access.Unlock()
	for _, buffer := range buffers {
		if packet := buffer[offset:]; len(packet) == MessageInitiationSize && uint32(packet[0]) == MessageInitiationType {
			b.sent = append(b.sent, b.opens)
		}
	}
	return nil
}

func (*hRecordBind) BatchSize() int       { return 1 }
func (*hRecordBind) SetMark(uint32) error { return nil }
func (*hRecordBind) ParseEndpoint(string) (conn.Endpoint, error) {
	return hRecordPeer, nil
}

func (b *hRecordBind) initiations() []int {
	b.access.Lock()
	defer b.access.Unlock()
	return append([]int(nil), b.sent...)
}

func (b *hRecordBind) wait(t *testing.T, count int) []int {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); len(b.initiations()) < count; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d handshake initiations sent, want %d", len(b.initiations()), count)
		}
	}
	return b.initiations()
}

func hRecordDevice(t *testing.T) (*Peer, *hRecordBind) {
	t.Helper()
	bind := &hRecordBind{incoming: make(chan []byte)}
	device := NewDevice(context.Background(), &timerTestTUN{done: make(chan struct{}), events: make(chan tun.Event, 1)}, bind, NewLogger(LogLevelSilent, ""), 1)
	t.Cleanup(device.Close)
	private, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := remote.publicKey()
	if err = device.IpcSet("private_key=" + hex.EncodeToString(private[:]) + "\npublic_key=" + hex.EncodeToString(public[:]) + "\nendpoint=127.0.0.1:2408\nallowed_ip=0.0.0.0/0\n"); err != nil {
		t.Fatal(err)
	}
	if err = device.Up(); err != nil {
		t.Fatal(err)
	}
	peer, _ := device.LookupActivePeer(public)
	return peer, bind
}

// hBackdate moves the last handshake initiation back in time.
func hBackdate(peer *Peer, age time.Duration) {
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = time.Now().Add(-age)
	peer.handshake.mutex.Unlock()
}

// hSession gives the peer a session with the receiver index, in which sent packets went out.
func hSession(peer *Peer, index uint32, sent uint64) *Keypair {
	keypair := &Keypair{remoteIndex: index, created: time.Now(), isInitiator: true}
	keypair.sendNonce.Store(sent)
	peer.keypairs.Lock()
	peer.keypairs.current = keypair
	peer.keypairs.Unlock()
	return keypair
}

func hBytes(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// WARP answers a session it does not know, after the client's port changed, with 16 bytes: a
// handshake starts at once instead of after 15 seconds of silence. The packets are from
// Leadaxe/sing-box-lx SPEC 195, captured on a live WARP.
func TestH_WARPRefusalStartsHandshake(t *testing.T) {
	peer, bind := hRecordDevice(t)
	keypair := hSession(peer, binary.LittleEndian.Uint32(hBytes(t, "0149f900")), 5)
	hBackdate(peer, time.Minute)
	for name, packet := range map[string]string{
		"another type":                "ce0000000049f9010400000000000000",
		"another session":             "cf0000000048f9010400000000000000",
		"a counter not sent yet":      "cf0000000049f9010600000000000000",
		"longer than a refusal is":    "cf0000000049f901040000000000000000",
		"shorter than a refusal is":   "cf0000000049f90104000000000000",
		"the session's last byte off": "cf0000000049f9020400000000000000",
	} {
		bind.incoming <- hBytes(t, packet)
		bind.incoming <- []byte{0} // taken once the one before was handled
		time.Sleep(20 * time.Millisecond)
		if sent := bind.initiations(); len(sent) != 0 {
			t.Fatal("a handshake was started by ", name)
		}
	}
	for range 20 { // one refusal for each packet that went out
		bind.incoming <- hBytes(t, "cf0000000049f9010400000000000000")
	}
	bind.wait(t, 1)
	time.Sleep(50 * time.Millisecond)
	if sent := bind.initiations(); len(sent) != 1 {
		t.Fatalf("%d handshakes were started, want 1", len(sent))
	}
	if peer.keypairs.Current() != keypair || keypair.sendNonce.Load() != 5 {
		t.Fatal("the refusal, which is not authenticated, ended the session")
	}
}

// Refusals that arrive while the bind is opened again do not hang the device: BindUpdate waits
// for the receive loop with the lock that a send needs.
func TestH_WARPRefusalDuringBindUpdate(t *testing.T) {
	peer, bind := hRecordDevice(t)
	hSession(peer, 1, 5)
	refusal := hBytes(t, "cf000000010000000400000000000000")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			if err := peer.device.BindUpdate(); err != nil {
				t.Error(err)
			}
		}
	}()
	timeout := time.After(20 * time.Second)
	for {
		peer.timers.retransmitHandshake.Del()
		hBackdate(peer, time.Minute)
		select {
		case bind.incoming <- refusal:
		case <-done:
			return
		case <-timeout:
			panic("BindUpdate hangs") // the device cannot close either
		}
	}
}
