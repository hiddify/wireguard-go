package device_test

import (
	"context"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
	"github.com/sagernet/wireguard-go/tun"
)

// hStuckTUN takes nothing until it is let go.
type hStuckTUN struct {
	*testTUN
	free chan struct{}
	got  atomic.Int64
}

func (t *hStuckTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.free:
	case <-t.done:
	}
	t.got.Add(int64(len(bufs)))
	return len(bufs), nil
}

// Packets that come one at a time and wait for the app hold about their own size, not a whole read buffer each.
func TestH_WaitingPacketsHoldLittle(t *testing.T) {
	serverPrivate, serverPublic := generateTestKeyPair(t)
	clientPrivate, clientPublic := generateTestKeyPair(t)
	stuck := &hStuckTUN{testTUN: &testTUN{name: "server", inbound: make(chan []byte), events: make(chan tun.Event, 1), done: make(chan struct{})}, free: make(chan struct{})}
	server := device.NewDevice(context.Background(), stuck, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelSilent, ""), 0)
	defer server.Close()
	if err := server.IpcSet("private_key=" + serverPrivate + "\npublic_key=" + clientPublic + "\nallowed_ip=10.0.0.2/32"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	client, clientTUN := startTestDevice(t, "client", clientPrivate, serverPublic, "10.0.0.1/32")
	defer client.Close()
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), devicePort(t, server))
	if err := client.IpcSet("public_key=" + serverPublic + "\nendpoint=" + address.String()); err != nil {
		t.Fatal(err)
	}
	clientTUN.inbound <- buildTestPacket()
	waitForEndpoint(t, client, address, 5*time.Second)

	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	const packets = 300
	before := heap()
	for range packets {
		clientTUN.inbound <- buildTestPacket()
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if held := heap() - before; held > 4<<20 {
		t.Errorf("%d waiting packets hold %d KB", packets, held>>10)
	}
	close(stuck.free)
	for deadline := time.Now().Add(5 * time.Second); stuck.got.Load() < packets; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d packets of %d arrived", stuck.got.Load(), packets)
		}
	}
}
