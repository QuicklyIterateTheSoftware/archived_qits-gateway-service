package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/forward"
	"qits.wohlben.eu/qits-gateway-service/internal/kerneltcp"
	"qits.wohlben.eu/qits-gateway-service/internal/netstack"
)

// standInKernel is a second network stack in the kernel's place, so these
// tests need no NET_ADMIN.
func standInKernel(mtu int) (tun.Device, net.Listener, error) {
	return newStandInKernel(mtu)
}

func newStandInKernel(mtu int) (*netstack.TUN, net.Listener, error) {
	dev, err := netstack.New(kerneltcp.Local, mtu)
	if err != nil {
		return nil, nil, err
	}
	ln, err := newStandInListener(dev.Stack, netip.AddrPortFrom(kerneltcp.Local, 4000))
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	return dev, ln, nil
}

// standInListener accepts gVisor TCP connections while keeping the underlying
// tcpip.Endpoint so SetLinger(0) can send a real TCP RST via ep.Abort().
type standInListener struct {
	ep   tcpip.Endpoint
	wq   *waiter.Queue
	addr net.Addr
	done chan struct{}
	once sync.Once
}

func newStandInListener(s *stack.Stack, addr netip.AddrPort) (*standInListener, error) {
	wq := new(waiter.Queue)
	ep, tcpErr := s.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, wq)
	if tcpErr != nil {
		return nil, fmt.Errorf("stand-in listener endpoint: %s", tcpErr)
	}
	fa := tcpip.FullAddress{Addr: tcpip.AddrFrom4(addr.Addr().As4()), Port: addr.Port()}
	if tcpErr := ep.Bind(fa); tcpErr != nil {
		ep.Close()
		return nil, fmt.Errorf("stand-in listener bind: %s", tcpErr)
	}
	if tcpErr := ep.Listen(128); tcpErr != nil {
		ep.Close()
		return nil, fmt.Errorf("stand-in listener listen: %s", tcpErr)
	}
	return &standInListener{
		ep:   ep,
		wq:   wq,
		addr: net.TCPAddrFromAddrPort(addr),
		done: make(chan struct{}),
	}, nil
}

func (l *standInListener) Accept() (net.Conn, error) {
	n, wq, tcpErr := l.ep.Accept(nil)
	if _, ok := tcpErr.(*tcpip.ErrWouldBlock); ok {
		entry, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
		l.wq.EventRegister(&entry)
		defer l.wq.EventUnregister(&entry)
		for {
			n, wq, tcpErr = l.ep.Accept(nil)
			if _, ok := tcpErr.(*tcpip.ErrWouldBlock); !ok {
				break
			}
			select {
			case <-ch:
			case <-l.done:
				return nil, net.ErrClosed
			}
		}
	}
	if tcpErr != nil {
		select {
		case <-l.done:
			return nil, net.ErrClosed
		default:
			return nil, fmt.Errorf("stand-in accept: %s", tcpErr)
		}
	}
	return &standInConn{TCPConn: gonet.NewTCPConn(wq, n), ep: n}, nil
}

func (l *standInListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.ep.Close()
	})
	return nil
}

func (l *standInListener) Addr() net.Addr { return l.addr }

type standInConn struct {
	*gonet.TCPConn
	ep    tcpip.Endpoint
	abort atomic.Bool
}

func (c *standInConn) SetLinger(sec int) error {
	c.abort.Store(sec == 0)
	return nil
}

func (c *standInConn) Close() error {
	if c.abort.Swap(false) {
		c.ep.Abort()
	}
	return c.TCPConn.Close()
}

type countingTUN struct {
	tun.Device
	maxWriteBatch *atomic.Int64
}

func (c countingTUN) Write(bufs [][]byte, offset int) (int, error) {
	n := int64(len(bufs))
	for {
		cur := c.maxWriteBatch.Load()
		if n <= cur || c.maxWriteBatch.CompareAndSwap(cur, n) {
			break
		}
	}
	return c.Device.Write(bufs, offset)
}

type kernelRig struct {
	g             *Gateway
	peer          *testPeer
	stack         *stack.Stack
	gwBind        *memBind
	maxWriteBatch atomic.Int64
}

func newKernelRig(t *testing.T, w *world, rec *flows, limits forward.Limits) *kernelRig {
	t.Helper()
	log := testLogger(t)
	poller, link := &stubPoller{}, newMemLink(t)
	rig := &kernelRig{gwBind: link.bind()}
	g, err := Start(Options{
		Bind: rig.gwBind, Config: testConfig(t.TempDir()), Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: 2 * time.Second, Limits: limits,
		Pressure: func() bool { return false },
		KernelTCP: func(mtu int) (tun.Device, net.Listener, error) {
			dev, ln, err := newStandInKernel(mtu)
			if err != nil {
				return nil, nil, err
			}
			rig.stack = dev.Stack
			return countingTUN{Device: dev, maxWriteBatch: &rig.maxWriteBatch}, ln, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if g.kernel == nil {
		t.Fatal("the kernel does not carry TCP")
	}
	g.Flows.Emit = rec.add
	port, _ := g.Device.ListenPort()
	peer := newTestPeerAt(t, link.bind(), g.Key.Public, port, peerTunnelIP, 3)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })
	rig.g, rig.peer = g, peer
	return rig
}

func newGVisorRig(t *testing.T, w *world, rec *flows, limits forward.Limits) (*Gateway, *testPeer) {
	t.Helper()
	log := testLogger(t)
	poller, link := &stubPoller{}, newMemLink(t)
	g, err := Start(Options{
		Bind: link.bind(), Config: testConfig(t.TempDir()), Poller: poller, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: log, PeerLog: log, FlowLog: log, UDPIdle: 2 * time.Second, Limits: limits,
		Pressure: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.Flows.Emit = rec.add
	port, _ := g.Device.ListenPort()
	peer := newTestPeerAt(t, link.bind(), g.Key.Public, port, peerTunnelIP, 3)
	poller.answer = peer.answer()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.Run(ctx)
	waitUntil(t, "the peer is set", func() bool { return g.Peers.Count() == 1 })
	return g, peer
}

// A download arrives whole, its flow record is right, the end of one side
// reaches the other, and no packets are lost on the lossless link.
func TestKernelCarriesADownload(t *testing.T) {
	const size = 5 << 20
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c) // until the peer's half-close
		buf := make([]byte, size)
		for i := range buf {
			buf[i] = byte(i * 31 >> 3)
		}
		_, _ = c.Write(buf)
	}()
	w := newWorld(t)
	w.targets["tcp 10.231.0.7:9000"] = l.Addr().String()
	rec := &flows{}
	rig := newKernelRig(t, w, rec, forward.Limits{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := rig.peer.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.7:9000"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte("get")); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || len(got) != size {
		t.Fatalf("read %d bytes, %v; want %d", len(got), err, size)
	}
	for i := range got {
		if got[i] != byte(i*31>>3) {
			t.Fatalf("byte %d is wrong", i)
		}
	}
	if retrans := rig.stack.Stats().TCP.Retransmits.Value(); retrans > 5 {
		t.Fatalf("TCP retransmits = %d on a lossless link, want <= 5", retrans)
	}
	r := rec.waitFor(t, "the download", func(r flowlog.Record) bool { return r.DstPort == 9000 })
	if r.Result != flowlog.OK || r.BytesIn != 3 || r.BytesOut != size || r.PeerID != peerID {
		t.Fatalf("the flow record: %+v", r)
	}
}

// At the limit the gateway resets the longest idle flow, in both the kernel
// and gVisor paths.
func TestKernelFlowIsShed(t *testing.T) {
	run := func(t *testing.T, g *Gateway, peer *testPeer, rec *flows) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		idle, err := peer.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.5:7000"))
		if err != nil {
			t.Fatal(err)
		}
		defer idle.Close()
		time.Sleep(300 * time.Millisecond)
		if got, err := peer.tcp(t, "10.231.0.5:7000", "next"); err != nil || got != "tcp-service:next" {
			t.Fatalf("the next flow: %q, %v", got, err)
		}
		_ = idle.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := idle.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), "reset") {
			t.Fatalf("the shed idle flow read: %v, want reset", err)
		}
		rec.waitFor(t, "the shed flow", func(r flowlog.Record) bool { return r.Result == flowlog.Shed })
		g.LogLoad()
	}

	t.Run("kernel", func(t *testing.T) {
		w := newWorld(t)
		rec := &flows{}
		rig := newKernelRig(t, w, rec, forward.Limits{MaxTCP: 1, ShedIdle: 100 * time.Millisecond})
		run(t, rig.g, rig.peer, rec)
	})

	t.Run("gVisor", func(t *testing.T) {
		w := newWorld(t)
		rec := &flows{}
		g, peer := newGVisorRig(t, w, rec, forward.Limits{MaxTCP: 1, ShedIdle: 100 * time.Millisecond})
		run(t, g, peer, rec)
	})
}

// Several packets arriving in one WireGuard receive batch are handed to the
// kernel in a multi-packet Write while UDP in the same batch still reaches gVisor.
func TestKernelHandlesBatchedWrites(t *testing.T) {
	const size = 16 << 10
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i*17 + 3)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	type readResult struct {
		data []byte
		err  error
	}
	srvDone := make(chan readResult, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			srvDone <- readResult{err: err}
			return
		}
		defer c.Close()
		buf := make([]byte, size)
		_, err = io.ReadFull(c, buf)
		srvDone <- readResult{data: buf, err: err}
	}()

	w := newWorld(t)
	w.targets["tcp 10.231.0.8:9001"] = l.Addr().String()
	rec := &flows{}
	rig := newKernelRig(t, w, rec, forward.Limits{})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tcpConn, err := rig.peer.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.8:9001"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(10 * time.Second))

	udpConn, err := rig.peer.net.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.231.0.5:7001"))
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	rig.gwBind.hold()
	defer rig.gwBind.release()

	if _, err := tcpConn.Write(want); err != nil {
		t.Fatal(err)
	}
	if _, err := udpConn.Write([]byte("batch-ping")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "at least 5 packets are queued at the gateway bind", func() bool {
		return rig.gwBind.queued() >= 5
	})
	rig.gwBind.release()

	_ = udpConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	ubuf := make([]byte, 256)
	n, err := udpConn.Read(ubuf)
	if err != nil || string(ubuf[:n]) != "udp-service:batch-ping" {
		t.Fatalf("UDP answer: %q, %v; want %q", string(ubuf[:n]), err, "udp-service:batch-ping")
	}

	select {
	case res := <-srvDone:
		if res.err != nil {
			t.Fatalf("TCP service read: %v", res.err)
		}
		if !bytes.Equal(res.data, want) {
			t.Fatal("TCP payload arrived corrupted")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for TCP service to receive 16 KiB")
	}

	if got := rig.maxWriteBatch.Load(); got < 2 {
		t.Fatalf("max kernel Write batch = %d, want >= 2", got)
	}
}
