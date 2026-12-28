package app

import (
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

// memLink carries WireGuard's packets between the binds of one test and loses
// none. The kernel drops packets of a loopback socket whose reader gets no CPU
// in time, and gVisor, the TCP sender in these tests, takes about 0.1 s to
// repair each: a test that moves much data then measures the machine's load
// (qits-5652).
type memLink struct {
	t *testing.T

	mu    sync.Mutex
	last  uint16
	binds map[uint16]*memBind // the open ones, by port
}

// memLinkMax is far more than the TCP windows of a test let wait in one bind.
// Past it the test fails: a sender that nothing slows would fill the memory.
const memLinkMax = 64 << 20

func newMemLink(t *testing.T) *memLink {
	return &memLink{t: t, last: 40000, binds: map[uint16]*memBind{}}
}

func (l *memLink) bind() conn.Bind {
	return &memBind{link: l, arrived: sync.NewCond(&l.mu)}
}

// memBind is one end, a conn.Bind; the link's mutex guards it.
type memBind struct {
	link    *memLink
	arrived *sync.Cond
	port    uint16 // 0 while it is closed
	queue   []datagram
	bytes   int
}

type datagram struct {
	from   memEndpoint
	packet []byte
}

func (b *memBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	l := b.link
	l.mu.Lock()
	defer l.mu.Unlock()
	if b.port != 0 {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if port == 0 {
		l.last++
		port = l.last
	}
	if l.binds[port] != nil {
		return nil, 0, syscall.EADDRINUSE
	}
	b.port, l.binds[port] = port, b
	return []conn.ReceiveFunc{b.receive}, port, nil
}

// Close wakes the receiver. What nobody has read is gone, as with a socket.
func (b *memBind) Close() error {
	b.link.mu.Lock()
	defer b.link.mu.Unlock()
	delete(b.link.binds, b.port)
	b.port, b.queue, b.bytes = 0, nil, 0
	b.arrived.Broadcast()
	return nil
}

func (b *memBind) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	b.link.mu.Lock()
	defer b.link.mu.Unlock()
	for len(b.queue) == 0 && b.port != 0 {
		b.arrived.Wait()
	}
	if b.port == 0 {
		return 0, net.ErrClosed
	}
	d := b.queue[0]
	b.queue[0] = datagram{} // the load test measures the heap
	b.queue = b.queue[1:]
	b.bytes -= len(d.packet)
	sizes[0], eps[0] = copy(bufs[0], d.packet), d.from
	return 1, nil
}

func (b *memBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	l := b.link
	l.mu.Lock()
	defer l.mu.Unlock()
	if b.port == 0 {
		return net.ErrClosed
	}
	to := l.binds[ep.(memEndpoint).Port()]
	if to == nil {
		return nil // nobody listens there
	}
	from := memEndpoint{netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), b.port)}
	for _, p := range bufs {
		if to.bytes+len(p) > memLinkMax {
			l.t.Errorf("more than %d MiB wait for port %d of the link in memory", memLinkMax>>20, to.port)
			return syscall.ENOBUFS
		}
		to.queue = append(to.queue, datagram{from, append([]byte(nil), p...)})
		to.bytes += len(p)
	}
	to.arrived.Signal()
	return nil
}

func (*memBind) SetMark(uint32) error { return nil }
func (*memBind) BatchSize() int       { return 1 }

func (*memBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return memEndpoint{a}, err
}

type memEndpoint struct{ netip.AddrPort }

func (memEndpoint) ClearSrc()             {}
func (memEndpoint) SrcToString() string   { return "" }
func (memEndpoint) SrcIP() netip.Addr     { return netip.Addr{} }
func (e memEndpoint) DstToString() string { return e.String() }
func (e memEndpoint) DstToBytes() []byte  { b, _ := e.MarshalBinary(); return b }
func (e memEndpoint) DstIP() netip.Addr   { return e.Addr() }
