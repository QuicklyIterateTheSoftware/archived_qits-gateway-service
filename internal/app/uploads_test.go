package app

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-gateway-service/internal/flowlog"
	"qits.wohlben.eu/qits-gateway-service/internal/forward"
	"qits.wohlben.eu/qits-gateway-service/internal/lines"
	"qits.wohlben.eu/qits-gateway-service/internal/peers"
)

// sink takes whatever comes, and counts it, and the connections that have sent more than lines.First.
func sink(t *testing.T, got, past *atomic.Int64) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(&counter{got: got, past: past}, c)
			}()
		}
	}()
	return l.Addr().String()
}

type counter struct {
	got, past *atomic.Int64
	sent      int64
}

func (c *counter) Write(p []byte) (int, error) {
	n := int64(len(p))
	c.got.Add(n)
	if c.sent += n; c.sent > lines.First && c.sent-n <= lines.First {
		c.past.Add(1)
	}
	return len(p), nil
}

type changingPoller chan peers.Answer

func (p changingPoller) Poll(ctx context.Context, _ string, _ time.Duration) (peers.Answer, error) {
	select {
	case a := <-p:
		return a, nil
	case <-ctx.Done():
		return peers.Answer{}, ctx.Err()
	}
}

// lockedLog is a log that a test reads.
type lockedLog struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// Two nodes behind one address push through the whole gateway. An operator's limit reaches them while they push, both together keep to
// it, a call beside them stays quick, and it goes as it came (nodes-47).
func TestNodesBehindOneAddressShareTheUploadLimit(t *testing.T) {
	const mbit = 40 // 5 MB/s
	var got, past atomic.Int64
	w := newWorld(t)
	w.targets["tcp 10.231.0.8:443"] = sink(t, &got, &past)
	answers, log, link := make(changingPoller), &lockedLog{}, newMemLink(t)
	cfg := testConfig(t.TempDir())
	g, err := Start(Options{
		Bind: link.bind(), Config: cfg, Poller: answers, Lookup: w.lookup, Dial: w.dial, Named: coldBoot,
		Log: slog.New(slog.NewTextHandler(log, nil)), PeerLog: testLogger(t), FlowLog: testLogger(t), Limits: forward.Limits{},
		Pressure: func() bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.Flows.Emit = func(flowlog.Record) {}
	g.Uploads.Public = func(netip.Addr) bool { return true } // both come from 127.0.0.1
	port, _ := g.Device.ListenPort()
	one, two := newTestPeerAt(t, link.bind(), g.Key.Public, port, "100.96.0.10", 3), newTestPeerAt(t, link.bind(), g.Key.Public, port, "100.96.0.11", 9)
	answer := func(revision string, limit *peers.UploadLimit) peers.Answer {
		return peers.Answer{Revision: revision, UploadLimit: limit, Peers: []peers.Peer{
			{PeerID: "1", Kind: "NODE", Name: "node-a", PublicKey: one.public, TunnelIP: "100.96.0.10"},
			{PeerID: "2", Kind: "NODE", Name: "node-b", PublicKey: two.public, TunnelIP: "100.96.0.11"},
		}}
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.Run(ctx)
	answers <- answer("r1", nil)
	waitUntil(t, "the peers are set", func() bool { return g.Peers.Count() == 2 })
	for _, p := range []*testPeer{one, two} {
		if _, err := p.tcp(t, "10.231.0.5:7000", "warm"); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.Peers.Sync(); err != nil { // the handshakes
		t.Fatal(err)
	}

	var pushers sync.WaitGroup
	t.Cleanup(pushers.Wait)
	t.Cleanup(cancel)
	together := make(chan struct{})
	for _, p := range []*testPeer{one, two} {
		for range 3 {
			c, err := p.net.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.231.0.8:443"))
			if err != nil {
				t.Fatal(err)
			}
			context.AfterFunc(ctx, func() { c.Close() })
			// Each gets its first bytes through alone, before all push: together some are much slower, and one that would begin
			// only under the limit is no part of what is measured below.
			before := past.Load()
			pushers.Go(func() {
				if _, err := c.Write(make([]byte, lines.First+1)); err != nil {
					return
				}
				select {
				case <-together:
				case <-ctx.Done():
				}
				for buf := make([]byte, 64<<10); ; {
					if _, err := c.Write(buf); err != nil {
						return
					}
				}
			})
			waitUntil(t, "the first bytes are through", func() bool { return past.Load() > before })
		}
	}
	close(together)
	rate := func(d time.Duration) float64 {
		before := got.Load()
		time.Sleep(d)
		return float64(got.Load()-before) * 8 / 1e6 / d.Seconds()
	}
	waitUntil(t, "all push", func() bool { return got.Load() > 12<<20 })
	free := rate(time.Second)
	if free < 2*mbit {
		t.Fatalf("without a limit only %.0f Mbit/s: this test says nothing", free)
	}
	answers <- answer("r2", &peers.UploadLimit{Mbit: mbit})
	waitUntil(t, "the limit is there", func() bool { return strings.Contains(log.String(), "the upload limit is set") })
	time.Sleep(200 * time.Millisecond)
	limited := rate(3 * time.Second)
	t.Logf("%.0f Mbit/s without a limit, %.1f with one of %d", free, limited, mbit)
	if limited > mbit*1.05 || limited < mbit*0.8 {
		t.Errorf("both together sent %.1f Mbit/s, the limit is %d", limited, mbit)
	}
	for range 5 {
		began := time.Now()
		if _, err := two.tcp(t, "10.231.0.5:7000", "small"); err != nil || time.Since(began) > 500*time.Millisecond {
			t.Errorf("a call beside them: %v, %v", time.Since(began), err)
		}
	}
	waitUntil(t, "the log names both", func() bool {
		return strings.Contains(log.String(), `msg="upload limit" line=127.0.0.1`) && strings.Contains(log.String(), "node-b")
	})
	answers <- answer("r3", nil)
	waitUntil(t, "the limit is gone", func() bool { return strings.Contains(log.String(), "there is no upload limit") })
	if again := rate(time.Second); again < 2*mbit {
		t.Errorf("without the limit again only %.0f Mbit/s", again)
	}
}
