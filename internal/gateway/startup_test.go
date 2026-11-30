package gateway

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davefinster/multits/internal/config"
	"github.com/davefinster/multits/internal/tailnet"
)

// heldGateway is a gateway with one held node that never joins, which is all
// the hold needs: whether the node has been told to publish.
func heldGateway(url string, delay time.Duration) (*Gateway, *tailnet.Node) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	node := tailnet.New(tailnet.Config{Name: "a", ID: 1, Hold: true, Routes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}}, nil, nil, nil, log)
	g := &Gateway{
		cfg:   &config.Config{Startup: config.Startup{AdvertiseAfter: url, AdvertiseDelay: delay}},
		nodes: map[string]*tailnet.Node{"a": node},
		log:   log,
	}
	return g, node
}

// The nodes stay held while the application refuses connections and while it
// answers anything but 2xx, and are released once it answers 2xx and the
// delay has passed.
func TestAdvertiseWhenReady(t *testing.T) {
	// An address with nothing on it yet, as before the application starts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	const delay = 300 * time.Millisecond
	g, node := heldGateway("http://"+addr+"/ping", delay)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.advertiseWhenReady(ctx); close(done) }()

	stillHeld := func(why string) {
		t.Helper()
		time.Sleep(3 * readyInterval)
		if !node.Held() {
			t.Fatalf("released while %s", why)
		}
	}
	stillHeld("nothing listens there")

	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	app := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(int(status.Load()))
	})}
	go func() { _ = app.Serve(ln) }()
	defer app.Close()
	stillHeld("the application answers 503")

	status.Store(http.StatusMovedPermanently)
	stillHeld("the application answers a redirect")

	status.Store(http.StatusOK)
	answered := time.Now()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("never released after the application answered 200")
	}
	if node.Held() {
		t.Error("the gate finished and the node is still held")
	}
	if waited := time.Since(answered); waited < delay {
		t.Errorf("released %v after the answer, before the %v delay", waited, delay)
	}
}

// A gateway that shuts down while it waits releases nothing.
func TestAdvertiseWhenReadyStopsWithTheGateway(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	g, node := heldGateway("http://"+addr+"/ping", 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.advertiseWhenReady(ctx); close(done) }()
	time.Sleep(readyInterval)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the gateway's context ended")
	}
	if !node.Held() {
		t.Error("released by a gateway that was shutting down")
	}
}
