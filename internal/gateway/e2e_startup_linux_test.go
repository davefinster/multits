package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davefinster/multits/internal/config"
	"tailscale.com/tailcfg"
)

// readiness is an application's health check that answers 503 until it is
// told the application is up.
func readiness(t *testing.T) (url string, up *atomic.Bool) {
	t.Helper()
	up = &atomic.Bool{}
	app := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			rw.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(app.Close)
	return app.URL + "/ping", up
}

// advertisedBy is what the control plane has as the gateway's routes.
func advertisedBy(w *world) []netip.Prefix {
	for _, n := range w.controlA.AllNodes() {
		if n.Hostinfo.Hostname() == "gw" {
			return n.Hostinfo.RoutableIPs().AsSlice()
		}
	}
	return nil
}

// With startup.advertiseAfter the gateway joins and runs, and answers on its
// own address, while the control plane is told of no route: a peer has
// nothing to be sent to it for. Once the application answers, the route is
// published.
func TestE2EAdvertiseAfter(t *testing.T) {
	routed := netip.MustParsePrefix("10.98.0.0/24")
	url, up := readiness(t)
	w := newWorld(t, func(f *config.File) {
		f.Tailnets["a"].Routes = []string{routed.String()}
		f.Startup.AdvertiseAfter = url
		f.Startup.AdvertiseDelay = "1s"
	})
	node, _ := w.g.Node("a")

	// newWorld returned with the node running. It stays held for as long as
	// the application answers 503.
	for range 6 {
		if got := advertisedBy(w); len(got) > 0 {
			t.Fatalf("advertised %v before the application answered", got)
		}
		if !node.Held() {
			t.Fatal("released before the application answered")
		}
		time.Sleep(500 * time.Millisecond)
	}
	held := false
	for _, ts := range w.g.Status().Tailnets {
		held = held || (ts.Name == "a" && ts.Held)
	}
	if !held {
		t.Error("/status does not say tailnet a is held")
	}

	// Held is not unreachable: the node is on the tailnet and its own
	// address answers.
	lc, err := w.clientA.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "ping while held", func() error {
		res, err := lc.Ping(w.ctx, w.gwA[0], tailcfg.PingICMP)
		if err != nil {
			return err
		}
		if res.Err != "" {
			return errors.New(res.Err)
		}
		return nil
	})

	up.Store(true)
	released := time.Now()
	eventually(t, "advertised once the application answers", func() error {
		if got := advertisedBy(w); !slices.Contains(got, routed) {
			return fmt.Errorf("advertised %v", got)
		}
		if node.Held() {
			return errors.New("still held")
		}
		return nil
	})
	t.Logf("the route was with the control plane %v after the application answered (1s of it the delay)", time.Since(released).Round(100*time.Millisecond))
}

// A gateway that withdrew while it was still holding publishes nothing when
// the application answers after all: the pod is on its way out.
func TestE2EAdvertiseAfterWithdrawn(t *testing.T) {
	routed := netip.MustParsePrefix("10.98.0.0/24")
	url, up := readiness(t)
	w := newWorld(t, func(f *config.File) {
		f.Tailnets["a"].Routes = []string{routed.String()}
		f.Startup.AdvertiseAfter = url
	})

	w.g.Withdraw(w.ctx)
	up.Store(true)
	node, _ := w.g.Node("a")
	eventually(t, "the gate ran", func() error {
		if node.Held() {
			return errors.New("still held")
		}
		return nil
	})
	for range 6 {
		if got := advertisedBy(w); len(got) > 0 {
			t.Fatalf("advertised %v after withdrawing", got)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
