package gateway

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davefinster/multits/internal/config"
	"github.com/davefinster/tstest/control"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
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

// published is what the control plane has from a device: the routes it
// advertises and the Services it says it hosts.
func published(w *world, node key.NodePublic) (routes []netip.Prefix, services []tailcfg.ServiceName) {
	_ = w.control.WaitFor(w.ctx, func(sn *control.Snapshot) bool {
		if n := sn.Node(node); n != nil {
			routes, services = slices.Clone(n.AdvertisedRoutes), slices.Clone(n.AdvertisedServices)
		}
		return true
	})
	return routes, services
}

// With startup.advertiseAfter the gateway joins and runs, and answers on its
// own address, while the control plane is told of no route and no Service: a
// peer has nothing to be sent to it for. Once the application answers, both
// are published, and the Service's address reaches the application.
func TestE2EAdvertiseAfter(t *testing.T) {
	const service = "svc:web"
	routed := netip.MustParsePrefix("10.98.0.0/24")
	vip4, vip6 := netip.MustParseAddr("100.64.0.50"), netip.MustParseAddr("fd7a:115c:a1e0:ab12:4843:cd96:6240:50")
	url, up := readiness(t)

	w := newTailnets(t)
	if _, err := w.tailnetA.Tailnet().CreateService(control.Service{Name: service, Ports: []string{"tcp:8080"}, Addrs: []netip.Addr{vip4, vip6}}); err != nil {
		t.Fatal(err)
	}
	w.tailnetA.Tailnet().MustSetPolicy(`{
		"tagOwners": {"tag:gateway": []},
		"autoApprovers": {"services": {"svc:web": ["tag:gateway"]}},
		"grants": [
			{"src": ["*"], "dst": ["*"], "ip": ["*"]},
			{"src": ["*"], "dst": ["svc:web"], "ip": ["tcp:8080"]},
		],
		"nodeAttrs": [{"target": ["*"], "attr": ["magicdns-aaaa"]}],
	}`)
	w.start(t, func(f *config.File) {
		a := f.Tailnets["a"]
		a.Routes = []string{routed.String()}
		a.Services = []string{service}
		a.AdvertiseTags = []string{gatewayTag}
		f.Startup.AdvertiseAfter = url
		f.Startup.AdvertiseDelay = "1s"
	})
	node, _ := w.g.Node("a")
	gw := device(w.ctx, t, w.tailnetA, "gw")

	// start returned with the node running. It stays held for as long as
	// the application answers 503.
	for range 6 {
		if routes, services := published(w, gw.NodeKey); len(routes) > 0 || len(services) > 0 {
			t.Fatalf("published routes %v and Services %v before the application answered", routes, services)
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
	lc := w.clientA.LocalClient()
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

	app := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprint(rw, "the application")
	})}
	ln, err := net.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Serve(ln) }()
	t.Cleanup(func() { _ = app.Close() })

	up.Store(true)
	released := time.Now()
	eventually(t, "published once the application answers", func() error {
		routes, services := published(w, gw.NodeKey)
		if !slices.Contains(routes, routed) || !slices.Contains(services, tailcfg.ServiceName(service)) {
			return fmt.Errorf("published routes %v and Services %v", routes, services)
		}
		if node.Held() {
			return errors.New("still held")
		}
		return nil
	})
	t.Logf("the route and the Service were with the control plane %v after the application answered (1s of it the delay)", time.Since(released).Round(100*time.Millisecond))

	// And what was held works once it is released: the Service's address
	// reaches the application.
	eventually(t, "the Service", func() error {
		body, _, err := get(w.clientA, "http://"+netip.AddrPortFrom(vip4, 8080).String()+"/")
		if err != nil {
			return err
		}
		if body != "the application" {
			return fmt.Errorf("got %q", body)
		}
		return nil
	})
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
	gw := device(w.ctx, t, w.tailnetA, "gw")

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
		if routes, _ := published(w, gw.NodeKey); len(routes) > 0 {
			t.Fatalf("advertised %v after withdrawing", routes)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
