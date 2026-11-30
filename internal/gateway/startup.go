package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// How the gateway asks the application whether it is ready, and how it
// retries a node that could not be told to publish.
const (
	readyInterval  = 500 * time.Millisecond
	readyTimeout   = 2 * time.Second
	advertiseRetry = 2 * time.Second
	advertiseLimit = 10 * time.Second
)

// advertiseWhenReady ends the hold startup.advertiseAfter puts on every
// node: it asks the application's URL until a GET answers 2xx, waits
// startup.advertiseDelay, and has the nodes publish their routes and
// Services. Until then the gateway is joined and carries the application's
// own traffic, and no peer is sent to it for what it will publish.
//
// It asks from where the application is, beside it, and only for the first
// answer: an application that stops answering later is not withdrawn. ctx
// ends when the gateway shuts down, and a gateway that withdrew meanwhile
// (POST /withdraw, a preStop hook) publishes nothing after.
func (g *Gateway) advertiseWhenReady(ctx context.Context) {
	st := g.cfg.Startup
	g.log.Info("Holding routes and Services until the application answers", "url", st.AdvertiseAfter, "delay", st.AdvertiseDelay)

	// Its own transport: no proxy from the environment, and no connection
	// kept to an application that is about to be asked nothing more.
	client := &http.Client{
		Timeout:   readyTimeout,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		// A redirect is an answer, and not the one asked for.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	start := time.Now()
	var last string
	for {
		err := ready(ctx, client, st.AdvertiseAfter)
		if err == nil {
			break
		}
		// Once for each different answer, not twice a second.
		if msg := err.Error(); msg != last {
			g.log.Info("The application is not ready", "err", msg)
			last = msg
		}
		if !wait(ctx, readyInterval) {
			return
		}
	}
	g.log.Info("The application answered", "after", time.Since(start).Round(time.Millisecond))
	if !wait(ctx, st.AdvertiseDelay) {
		return
	}

	for !g.advertise(ctx) {
		if !wait(ctx, advertiseRetry) {
			return
		}
	}
}

// ready asks the application once.
func ready(ctx context.Context, client *http.Client, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return nil
}

// advertise has every node publish, reporting whether all of them could be
// told to.
func (g *Gateway) advertise(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, advertiseLimit)
	defer cancel()
	var (
		wg sync.WaitGroup
		mu sync.Mutex
		ok = true
	)
	for name, node := range g.nodes {
		wg.Go(func() {
			if err := node.Advertise(ctx); err != nil {
				g.log.Warn("Cannot publish the routes and Services yet, retrying", "tailnet", name, "err", err)
				mu.Lock()
				ok = false
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok {
		g.log.Info("Released the hold on the routes and Services")
	}
	return ok
}

// wait sleeps for d, reporting false if ctx ended first.
func wait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
