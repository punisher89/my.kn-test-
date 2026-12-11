package pilot

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"time"
)

// Public control pages provide a narrow regional-access signal. An
// authenticated application session remains a separate check.
type smartServiceProfile struct {
	Host   string
	Path   string
	Marker string
}

var smartServiceProfiles = map[string]smartServiceProfile{
	"chatgpt": {"chatgpt.com", "/", "<title>ChatGPT"},
	"claude":  {"claude.ai", "/", "<title>Claude"},
	"gemini":  {"gemini.google.com", "/", "<title>Gemini"},
	"grok":    {"grok.com", "/", "<title>Grok"},
	"youtube": {"www.youtube.com", "/", "ytInitialData"},
	"discord": {"discord.com", "/", "<title>Discord"},
}

var smartBlockMarkers = [][]byte{
	[]byte("not available in your country"),
	[]byte("unsupported country"),
	[]byte("not available in your region"),
	[]byte("verify you are human"),
	[]byte("just a moment"),
	[]byte("cf-chl-"),
	[]byte("captcha"),
}

func smartServiceCheck(ctx context.Context, p smartDNSPeer, profile smartServiceProfile) bool {
	query, packet, err := smartDNSQuestion(profile.Host)
	if err != nil {
		return false
	}
	reply, err := p.query(ctx, packet, query.Header, query.Questions[0])
	if err != nil {
		return false
	}
	addresses := smartDNSAddresses(reply)
	if len(addresses) == 0 {
		return false
	}
	// Connect only to a public IP actually returned by the candidate DNS.
	// Use the original hostname for both SNI and certificate verification.
	target := net.JoinHostPort(addresses[0].String(), "443")
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: profile.Host},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, target)
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+profile.Host+profile.Path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "text/html")
	response, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("cf-mitigated") != "" {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 128<<10))
	return err == nil && smartServiceBody(raw, profile.Marker)
}
func smartServiceBody(raw []byte, marker string) bool {
	normalized := bytes.ToLower(raw)
	for _, blocked := range smartBlockMarkers {
		if bytes.Contains(normalized, blocked) {
			return false
		}
	}
	return bytes.Contains(normalized, bytes.ToLower([]byte(marker)))
}

func (d *smartDNSRuntime) aiTick(parent context.Context, now time.Time) {
	d.selectAIRoute(parent, now, smartServiceCheck)
}

func (d *smartDNSRuntime) selectAIRoute(parent context.Context, now time.Time, check func(context.Context, smartDNSPeer, smartServiceProfile) bool) {
	key, route := d.nextAIRoute(now)
	profile := smartServiceProfiles[route.AI]
	if profile.Host == "" {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	d.mu.Lock()
	current := d.chosen[key]
	d.mu.Unlock()
	candidates := [2]string{route.Primary, route.Reserve}
	if current == route.Reserve && current != "" {
		candidates = [2]string{current, route.Primary}
	}
	var winner string
	var best time.Duration
	for _, id := range candidates {
		if id == "" {
			continue
		}
		start := time.Now()
		attempt, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
		ok := check(attempt, d.peers[id], profile)
		cancel()
		latency := time.Since(start)
		if ok && (winner == "" || latency < best) {
			winner, best = id, latency
		}
		if ok && id == current {
			break
		}
	}

	if parent.Err() != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if winner != "" {
		d.chosen[key] = winner
		delete(d.unavailable, winner)
		d.routes[key] = smartRouteStatus{winner, best.Milliseconds(), "validated_https"}
	} else {
		last := d.routes[key]
		last.Reason = "no_validated_replacement"
		d.routes[key] = last
	}
}

func (d *smartDNSRuntime) nextAIRoute(now time.Time) (string, smartDNSRoute) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var key string
	var next smartDNSRoute
	oldest := now.Add(-5 * time.Minute)
	consider := func(k string, r smartDNSRoute) {
		at := d.checked[k]
		if r.AI != "" && at.Before(oldest) {
			key, next, oldest = k, r, at
		}
	}
	for route, key := range d.aiKeys {
		consider(key, route)
	}

	if next.AI != "" {
		d.checked[key] = now
	}
	return key, next
}

func (m *Manager) watchSmartDNS(ctx context.Context) {
	if m.backend.Kind() != "router" {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if m.updateRequested.Load() || !m.backgroundAllowed(m.Config()) {
				continue
			}
			m.dnsRelay.mutex.Lock()
			var runtime *smartDNSRuntime
			if m.dnsRelay.client != nil {
				runtime = m.dnsRelay.client.smart
			}
			m.dnsRelay.mutex.Unlock()
			if runtime != nil {
				runtime.aiTick(ctx, now)
			}
			m.refreshSmartDNSSources(ctx, now)
		}
	}
}
