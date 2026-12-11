package pilot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

func TestSmartDNSDoH3(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 3 || r.URL.Path != "/dns-query" {
			http.Error(w, "wrong transport", 400)
			return
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		reply, err := relayTestReply(data)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply)
	})
	issuer := httptest.NewTLSServer(handler)
	defer issuer.Close()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	server := &http3.Server{Handler: handler, TLSConfig: &tls.Config{Certificates: issuer.TLS.Certificates}}
	defer server.Close()
	go func() { _ = server.Serve(conn) }()
	roots := x509.NewCertPool()
	roots.AddCert(issuer.Certificate())
	endpoint := smartDNSServer{ID: "test", Protocol: "doh3", relayUpstream: relayTestUpstream(conn.LocalAddr().String())}
	peer := newSmartDNSPeer(endpoint, &tls.Config{RootCAs: roots})
	defer peer.client.close()
	query, packet, err := smartDNSQuestion("example.com")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := peer.query(t.Context(), packet, query.Header, query.Questions[0])
	if err != nil || len(smartDNSAddresses(reply)) != 1 {
		t.Fatalf("DoH3: %v", err)
	}
	wrong := endpoint
	wrong.Host = "wrong.example.org"
	rejected := newSmartDNSPeer(wrong, &tls.Config{RootCAs: roots})
	defer rejected.client.close()
	if _, err := rejected.query(t.Context(), packet, query.Header, query.Questions[0]); err == nil {
		t.Fatal("accepted wrong TLS identity")
	}
}

func smartTestConfig() smartDNSConfig {
	return smartDNSConfig{
		Servers: []smartDNSServer{
			{ID: "main", Protocol: "doh", relayUpstream: relayUpstream{IP: "1.1.1.1", Host: "dns.example.com"}},
			{ID: "reserve", Protocol: "dot", relayUpstream: relayUpstream{IP: "9.9.9.9", Host: "other.example.com"}},
		},
		smartDNSRoute: smartDNSRoute{Primary: "main", Reserve: "reserve"},
		Rules: []smartDNSRule{
			{Pattern: "*.example.com", Addresses: []string{"192.0.2.6"}},
			{Pattern: "*.child.example.com", Addresses: []string{"192.0.2.7"}},
			{Pattern: "direct.child.example.com", Addresses: []string{"192.0.2.8", "2001:db8::8"}},
			{Pattern: "except.child.example.com", Exclude: true},
		},
	}
}

func TestSmartDNSSelectiveRoutingAndReserve(t *testing.T) {
	config := smartTestConfig()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	d := newSmartDNSRuntime(config, nil)
	defer d.close()
	failures, successes := 0, 0
	main, reserve := d.peers["main"], d.peers["reserve"]
	main.run = func(context.Context, []byte) ([]byte, error) { failures++; return nil, errors.New("upstream down") }
	reserve.run = func(_ context.Context, b []byte) ([]byte, error) { successes++; return relayTestReply(b) }
	d.peers["main"], d.peers["reserve"] = main, reserve
	for _, tc := range []struct{ host, ip string }{
		{"foo.example.com", "192.0.2.6"},
		{"inside.child.example.com", "192.0.2.7"},
		{"direct.child.example.com", "192.0.2.8"},
		{"except.child.example.com", "192.0.2.1"},
		{"except.child.example.com", "192.0.2.1"},
	} {
		query, packet, err := smartDNSQuestion(tc.host)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := d.exchange(t.Context(), packet)
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(reply); err != nil || m.ID != query.ID || smartDNSAddresses(reply)[0].String() != tc.ip {
			t.Fatalf("%s: wrong answer", tc.host)
		}
	}
	if failures != 1 || successes != 1 {
		t.Fatalf("fallback or cache not used: %d / %d", failures, successes)
	}
	if status := d.status(); status.CacheHits != 1 || status.Routes[""].Active != "reserve" || status.Routes[""].Reason != "reserve" {
		t.Fatalf("incorrect status: %+v", status)
	}
	_, packet, _ := smartDNSQuestion("held.example.net")
	d.config.AI = "chatgpt"
	if _, err := d.exchange(t.Context(), packet); err == nil {
		t.Fatal("AI switched to a reserve without validating service")
	}
}

func TestSmartDNSCacheTTL(t *testing.T) {
	config := smartTestConfig()
	d := newSmartDNSRuntime(config, nil)
	defer d.close()
	_, packet, _ := smartDNSQuestion("example.net")
	raw, err := relayTestReply(packet)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	key := smartCacheKey(packet, "main")
	if key == "" {
		t.Fatal("plain A query is not cacheable")
	}
	d.storeLocked(key, raw, now)
	var reply dnsmessage.Message
	if err := reply.Unpack(d.cachedLocked(key, 99, now.Add(8*time.Second))); err != nil || reply.ID != 99 || reply.Answers[0].Header.TTL != 52 {
		t.Fatalf("TTL or ID not preserved: %+v", reply)
	}
	if d.cachedLocked(key, 99, now.Add(time.Minute)) != nil {
		t.Fatal("served expired entry")
	}
}
func TestSmartDNSSourcesAndServiceEvidence(t *testing.T) {
	draft, err := smartDraft("catalog", `{"schema":2,"providers":[{"name":"Sample","endpoints":[{"url":"h3://dns.example.com/dns-query","status":"confirmed"},{"url":"tls://retired.example.com","status":"retired"}]}]}`)
	if err != nil || len(draft.Servers) != 1 || draft.Servers[0].Server.Protocol != "doh3" {
		t.Fatalf("catalog: %+v %v", draft, err)
	}
	hosts, err := smartDraft("hosts", "127.0.0.1 localhost\n192.0.2.4 example.com\n2001:db8::4 example.com\n")
	if err != nil || len(hosts.Rules) != 1 || len(hosts.Rules[0].Addresses) != 2 {
		t.Fatalf("HOSTS: %+v %v", hosts, err)
	}
	if smartServiceBody([]byte("Generic HTTP 200"), "ChatGPT") || smartServiceBody([]byte("ChatGPT is not available in your country"), "ChatGPT") ||
		smartServiceBody([]byte("Claude – Just a moment"), "Claude") || !smartServiceBody([]byte("<title>ChatGPT</title>"), "ChatGPT") {
		t.Fatal("service confirmation accepted an invalid response")
	}
}

func TestSmartDNSRejectsUnintendedPlainFallbackAndKeepsSettings(t *testing.T) {
	config := smartTestConfig()
	config.Servers[1] = smartDNSServer{ID: "reserve", Protocol: "system", relayUpstream: relayUpstream{IP: "192.168.10.1"}}
	if config.validate() == nil {
		t.Fatal("accepted unencrypted fallback")
	}
	m, _, _, _ := activeFixture(t)
	old := dnsRelayConfig{QUIC: relayUpstream{IP: "9.9.9.9", Host: "dns.quad9.net", Port: 853}}
	if err := m.configureDNSRelay(old); err != nil {
		t.Fatal(err)
	}
	smart := dnsRelayConfig{Smart: func() *smartDNSConfig { c := smartTestConfig(); return &c }()}
	if err := m.configureDNSRelay(smart); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(m.dnsRelayBackupPath())
	if err != nil {
		t.Fatal(err)
	}
	legacyOnDisk, err := os.ReadFile(m.dnsRelayPath())
	if err != nil || string(legacyOnDisk) != string(backup) {
		t.Fatal("old release can no longer read the prior relay configuration")
	}
	if !strings.Contains(string(backup), "dns.quad9.net") {
		t.Fatal("legacy configuration backup missing")
	}
	m.RestoreDNSRelay()
	if m.dnsRelayStatus().Config.Smart == nil || m.dnsRelayStatus().Running {
		t.Fatal("saved disabled configuration did not survive reload")
	}
	if err := m.configureDNSRelay(dnsRelayConfig{Smart: &config}); err == nil {
		t.Fatal("invalid configuration applied")
	}
	if m.dnsRelayStatus().Config.Smart == nil {
		t.Fatal("last safe configuration was lost")
	}
	if _, err := m.importSmartDNS(t.Context(), smartDNSImport{Kind: "hosts", Text: "192.0.2.4 example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.importSmartDNS(t.Context(), smartDNSImport{Kind: "hosts", Text: "not-an-ip example.com"}); err == nil {
		t.Fatal("invalid subscription applied")
	}
	export, _ := json.Marshal(m.smartDNSDiagnostics())
	if strings.Contains(string(export), "dns.example.com") || strings.Contains(string(export), "192.168.") {
		t.Fatal("diagnostics exposed upstream addresses")
	}
}

func TestSmartDNSAIRetainsLastValidatedRoute(t *testing.T) {
	config := smartTestConfig()
	config.AI = "chatgpt"
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	d := newSmartDNSRuntime(config, nil)
	defer d.close()
	now := time.Now()
	only := func(id string) func(context.Context, smartDNSPeer, smartServiceProfile) bool {
		return func(_ context.Context, p smartDNSPeer, _ smartServiceProfile) bool { return p.server.ID == id }
	}
	d.selectAIRoute(t.Context(), now, only("reserve"))
	if d.chosen[""] != "reserve" {
		t.Fatal("verified replacement was not selected")
	}
	d.selectAIRoute(t.Context(), now.Add(6*time.Minute), only(""))
	if d.chosen[""] != "reserve" || d.status().Routes[""].Reason != "no_validated_replacement" {
		t.Fatal("lost the last verified route")
	}
	count := 0
	d.selectAIRoute(t.Context(), now.Add(12*time.Minute), func(context.Context, smartDNSPeer, smartServiceProfile) bool { count++; return true })
	if d.chosen[""] != "reserve" || count != 1 {
		t.Fatal("working route should not rotate due to latency jitter")
	}
}

func TestSmartDNSImportsUnpinnedDoHStamp(t *testing.T) {
	draft, err := smartDraft("catalog", "sdns://AgAAAAAAAAAAAAAQcm91dGVyLmNvbXNzLm9uZQovZG5zLXF1ZXJ5")
	if err != nil || len(draft.Servers) != 1 || draft.Servers[0].Server.Protocol != "doh" || draft.Servers[0].Server.Host != "router.comss.one" {
		t.Fatalf("unrecognized stamp: %+v %v", draft, err)
	}
}

func TestSmartDNSPlainFallbackIsExplicit(t *testing.T) {
	config := smartTestConfig()
	config.Servers[1] = smartDNSServer{ID: "reserve", Protocol: "system", relayUpstream: relayUpstream{IP: "192.168.10.1"}}
	config.AllowPlainFallback = true
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	config.AI = "chatgpt"
	if config.validate() == nil {
		t.Fatal("AI accepted plain fallback")
	}
}

func TestSmartDNSBootRestoresPreviousConfiguration(t *testing.T) {
	m, _, _, _ := activeFixture(t)
	c := smartTestConfig()
	if err := m.configureDNSRelay(dnsRelayConfig{Smart: &c}); err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(m.smartDNSPath())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.dnsRelayBackupPath(), previous, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.smartDNSPath(), []byte("broken json"), 0600); err != nil {
		t.Fatal(err)
	}
	m.RestoreDNSRelay()
	state := m.dnsRelayStatus()
	if state.Config.Smart == nil || state.Config.Smart.Primary != "main" || !strings.Contains(state.Error, "Восстановлена") {
		t.Fatalf("backup not restored: %+v", state)
	}
}
