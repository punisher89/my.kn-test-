package pilot

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
)

func relayTestUpstream(address string) relayUpstream {
	ip, port, _ := net.SplitHostPort(address)
	p, _ := strconv.Atoi(port)
	return relayUpstream{IP: ip, Host: "example.com", Port: p, Path: "/dns-query"}
}

func relayTestReply(packet []byte) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(packet); err != nil {
		return nil, err
	}
	query.Response = true
	query.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
	return query.Pack()
}

func TestDNSRelayFallsBackThroughHTTPSAndTLS(t *testing.T) {
	https := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(400)
			return
		}
		packet, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		answer, err := relayTestReply(packet)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(answer)
	}))
	defer https.Close()
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	tlsClient := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	dot, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: https.TLS.Certificates, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dot.Close()
	go func() {
		conn, err := dot.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		data, err := readDNSFrame(conn)
		if err != nil {
			return
		}
		answer, err := relayTestReply(data)
		if err == nil {
			_ = writeDNSFrame(conn, answer)
		}
	}()
	upstreamTLS := &tls.Config{Certificates: https.TLS.Certificates, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13}
	quicServer, err := quic.ListenAddr("127.0.0.1:0", upstreamTLS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer quicServer.Close()
	serverCtx, cancelServer := context.WithCancel(t.Context())
	defer cancelServer()
	done := make(chan error, 1)
	go func() {
		conn, err := quicServer.Accept(serverCtx)
		if err != nil {
			done <- err
			return
		}
		stream, err := conn.AcceptStream(serverCtx)
		if err != nil {
			done <- err
			return
		}
		data, err := readDNSFrame(stream)
		if err != nil {
			done <- err
			return
		}
		var tail [1]byte
		if n, err := stream.Read(tail[:]); n != 0 || err != io.EOF {
			done <- io.ErrUnexpectedEOF
			return
		}
		if binary.BigEndian.Uint16(data) != 0 {
			done <- io.ErrNoProgress
			return
		}
		answer, err := relayTestReply(data)
		if err != nil {
			done <- err
			return
		}
		if err := writeDNSFrame(stream, answer); err != nil {
			done <- err
			return
		}
		done <- stream.Close()
	}()
	udp := relayTestUpstream(quicServer.Addr().String())
	s := dnsRelayService{}
	err = s.startLocked(dnsRelayConfig{QUIC: udp, HTTPS: relayTestUpstream(https.Listener.Addr().String()), TLS: relayTestUpstream(dot.Addr().String())}, "127.0.0.1:0", tlsClient)
	if err != nil {
		t.Fatal(err)
	}
	defer s.stopLocked()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	endpoint := s.tcp.Addr().String()
	if err := queryRouterDNS(ctx, endpoint); err != nil {
		t.Fatalf("DoQ route: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	s.client.mu.Lock()
	if s.client.active != "DoQ" {
		t.Error("expected active DoQ")
	}
	_ = s.client.connection.CloseWithError(0, "test interruption")
	s.client.mu.Unlock()
	_ = quicServer.Close()
	if err := queryRouterDNS(ctx, endpoint); err != nil {
		t.Fatalf("DoH fallback: %v", err)
	}
	s.client.mu.Lock()
	if s.client.active != "DoH" {
		t.Errorf("expected DoH fallback, got %q", s.client.active)
	}
	s.client.mu.Unlock()
	https.Close()
	if err := queryRouterDNS(ctx, endpoint); err != nil {
		t.Fatalf("DoT fallback: %v", err)
	}
	s.client.mu.Lock()
	defer s.client.mu.Unlock()
	if s.client.active != "DoT" {
		t.Errorf("expected DoT fallback, got %q", s.client.active)
	}
}
