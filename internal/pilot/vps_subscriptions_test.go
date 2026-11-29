package pilot

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestVPSSubscriptionsThroughPinnedSSH(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var listener net.Listener
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() {
			listener, _ = net.Listen("tcp4", net.JoinHostPort(prefix.Addr().String(), "0"))
			if listener != nil {
				break
			}
		}
	}
	if listener == nil {
		t.Skip("non-loopback IPv4 required for the VPS fixture")
	}
	defer listener.Close()

	const session = "session.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/admin/session" && r.Header.Get("Authorization") != "Bearer "+session {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/admin/session":
			var login map[string]string
			if json.NewDecoder(r.Body).Decode(&login) != nil || login["password"] != "portal-password" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"token": session})
		case "GET /api/admin/access":
			io.WriteString(w, `{"role":"admin","server":"VPS test"}`)
		case "GET /api/subscriptions":
			io.WriteString(w, "[]")
		case "POST /api/subscriptions":
			io.WriteString(w, `{"key":"issued-test-key"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer portal.Close()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	var passwordAttempts atomic.Int32
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		passwordAttempts.Add(1)
		if string(password) != "ssh-password" {
			return nil, os.ErrPermission
		}
		return nil, nil
	}}
	config.AddHostKey(signer)
	var activeConfig atomic.Pointer[ssh.ServerConfig]
	activeConfig.Store(config)
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go serveVPSTestSSH(raw, activeConfig.Load(), portal.Listener.Addr().String())
		}
	}()

	configPath := filepath.Join(t.TempDir(), "config.json")
	m := NewManager(DefaultConfig(), configPath, Development{}, HTTPProber{}, &LogBuffer{})
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	settings := vpsConnection{
		SSH:         sshPasswordRequest{Host: host, Port: port, User: "owner", Password: "ssh-password"},
		Fingerprint: ssh.FingerprintSHA256(signer.PublicKey()), Username: "owner", Password: "portal-password",
	}
	wrong := settings
	wrong.Fingerprint = "SHA256:" + strings.Repeat("A", 43)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	discovery := vpsCommand{Action: "discover", Connection: &vpsConnection{SSH: sshPasswordRequest{Host: host, Port: port}}}
	key, err := m.runVPS(ctx, discovery)
	if err != nil || key.Fingerprint != settings.Fingerprint || key.Trusted || passwordAttempts.Load() != 0 {
		t.Fatalf("host key was not discovered before authentication: %+v, %v", key, err)
	}
	if _, err := m.runVPS(ctx, vpsCommand{Action: "connect", Connection: &wrong}); err == nil || !strings.Contains(err.Error(), "не совпадает") {
		t.Fatalf("incorrect host key was not rejected: %v", err)
	}
	view, err := m.runVPS(ctx, vpsCommand{Action: "connect", Connection: &settings})
	if err != nil || !view.Connected || view.Server != "VPS test" || string(view.Entries) != "[]" {
		t.Fatalf("connection failed: %+v, %v", view, err)
	}
	key, err = m.runVPS(ctx, discovery)
	if err != nil || !key.Trusted || passwordAttempts.Load() != 1 {
		t.Fatalf("saved host key was not reused without authenticating: %+v, %v", key, err)
	}
	if _, err := m.runVPS(ctx, vpsCommand{Action: "connect", Connection: &wrong}); err == nil || passwordAttempts.Load() != 1 {
		t.Fatalf("attempt allowed to replace saved fingerprint: %v", err)
	}
	if state, err := m.runVPS(ctx, vpsCommand{Action: "status"}); err != nil || state.Connected {
		t.Fatalf("rejected reconnect left a session active: %+v, %v", state, err)
	}
	view, err = m.runVPS(ctx, vpsCommand{Action: "connect"})
	if err != nil || !view.Connected {
		t.Fatalf("reconnect with the saved key failed: %+v, %v", view, err)
	}
	if info, err := os.Stat(filepath.Join(filepath.Dir(configPath), "vps-subscriptions.json")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("connection was not saved privately: %v", err)
	}
	data, _ := json.Marshal(view)
	if strings.Contains(string(data), "password") || strings.Contains(string(data), session) {
		t.Fatal("status exposed credentials")
	}
	view, err = m.runVPS(ctx, vpsCommand{Action: "issue", Label: "guest", Days: 30})
	if err != nil || !strings.Contains(string(view.Issued), "issued-test-key") {
		t.Fatalf("key was not issued: %+v, %v", view, err)
	}
	if _, err := m.runVPS(ctx, vpsCommand{Action: "disconnect"}); err != nil {
		t.Fatal(err)
	}
	view, err = m.runVPS(ctx, vpsCommand{Action: "connect"})
	if err != nil || !view.Connected {
		t.Fatalf("saved connection could not be opened: %+v, %v", view, err)
	}
	_, rotatedKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rotatedSigner, err := ssh.NewSignerFromKey(rotatedKey)
	if err != nil {
		t.Fatal(err)
	}
	rotated := &ssh.ServerConfig{PasswordCallback: config.PasswordCallback}
	rotated.AddHostKey(rotatedSigner)
	activeConfig.Store(rotated)
	before := passwordAttempts.Load()
	if _, err := m.runVPS(ctx, discovery); err == nil {
		t.Fatal("changed server key accepted during discovery")
	}
	if state, err := m.runVPS(ctx, vpsCommand{Action: "status"}); err != nil || state.Connected {
		t.Fatalf("changed key did not clear session: %+v, %v", state, err)
	}
	if _, err := m.runVPS(ctx, vpsCommand{Action: "connect"}); err == nil || passwordAttempts.Load() != before {
		t.Fatalf("changed key allowed authentication: %v", err)
	}
	persisted, err := m.loadVPSConnection()
	if err != nil || persisted.Fingerprint != settings.Fingerprint {
		t.Fatalf("saved key was changed: %v", err)
	}
	activeConfig.Store(config)
	if _, err := m.runVPS(ctx, vpsCommand{Action: "connect"}); err != nil {
		t.Fatal(err)
	}
	activeConfig.Store(rotated)
	before = passwordAttempts.Load()
	if _, err := m.runVPS(ctx, vpsCommand{Action: "list"}); err == nil || passwordAttempts.Load() != before {
		t.Fatalf("operation allowed authentication with changed key: %v", err)
	}
	if state, err := m.runVPS(ctx, vpsCommand{Action: "status"}); err != nil || state.Connected {
		t.Fatalf("operation left a stale session: %+v, %v", state, err)
	}
}

func serveVPSTestSSH(raw net.Conn, config *ssh.ServerConfig, target string) {
	defer raw.Close()
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for pending := range channels {
		var destination struct {
			Host       string
			Port       uint32
			Origin     string
			OriginPort uint32
		}
		if pending.ChannelType() != "direct-tcpip" || ssh.Unmarshal(pending.ExtraData(), &destination) != nil ||
			destination.Host != "127.0.0.1" || destination.Port != 8089 {
			pending.Reject(ssh.Prohibited, "unexpected destination")
			continue
		}
		portal, err := net.Dial("tcp", target)
		if err != nil {
			pending.Reject(ssh.ConnectionFailed, "portal unavailable")
			continue
		}
		channel, requests, err := pending.Accept()
		if err != nil {
			portal.Close()
			continue
		}
		go ssh.DiscardRequests(requests)
		go func() {
			defer channel.Close()
			defer portal.Close()
			go io.Copy(portal, channel)
			io.Copy(channel, portal)
		}()
	}
}
