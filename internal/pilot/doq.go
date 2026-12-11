package pilot

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

const dnsRelayPort = "5356"

func (m *Manager) dnsRelayAddress() string {
	host, _, _ := net.SplitHostPort(m.Config().Listen)
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() && ip.IsPrivate() {
		return net.JoinHostPort(ip.String(), dnsRelayPort)
	}
	return net.JoinHostPort("127.0.0.1", dnsRelayPort)
}

type relayUpstream struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
	Port int    `json:"port"`
	Path string `json:"path,omitempty"`
}

type dnsRelayConfig struct {
	Enabled bool            `json:"enabled"`
	QUIC    relayUpstream   `json:"quic"`
	HTTPS   relayUpstream   `json:"https"`
	TLS     relayUpstream   `json:"tls"`
	Smart   *smartDNSConfig `json:"smart,omitempty"`
}

func (u relayUpstream) addr() string {
	return net.JoinHostPort(u.IP, strconv.Itoa(u.Port))
}

func (c *dnsRelayConfig) validate() error {
	if c.Smart != nil {
		return c.Smart.validate()
	}
	for _, row := range []struct {
		protocol string
		upstream *relayUpstream
		port     int
	}{
		{"DoQ", &c.QUIC, 853}, {"DoH", &c.HTTPS, 443}, {"DoT", &c.TLS, 853},
	} {
		u := row.upstream
		if u.IP == "" && u.Host == "" && u.Port == 0 && u.Path == "" && row.protocol != "DoQ" {
			continue
		}
		u.IP = strings.TrimSpace(u.IP)
		u.Host = strings.TrimSuffix(strings.TrimSpace(u.Host), ".")
		checked, err := normalizeDNSProbe(secureDNSRequest{Server: u.Host, Address: u.IP, Protocol: row.protocol})
		ip, ipErr := netip.ParseAddr(u.IP)
		if err != nil || ipErr != nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
			return fmt.Errorf("%s: укажите IP-адрес сервера и DNS-имя сертификата", row.protocol)
		}
		u.IP, u.Host = checked.Address, checked.Server
		if u.Port == 0 {
			u.Port = row.port
		}
		if u.Port <= 0 || u.Port > 65535 || u.Port == 53 {
			return fmt.Errorf("%s: недопустимый порт", row.protocol)
		}
		if row.protocol == "DoH" {
			if u.Path == "" {
				u.Path = "/dns-query"
			}
			path, e := url.ParseRequestURI(u.Path)
			if e != nil || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") ||
				path.RawQuery != "" || path.Fragment != "" || len(u.Path) > 256 {
				return errors.New("DoH: укажите путь, например /dns-query")
			}
		} else if u.Path != "" {
			return fmt.Errorf("%s: путь используется только для DoH", row.protocol)
		}
	}
	return nil
}

type dnsRelayClient struct {
	config     dnsRelayConfig
	roots      *tls.Config
	mu         sync.Mutex
	connection *quic.Conn
	transport  *http.Transport
	cooldown   map[string]time.Time
	active     string
	h3         *http3.Transport
	smart      *smartDNSRuntime
	closed     bool
}

func newDNSRelayClient(c dnsRelayConfig, base *tls.Config) *dnsRelayClient {
	if base == nil {
		base = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	d := &dnsRelayClient{config: c, roots: base, cooldown: make(map[string]time.Time)}
	if c.Smart != nil {
		d.smart = newSmartDNSRuntime(*c.Smart, base)
	}
	if c.HTTPS.IP != "" {
		d.transport = &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   d.tlsConfig(c.HTTPS, nil),
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, c.HTTPS.addr())
			},
		}
	}
	return d
}

func (d *dnsRelayClient) tlsConfig(u relayUpstream, alpn []string) *tls.Config {
	conf := d.roots.Clone()
	conf.ServerName, conf.NextProtos = u.Host, alpn
	return conf
}

func (d *dnsRelayClient) close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.smart != nil {
		d.smart.close()
	}
	if d.h3 != nil {
		_ = d.h3.Close()
	}
	if d.connection != nil {
		_ = d.connection.CloseWithError(0, "")
		d.connection = nil
	}
	if d.transport != nil {
		d.transport.CloseIdleConnections()
	}
}

func (d *dnsRelayClient) quic(ctx context.Context, packet []byte) ([]byte, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	connection := d.connection
	if connection == nil || connection.Context().Err() != nil {
		u := d.config.QUIC
		conf := d.tlsConfig(u, []string{"doq"})
		conf.MinVersion = tls.VersionTLS13
		var err error
		connection, err = quic.DialAddr(ctx, u.addr(), conf, &quic.Config{MaxIdleTimeout: 45 * time.Second, MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
		if err != nil {
			d.mu.Unlock()
			return nil, err
		}
		d.connection = connection
	}
	d.mu.Unlock()
	stream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.CancelRead(0)
	defer stream.CancelWrite(0)
	deadline, _ := ctx.Deadline()
	_ = stream.SetDeadline(deadline)
	if err := writeDNSFrame(stream, packet); err != nil {
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}
	reply, err := readDNSFrame(stream)
	if err != nil {
		return nil, err
	}
	var tail [1]byte
	if n, err := stream.Read(tail[:]); n != 0 || err != io.EOF {
		return nil, errors.New("лишние данные в потоке DoQ")
	}
	return reply, nil
}

func readDNSFrame(reader io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint16(length[:])
	if size < 12 {
		return nil, errors.New("короткий DNS-пакет")
	}
	packet := make([]byte, size)
	_, err := io.ReadFull(reader, packet)
	return packet, err
}

func writeDNSFrame(writer io.Writer, packet []byte) error {
	if len(packet) < 12 || len(packet) > 65535 {
		return errors.New("некорректная длина DNS-пакета")
	}
	framed := append(binary.BigEndian.AppendUint16(nil, uint16(len(packet))), packet...)
	n, err := writer.Write(framed)
	if err == nil && n != len(framed) {
		err = io.ErrShortWrite
	}
	return err
}

func (d *dnsRelayClient) https(ctx context.Context, packet []byte) ([]byte, error) {
	u := d.config.HTTPS
	return relayHTTPS(ctx, u, packet, d.transport)
}

func relayHTTPS(ctx context.Context, u relayUpstream, packet []byte, transport http.RoundTripper) ([]byte, error) {
	target := "https://" + net.JoinHostPort(u.Host, strconv.Itoa(u.Port)) + u.Path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(packet))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	media, _, _ := strings.Cut(res.Header.Get("Content-Type"), ";")
	if res.StatusCode != 200 || strings.TrimSpace(media) != "application/dns-message" {
		return nil, errors.New("неверный ответ DoH")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if len(body) > 65535 {
		return nil, errors.New("слишком длинный ответ DoH")
	}
	return body, err
}

func (d *dnsRelayClient) dot(ctx context.Context, packet []byte) ([]byte, error) {
	u := d.config.TLS
	dialer := tls.Dialer{Config: d.tlsConfig(u, nil)}
	conn, err := dialer.DialContext(ctx, "tcp", u.addr())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := writeDNSFrame(conn, packet); err != nil {
		return nil, err
	}
	return readDNSFrame(conn)
}

func relayQuery(packet []byte) (dnsmessage.Header, dnsmessage.Question, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(packet)
	if err != nil {
		return header, dnsmessage.Question{}, err
	}
	question, err := parser.Question()
	if err != nil {
		return header, question, err
	}
	if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
		return header, question, errors.New("ожидается один DNS-вопрос")
	}
	return header, question, nil
}

func (d *dnsRelayClient) exchange(ctx context.Context, packet []byte) ([]byte, error) {
	if d.smart != nil {
		return d.smart.exchange(ctx, packet)
	}
	header, question, err := relayQuery(packet)
	if err != nil || header.Response || header.OpCode != 0 {
		return nil, errors.New("некорректный DNS-запрос")
	}
	var last error
	for _, item := range []struct {
		name    string
		enabled bool
		run     func(context.Context, []byte) ([]byte, error)
	}{
		{"DoQ", true, d.quic}, {"DoH", d.config.HTTPS.IP != "", d.https}, {"DoT", d.config.TLS.IP != "", d.dot},
	} {
		if !item.enabled {
			continue
		}
		d.mu.Lock()
		unavailable := time.Now().Before(d.cooldown[item.name])
		d.mu.Unlock()
		if unavailable {
			continue
		}
		query := packet
		wireID := header.ID
		if item.name == "DoQ" {
			query = append([]byte(nil), packet...)
			binary.BigEndian.PutUint16(query, 0)
			wireID = 0
		}
		attempt, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		reply, err := item.run(attempt, query)
		cancel()
		if err == nil {
			got, q, parseErr := relayQuery(reply)
			var message dnsmessage.Message
			if parseErr == nil && message.Unpack(reply) == nil && got.Response && got.ID == wireID && got.OpCode == header.OpCode &&
				strings.EqualFold(q.Name.String(), question.Name.String()) && q.Type == question.Type && q.Class == question.Class &&
				(got.RCode == dnsmessage.RCodeSuccess || got.RCode == dnsmessage.RCodeNameError) {
				binary.BigEndian.PutUint16(reply, header.ID)
				d.mu.Lock()
				d.active = item.name
				delete(d.cooldown, item.name)
				d.mu.Unlock()
				return reply, nil
			}
			err = errors.New("нет подходящего DNS-ответа")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		last = fmt.Errorf("%s: %w", item.name, err)
		d.mu.Lock()
		d.cooldown[item.name] = time.Now().Add(20 * time.Second)
		if d.active == item.name {
			d.active = ""
		}
		d.mu.Unlock()
	}
	if last == nil {
		last = errors.New("резолверы ожидают повторной проверки")
	}
	return nil, last
}

func (d *dnsRelayClient) respond(ctx context.Context, packet []byte, udp bool) []byte {
	header, question, err := relayQuery(packet)
	if err != nil || header.Response || header.OpCode != 0 {
		return nil
	}
	reply, err := d.exchange(ctx, packet)
	if err == nil && (!udp || len(reply) <= 512) {
		return reply
	}
	header.Response = true
	if err != nil {
		header.RCode = dnsmessage.RCodeServerFailure
	} else {
		header.Truncated = true
	}
	message := dnsmessage.Message{Header: header, Questions: []dnsmessage.Question{question}}
	reply, _ = message.Pack()
	return reply
}

type dnsRelayService struct {
	mutex     sync.Mutex
	config    dnsRelayConfig
	client    *dnsRelayClient
	tcp       net.Listener
	udp       net.PacketConn
	stop      context.CancelFunc
	lastError string
}

type dnsRelayView struct {
	Config  dnsRelayConfig  `json:"config"`
	Running bool            `json:"running"`
	Active  string          `json:"active,omitempty"`
	Address string          `json:"address"`
	Error   string          `json:"error,omitempty"`
	Smart   *smartDNSStatus `json:"smart_status,omitempty"`
}

func (s *dnsRelayService) stopLocked() {
	if s.stop == nil {
		return
	}
	s.stop()
	_ = s.tcp.Close()
	_ = s.udp.Close()
	s.client.close()
	s.stop, s.client = nil, nil
}

func (s *dnsRelayService) startLocked(config dnsRelayConfig, addr string, base *tls.Config) error {
	tcp, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		_ = tcp.Close()
		return err
	}
	client := newDNSRelayClient(config, base)
	ctx, cancel := context.WithCancel(context.Background())
	s.tcp, s.udp, s.client, s.stop = tcp, udp, client, cancel
	slots := make(chan struct{}, 32)
	go func() {
		packet := make([]byte, 65535)
		for {
			n, remote, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				continue
			}
			data := append([]byte(nil), packet[:n]...)
			go func() {
				defer func() { <-slots }()
				if result := client.respond(ctx, data, true); result != nil {
					_, _ = udp.WriteTo(result, remote)
				}
			}()
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}
			go func() {
				defer func() { <-slots; _ = conn.Close() }()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				for {
					_ = conn.SetDeadline(time.Now().Add(7 * time.Second))
					data, err := readDNSFrame(conn)
					if err != nil {
						return
					}
					result := client.respond(ctx, data, false)
					if result == nil || writeDNSFrame(conn, result) != nil {
						return
					}
				}
			}()
		}
	}()
	return nil
}

func (m *Manager) dnsRelayPath() string { return filepath.Join(filepath.Dir(m.path), "doq.json") }

func (m *Manager) smartDNSPath() string {
	return filepath.Join(filepath.Dir(m.path), "smart-dns.json")
}

func (m *Manager) dnsRelayBackupPath() string {
	return filepath.Join(filepath.Dir(m.path), "dns-relay.previous.json")
}

func (m *Manager) RestoreDNSRelay() {
	if m.backend.Kind() != "router" {
		return
	}
	s := &m.dnsRelay
	s.mutex.Lock()
	defer s.mutex.Unlock()
	paths := []string{m.dnsRelayPath(), m.dnsRelayBackupPath()}
	if _, err := os.Stat(m.smartDNSPath()); !errors.Is(err, os.ErrNotExist) {
		paths = []string{m.smartDNSPath(), m.dnsRelayBackupPath(), m.dnsRelayPath()}
	}
	for index, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var config dnsRelayConfig
		if err != nil || len(data) > 65536 || json.Unmarshal(data, &config) != nil || config.validate() != nil || validateSmartDNSPlacement(config.Smart) != nil {
			if index == 0 {
				s.lastError = "Не удалось прочитать настройки DNS"
			}
			continue
		}
		if config.Enabled {
			if err := s.startLocked(config, m.dnsRelayAddress(), nil); err != nil {
				s.lastError = "Не удалось занять локальный DNS-порт"
				continue
			}
		}
		s.config = config
		if index != 0 {
			s.lastError = "Восстановлена предыдущая конфигурация DNS"
		}
		return
	}
}

func (m *Manager) configureDNSRelay(config dnsRelayConfig) error {
	m.smartDNSChange.Lock()
	defer m.smartDNSChange.Unlock()
	if m.backend.Kind() != "router" {
		return errors.New("DNS-пересылка доступна на Keenetic")
	}
	if err := config.validate(); err != nil {
		return err
	}
	if err := validateSmartDNSPlacement(config.Smart); err != nil {
		return err
	}
	if config.Enabled && config.Smart != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := checkDNSRelay(ctx, config); err != nil {
			return err
		}
	}
	s := &m.dnsRelay
	s.mutex.Lock()
	defer s.mutex.Unlock()
	previous := s.config
	previousPath := m.dnsRelayPath()
	if previous.Smart != nil {
		previousPath = m.smartDNSPath()
	}
	if data, err := os.ReadFile(previousPath); err == nil {
		var saved dnsRelayConfig
		if json.Unmarshal(data, &saved) == nil && saved.validate() == nil {
			if err := atomicControl(m.dnsRelayBackupPath(), string(data)); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	s.stopLocked()
	rollback := func() {
		if previous.Enabled && s.startLocked(previous, m.dnsRelayAddress(), nil) != nil {
			s.lastError = "Не удалось восстановить DNS-пересылку"
		}
	}
	if config.Enabled {
		if err := s.startLocked(config, m.dnsRelayAddress(), nil); err != nil {
			rollback()
			return errors.New("Не удалось занять локальный DNS-порт 5356")
		}
	}
	path := m.dnsRelayPath()
	if config.Smart != nil {
		path = m.smartDNSPath()
	}
	data, err := json.Marshal(config)
	if err == nil {
		err = atomicControl(path, string(data))
	}
	if err == nil && config.Smart == nil {
		if removeErr := os.Remove(m.smartDNSPath()); !errors.Is(removeErr, os.ErrNotExist) {
			err = removeErr
		}
	}

	if err != nil {
		s.stopLocked()
		rollback()
		return errors.New("Не удалось сохранить настройки DoQ")
	}
	s.config, s.lastError = config, ""
	return nil
}

func (m *Manager) dnsRelayStatus() dnsRelayView {
	s := &m.dnsRelay
	s.mutex.Lock()
	defer s.mutex.Unlock()
	view := dnsRelayView{Config: s.config, Running: s.client != nil, Address: m.dnsRelayAddress(), Error: s.lastError}
	if s.client != nil {
		s.client.mu.Lock()
		view.Active = s.client.active
		if s.client.smart != nil {
			view.Smart = s.client.smart.status()
			view.Active = view.Smart.Routes[""].Active
		}
		s.client.mu.Unlock()
	}
	return view
}

func checkDNSRelay(ctx context.Context, config dnsRelayConfig) (string, error) {
	if err := config.validate(); err != nil {
		return "", err
	}
	client := newDNSRelayClient(config, nil)
	defer client.close()
	message := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	packet, err := message.Pack()
	if err != nil {
		return "", err
	}
	if client.smart != nil {
		if err := client.smart.preflight(ctx); err != nil {
			return "", err
		}
		return client.smart.status().Routes[""].Active, nil
	}
	if _, err = client.exchange(ctx, packet); err != nil {
		return "", errors.New("DoQ и настроенные резервные серверы не ответили")
	}
	return client.active, nil
}
