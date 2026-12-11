package pilot

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

type smartDNSServer struct {
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	relayUpstream
}

type smartDNSRoute struct {
	Primary            string `json:"primary"`
	Reserve            string `json:"reserve,omitempty"`
	AI                 string `json:"ai,omitempty"`
	AllowPlainFallback bool   `json:"allow_plain_fallback,omitempty"`
}

type smartDNSRule struct {
	Source  string `json:"source,omitempty"`
	Pattern string `json:"pattern"`
	smartDNSRoute
	Addresses []string `json:"addresses,omitempty"`
	Exclude   bool     `json:"exclude,omitempty"`
}

type smartDNSConfig struct {
	Servers []smartDNSServer `json:"servers"`
	smartDNSRoute
	Rules []smartDNSRule `json:"rules,omitempty"`
}

func smartName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func (c *smartDNSConfig) validate() error {
	if len(c.Servers) == 0 || len(c.Servers) > 16 || len(c.Rules) > 512 {
		return errors.New("Smart DNS: 1–16 серверов и до 512 правил")
	}
	ids := map[string]string{}
	for i := range c.Servers {
		server := &c.Servers[i]
		server.Protocol = strings.ToLower(strings.TrimSpace(server.Protocol))
		if !idRE.MatchString(server.ID) || ids[server.ID] != "" {
			return errors.New("Smart DNS: нужны уникальные идентификаторы серверов")
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(server.IP))
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return errors.New("Smart DNS: укажите явный IP сервера")
		}
		server.IP = ip.Unmap().String()
		server.Host = smartName(server.Host)
		port := 853
		switch server.Protocol {
		case "doh", "doh3":
			port = 443
			if server.Path == "" {
				server.Path = "/dns-query"
			}
			parsed, err := url.ParseRequestURI(server.Path)
			if err != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.HasPrefix(server.Path, "//") || !strings.HasPrefix(server.Path, "/") || len(server.Path) > 256 {
				return errors.New("Smart DNS: недопустимый путь DoH")
			}
		case "dot", "doq":
		case "system":
			port = 53
			if server.Host != "" || server.Port != 0 && server.Port != 53 {
				return errors.New("Системный DNS: укажите только IP штатного резолвера")
			}
		default:
			return errors.New("Smart DNS: неизвестный протокол")
		}
		if server.Protocol != "system" && (!ValidDomain(server.Host) || net.ParseIP(server.Host) != nil) {
			return errors.New("Smart DNS: требуется DNS-имя сертификата")
		}
		if server.Protocol != "doh" && server.Protocol != "doh3" && server.Path != "" {
			return errors.New("Путь применяется только к DoH и DoH3")
		}
		if server.Port == 0 {
			server.Port = port
		}
		if server.Port < 1 || server.Port > 65535 || server.Port == 5356 || server.Protocol != "system" && server.Port == 53 {
			return errors.New("Smart DNS: недопустимый порт")
		}
		ids[server.ID] = server.Protocol
	}
	checkRoute := func(route smartDNSRoute) bool {
		if ids[route.Primary] == "" || route.Reserve != "" && (ids[route.Reserve] == "" || route.Reserve == route.Primary) {
			return false
		}
		if route.Reserve != "" && (ids[route.Reserve] == "system") != (ids[route.Primary] == "system") &&
			!(route.AllowPlainFallback && route.AI == "" && ids[route.Reserve] == "system") {
			return false
		}
		return route.AI == "" || smartServiceProfiles[route.AI].Host != "" && ids[route.Primary] != "system"
	}
	if !checkRoute(c.smartDNSRoute) {
		return errors.New("Smart DNS: проверьте основной и резервный серверы")
	}
	seen := map[string]bool{}
	ai := map[smartDNSRoute]bool{}
	if c.AI != "" {
		ai[c.smartDNSRoute] = true
	}
	for i := range c.Rules {
		rule := &c.Rules[i]
		rule.Pattern = smartName(rule.Pattern)
		if rule.Source != "" && rule.Source != "hosts" && rule.Source != "domains" {
			return errors.New("Smart DNS: неизвестный источник правила")
		}
		if !ValidDomain(strings.TrimPrefix(rule.Pattern, "*.")) || seen[rule.Pattern] {
			return errors.New("Smart DNS: неверный или повторяющийся домен")
		}
		seen[rule.Pattern] = true
		if len(rule.Addresses) > 8 || rule.Exclude && (len(rule.Addresses) > 0 || rule.smartDNSRoute != (smartDNSRoute{})) ||
			!rule.Exclude && (len(rule.Addresses) == 0 || rule.smartDNSRoute != (smartDNSRoute{})) && !checkRoute(rule.smartDNSRoute) {
			return errors.New("Smart DNS: неверное правило домена")
		}
		if rule.AI != "" {
			ai[rule.smartDNSRoute] = true
		}
		for j, raw := range rule.Addresses {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				return errors.New("HOSTS: недопустимый адрес записи")
			}
			rule.Addresses[j] = ip.Unmap().String()
		}
	}
	if len(ai) > 8 {
		return errors.New("Smart DNS: не более восьми разных маршрутов DNS-AI")
	}
	return nil
}

type smartDNSPeer struct {
	server smartDNSServer
	client *dnsRelayClient
	run    func(context.Context, []byte) ([]byte, error)
}

func newSmartDNSPeer(server smartDNSServer, roots *tls.Config) smartDNSPeer {
	u := server.relayUpstream
	peer := smartDNSPeer{server: server}
	var config dnsRelayConfig
	switch server.Protocol {
	case "doh":
		config.HTTPS = u
	case "dot":
		config.TLS = u
	case "doq":
		config.QUIC = u
	}
	peer.client = newDNSRelayClient(config, roots)
	switch server.Protocol {
	case "doh":
		peer.run = peer.client.https
	case "dot":
		peer.run = peer.client.dot
	case "doq":
		peer.run = peer.client.quic
	case "doh3":
		transport := &http3.Transport{
			TLSClientConfig:    peer.client.tlsConfig(u, nil),
			QUICConfig:         &quic.Config{MaxIdleTimeout: 45 * time.Second, MaxIncomingStreams: -1, MaxIncomingUniStreams: 3},
			DisableCompression: true, MaxResponseHeaderBytes: 8192,
			Dial: func(ctx context.Context, _ string, conf *tls.Config, quicConfig *quic.Config) (*quic.Conn, error) {
				return quic.DialAddrEarly(ctx, u.addr(), conf, quicConfig)
			},
		}
		peer.client.h3 = transport
		peer.run = func(ctx context.Context, packet []byte) ([]byte, error) { return relayHTTPS(ctx, u, packet, transport) }
	case "system":
		peer.run = func(ctx context.Context, packet []byte) ([]byte, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", u.addr())
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			deadline, _ := ctx.Deadline()
			_ = conn.SetDeadline(deadline)
			if err = writeDNSFrame(conn, packet); err != nil {
				return nil, err
			}
			return readDNSFrame(conn)
		}
	}
	return peer
}

func (p smartDNSPeer) query(ctx context.Context, packet []byte, request dnsmessage.Header, question dnsmessage.Question) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	wire := packet
	id := request.ID
	if p.server.Protocol == "doq" {
		wire = append([]byte(nil), packet...)
		binary.BigEndian.PutUint16(wire, 0)
		id = 0
	}
	raw, err := p.run(ctx, wire)
	if err != nil {
		return nil, err
	}
	header, q, err := relayQuery(raw)
	var message dnsmessage.Message
	if err != nil || message.Unpack(raw) != nil || !header.Response || header.Truncated || header.ID != id || header.OpCode != request.OpCode ||
		!strings.EqualFold(q.Name.String(), question.Name.String()) || q.Class != question.Class || q.Type != question.Type ||
		header.RCode != dnsmessage.RCodeSuccess && header.RCode != dnsmessage.RCodeNameError {
		return nil, errors.New("ответ не соответствует DNS-запросу")
	}
	binary.BigEndian.PutUint16(raw, request.ID)
	return raw, nil
}

type smartRouteStatus struct {
	Active    string `json:"active,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Reason    string `json:"reason,omitempty"`
}
type smartDNSStatus struct {
	Requests     uint64                      `json:"requests"`
	CacheHits    uint64                      `json:"cache_hits"`
	CacheEntries int                         `json:"cache_entries"`
	Errors       uint64                      `json:"errors"`
	Routes       map[string]smartRouteStatus `json:"routes"`
	Servers      map[string]smartRouteStatus `json:"servers"`
}
type smartCacheEntry struct {
	packet  []byte
	stored  time.Time
	expires time.Time
}
type smartDNSRuntime struct {
	aiKeys                   map[smartDNSRoute]string
	config                   smartDNSConfig
	peers                    map[string]smartDNSPeer
	exact                    map[string]smartDNSRule
	suffix                   map[string]smartDNSRule
	mu                       sync.Mutex
	unavailable              map[string]time.Time
	routes                   map[string]smartRouteStatus
	serverStatus             map[string]smartRouteStatus
	chosen                   map[string]string
	checked                  map[string]time.Time
	cache                    map[string]smartCacheEntry
	requests, hits, failures uint64
}

func newSmartDNSRuntime(c smartDNSConfig, roots *tls.Config) *smartDNSRuntime {
	d := &smartDNSRuntime{
		config: c, aiKeys: map[smartDNSRoute]string{}, peers: map[string]smartDNSPeer{}, exact: map[string]smartDNSRule{}, suffix: map[string]smartDNSRule{},
		unavailable: map[string]time.Time{}, routes: map[string]smartRouteStatus{}, serverStatus: map[string]smartRouteStatus{}, chosen: map[string]string{}, checked: map[string]time.Time{}, cache: map[string]smartCacheEntry{},
	}
	for _, server := range c.Servers {
		d.peers[server.ID] = newSmartDNSPeer(server, roots)
	}
	if c.AI != "" {
		d.aiKeys[c.smartDNSRoute] = ""
	}
	for _, rule := range c.Rules {
		if _, ok := d.aiKeys[rule.smartDNSRoute]; !ok && rule.AI != "" {
			d.aiKeys[rule.smartDNSRoute] = rule.Pattern
		}
		if part, ok := strings.CutPrefix(rule.Pattern, "*."); ok {
			d.suffix[part] = rule
		} else {
			d.exact[rule.Pattern] = rule
		}
	}
	return d
}

func (d *smartDNSRuntime) close() {
	for _, p := range d.peers {
		p.client.close()
	}
}

func (d *smartDNSRuntime) status() *smartDNSStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	status := &smartDNSStatus{Requests: d.requests, CacheHits: d.hits, CacheEntries: len(d.cache), Errors: d.failures,
		Routes: make(map[string]smartRouteStatus, len(d.routes)), Servers: make(map[string]smartRouteStatus, len(d.serverStatus))}
	for key, v := range d.serverStatus {
		status.Servers[key] = v
	}
	for key, v := range d.routes {
		status.Routes[key] = v
	}
	return status
}

func (d *smartDNSRuntime) match(domain string) smartDNSRule {
	if rule, ok := d.exact[domain]; ok {
		return rule
	}
	for _, rest, ok := strings.Cut(domain, "."); ok; _, rest, ok = strings.Cut(rest, ".") {
		if rule, found := d.suffix[rest]; found {
			return rule
		}
	}
	return smartDNSRule{}
}

func localDNSAnswer(h dnsmessage.Header, q dnsmessage.Question, addresses []string) []byte {
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return nil
	}
	h.Response, h.RecursionAvailable, h.AuthenticData = true, true, false
	message := dnsmessage.Message{Header: h, Questions: []dnsmessage.Question{q}}
	for _, raw := range addresses {
		ip := netip.MustParseAddr(raw)
		answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 30}}
		if q.Type == dnsmessage.TypeA && ip.Is4() {
			answer.Body = &dnsmessage.AResource{A: ip.As4()}
		} else if q.Type == dnsmessage.TypeAAAA && ip.Is6() {
			answer.Body = &dnsmessage.AAAAResource{AAAA: ip.As16()}
		} else {
			continue
		}
		message.Answers = append(message.Answers, answer)
	}
	raw, _ := message.Pack()
	return raw
}

func (d *smartDNSRuntime) exchange(ctx context.Context, packet []byte) ([]byte, error) {
	h, q, err := relayQuery(packet)
	if err != nil || h.Response || h.OpCode != 0 {
		return nil, errors.New("некорректный DNS-запрос")
	}
	d.mu.Lock()
	d.requests++
	d.mu.Unlock()
	rule := d.match(smartName(q.Name.String()))
	if !rule.Exclude && len(rule.Addresses) > 0 {
		if reply := localDNSAnswer(h, q, rule.Addresses); reply != nil {
			return reply, nil
		}
	}
	route, key := d.config.smartDNSRoute, ""
	if !rule.Exclude && rule.Primary != "" {
		route, key = rule.smartDNSRoute, rule.Pattern
	}
	if route.AI != "" {
		key = d.aiKeys[route]
	}
	return d.exchangeRoute(ctx, packet, h, q, key, route, true)
}

func (d *smartDNSRuntime) exchangeRoute(ctx context.Context, packet []byte, h dnsmessage.Header, q dnsmessage.Question, key string, route smartDNSRoute, cache bool) ([]byte, error) {
	now := time.Now()
	d.mu.Lock()
	selected := d.chosen[key]
	d.mu.Unlock()
	order := [2]string{route.Primary, route.Reserve}
	if selected != "" && selected == route.Reserve {
		order = [2]string{route.Reserve, route.Primary}
	}
	if route.AI != "" {
		if selected == "" {
			selected = route.Primary
		}
		order = [2]string{selected, ""}
	}
	for _, id := range order {
		if id == "" {
			continue
		}
		cacheKey := ""
		if cache {
			cacheKey = smartCacheKey(packet, id)
		}
		d.mu.Lock()
		cached := d.cachedLocked(cacheKey, h.ID, now)
		cooldown := now.Before(d.unavailable[id])
		d.mu.Unlock()
		if cached != nil {
			return cached, nil
		}
		if cooldown || ctx.Err() != nil {
			continue
		}
		start := time.Now()
		reply, err := d.peers[id].query(ctx, packet, h, q)
		d.mu.Lock()
		if err != nil {
			if ctx.Err() == nil {
				d.unavailable[id] = time.Now().Add(20 * time.Second)
				d.serverStatus[id] = smartRouteStatus{Reason: "dns_or_transport_error", LatencyMS: time.Since(start).Milliseconds()}
				if route.AI != "" && time.Since(d.checked[key]) > time.Minute {
					d.checked[key] = time.Now().Add(-5 * time.Minute)
				}
			}
			d.mu.Unlock()
			continue
		}
		reason := "primary"
		if id != route.Primary {
			reason = "reserve"
		}
		if id == selected {
			reason = "validated_https"
		}
		d.routes[key] = smartRouteStatus{id, time.Since(start).Milliseconds(), reason}
		d.serverStatus[id] = smartRouteStatus{id, time.Since(start).Milliseconds(), "dns_ok"}
		if cacheKey != "" {
			d.storeLocked(cacheKey, reply, time.Now())
		}
		d.mu.Unlock()
		return reply, nil
	}
	d.mu.Lock()
	d.failures++
	last := d.routes[key]
	last.Reason = "no_dns_response"
	d.routes[key] = last
	d.mu.Unlock()
	return nil, errors.New("Smart DNS: серверы маршрута не ответили")
}

func smartDNSQuestion(host string) (dnsmessage.Message, []byte, error) {
	name, err := dnsmessage.NewName(smartName(host) + ".")
	if err != nil {
		return dnsmessage.Message{}, nil, err
	}
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return dnsmessage.Message{}, nil, err
	}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	raw, err := query.Pack()
	return query, raw, err
}

func (d *smartDNSRuntime) preflight(ctx context.Context) error {
	query, raw, err := smartDNSQuestion("example.com")
	if err != nil {
		return err
	}
	type routeSpec struct {
		key   string
		route smartDNSRoute
	}
	routes := []routeSpec{{"", d.config.smartDNSRoute}}
	for _, r := range d.config.Rules {
		if r.Primary != "" {
			routes = append(routes, routeSpec{r.Pattern, r.smartDNSRoute})
		}
	}
	type check struct {
		ok      bool
		latency int64
	}
	checked := map[string]check{}
	for _, spec := range routes {
		active := ""
		for _, id := range [2]string{spec.route.Primary, spec.route.Reserve} {
			if id == "" {
				continue
			}
			state, known := checked[id]
			if !known {
				started := time.Now()
				reply, err := d.peers[id].query(ctx, raw, query.Header, query.Questions[0])
				state = check{err == nil && len(smartDNSAddresses(reply)) != 0, time.Since(started).Milliseconds()}
				checked[id] = state
			}
			if state.ok {
				active = id
				d.routes[spec.key] = smartRouteStatus{id, state.latency, "dns_checked"}
				break
			}
		}
		if active == "" {
			return errors.New("Smart DNS: нет проверенного DNS-ответа для маршрута " + spec.key)
		}
	}

	return nil
}

func smartDNSAddresses(raw []byte) []net.IP {
	var response dnsmessage.Message
	if response.Unpack(raw) != nil || response.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	var result []net.IP
	for _, answer := range response.Answers {
		if a, ok := answer.Body.(*dnsmessage.AResource); ok && answer.Header.Class == dnsmessage.ClassINET {
			ip := net.IP(a.A[:])
			if publicIP(ip) {
				result = append(result, ip)
			}
		}
	}
	return result
}

func smartEndpoint(raw string) (smartDNSServer, error) {
	if stamp, ok := strings.CutPrefix(strings.TrimSpace(raw), "sdns://"); ok {
		return smartStamp(stamp)
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !ValidDomain(smartName(u.Hostname())) {
		return smartDNSServer{}, errors.New("неверный адрес DNS")
	}
	protocols := map[string]string{"https": "doh", "h3": "doh3", "tls": "dot", "quic": "doq"}
	protocol := protocols[u.Scheme]
	if protocol == "" {
		return smartDNSServer{}, errors.New("неподдерживаемая схема DNS")
	}
	port, _ := strconv.Atoi(u.Port())
	path := u.EscapedPath()
	if protocol == "dot" || protocol == "doq" {
		if path != "" && path != "/" {
			return smartDNSServer{}, fmt.Errorf("%s: лишний путь", protocol)
		}
		path = ""
	}
	return smartDNSServer{Protocol: protocol, relayUpstream: relayUpstream{Host: smartName(u.Hostname()), Port: port, Path: path}}, nil
}

func validateSmartDNSPlacement(config *smartDNSConfig) error {
	if config == nil {
		return nil
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return errors.New("не удалось проверить локальные адреса DNS")
	}
	for _, server := range config.Servers {
		if server.Protocol != "system" {
			continue
		}
		for _, address := range local {
			host, _, ok := strings.Cut(address.String(), "/")
			if ok && host == server.IP {
				return errors.New("системный DNS должен быть отдельным от этого роутера, чтобы исключить петлю")
			}
		}
	}
	return nil
}

// SmartDNS Manager also lists standard DoH/DoT stamps. Import the subset
// without certificate hashes so that import never discards a configured pin.
func smartStamp(stamp string) (smartDNSServer, error) {
	invalid := errors.New("неподдерживаемая DNS-подпись")
	if len(stamp) > 1024 {
		return smartDNSServer{}, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(stamp)
	if err != nil || len(raw) < 13 || raw[0] != 2 && raw[0] != 3 && raw[0] != 4 {
		return smartDNSServer{}, invalid
	}
	protocol := raw[0]
	raw = raw[9:]
	part := func() (string, bool) {
		if len(raw) == 0 || len(raw) <= int(raw[0]) {
			return "", false
		}
		n := 1 + int(raw[0])
		value := string(raw[1:n])
		raw = raw[n:]
		return value, true
	}
	ip, ok := part()
	if !ok || len(raw) == 0 || raw[0] != 0 {
		return smartDNSServer{}, invalid
	}
	raw = raw[1:]
	host, ok := part()
	if !ok {
		return smartDNSServer{}, invalid
	}
	scheme, path := "tls", ""
	if protocol == 2 {
		scheme = "https"
		path, ok = part()
		if !ok {
			return smartDNSServer{}, invalid
		}
	} else if protocol == 4 {
		scheme = "quic"
	}
	if len(raw) != 0 {
		return smartDNSServer{}, invalid
	}
	server, err := smartEndpoint(scheme + "://" + host + path)
	if err != nil {
		return smartDNSServer{}, err
	}
	if ip != "" {
		if end, e := netip.ParseAddrPort(ip); e == nil {
			server.IP = end.Addr().String()
			if server.Port == 0 {
				server.Port = int(end.Port())
			}
		} else if addr, e := netip.ParseAddr(ip); e == nil {
			server.IP = addr.String()
		} else {
			return smartDNSServer{}, invalid
		}
	}
	return server, nil
}
