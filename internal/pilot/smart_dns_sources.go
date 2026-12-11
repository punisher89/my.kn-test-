package pilot

import (
	"bufio"
	"context"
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
	"strings"
	"time"
)

type smartDNSImport struct {
	Kind     string `json:"kind"`
	URL      string `json:"url,omitempty"`
	Text     string `json:"text,omitempty"`
	Periodic bool   `json:"periodic,omitempty"`
}
type smartCatalogItem struct {
	Name   string         `json:"name"`
	URL    string         `json:"url"`
	Server smartDNSServer `json:"server"`
}
type smartDNSDraft struct {
	Kind     string             `json:"kind"`
	URL      string             `json:"url,omitempty"`
	Periodic bool               `json:"periodic,omitempty"`
	Updated  time.Time          `json:"updated"`
	Servers  []smartCatalogItem `json:"servers,omitempty"`
	Rules    []smartDNSRule     `json:"rules,omitempty"`
}

var builtinSmartServers = []smartCatalogItem{
	{"Cloudflare", "https://cloudflare-dns.com/dns-query", smartDNSServer{"cloudflare-doh", "doh", relayUpstream{"1.1.1.1", "cloudflare-dns.com", 443, "/dns-query"}}},
	{"Cloudflare", "h3://cloudflare-dns.com/dns-query", smartDNSServer{"cloudflare-doh3", "doh3", relayUpstream{"1.1.1.1", "cloudflare-dns.com", 443, "/dns-query"}}},
	{"Quad9", "tls://dns.quad9.net", smartDNSServer{"quad9-dot", "dot", relayUpstream{"9.9.9.9", "dns.quad9.net", 853, ""}}},
	{"AdGuard", "quic://dns.adguard-dns.com", smartDNSServer{"adguard-doq", "doq", relayUpstream{"94.140.14.14", "dns.adguard-dns.com", 853, ""}}},
	{"Google", "https://dns.google/dns-query", smartDNSServer{"google-doh", "doh", relayUpstream{"8.8.8.8", "dns.google", 443, "/dns-query"}}},
}

func smartDraft(kind, text string) (smartDNSDraft, error) {
	d := smartDNSDraft{Kind: kind, Updated: time.Now().UTC()}
	if len(text) > 256<<10 {
		return d, errors.New("Smart DNS: источник больше 256 КиБ")
	}
	seen := map[string]bool{}
	add := func(name, raw string) {
		if len(d.Servers) >= 128 || seen[raw] {
			return
		}
		endpoint, err := smartEndpoint(raw)
		if err != nil {
			return
		}
		seen[raw] = true
		if len(name) > 80 {
			name = endpoint.Host
		}
		if name == "" {
			name = endpoint.Host
		}
		d.Servers = append(d.Servers, smartCatalogItem{name, raw, endpoint})
	}
	if kind == "catalog" && strings.HasPrefix(strings.TrimSpace(text), "{") {
		var source struct {
			Providers []struct {
				Name      string
				URL       string
				Enabled   *bool
				Endpoints []struct{ URL, Status string }
			}
		}
		if err := json.Unmarshal([]byte(text), &source); err != nil {
			return d, errors.New("неверный каталог Smart DNS")
		}
		for _, p := range source.Providers {
			if p.Enabled != nil && !*p.Enabled {
				continue
			}
			add(p.Name, p.URL)
			for _, e := range p.Endpoints {
				if e.Status != "retired" {
					add(p.Name, e.URL)
				}
			}
		}
	} else {
		scanner := bufio.NewScanner(strings.NewReader(text))
		hosts := map[string]int{}
		for scanner.Scan() {
			line, _, _ := strings.Cut(scanner.Text(), "#")
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch kind {
			case "catalog":
				add("", fields[0])
			case "hosts", "domains":
				rawIP := ""
				if kind == "hosts" {
					ip, err := netip.ParseAddr(fields[0])
					if err != nil {
						return d, errors.New("HOSTS: ожидался IP")
					}
					fields = fields[1:]
					if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Zone() != "" {
						continue
					}
					rawIP = ip.Unmap().String()
				}
				for _, field := range fields {
					pattern := smartName(field)
					if !ValidDomain(strings.TrimPrefix(pattern, "*.")) {
						return d, errors.New("список содержит недопустимый домен")
					}
					idx, ok := hosts[pattern]
					if !ok {
						if len(d.Rules) >= 512 {
							return d, errors.New("список содержит более 512 доменов")
						}
						idx = len(d.Rules)
						hosts[pattern] = idx
						d.Rules = append(d.Rules, smartDNSRule{Pattern: pattern})
					}
					if rawIP != "" && !strings.Contains(" "+strings.Join(d.Rules[idx].Addresses, " ")+" ", " "+rawIP+" ") {
						if len(d.Rules[idx].Addresses) >= 8 {
							return d, errors.New("HOSTS: слишком много адресов на домен")
						}
						d.Rules[idx].Addresses = append(d.Rules[idx].Addresses, rawIP)
					}
				}
			default:
				return d, errors.New("неверный тип подписки")
			}
		}
		if scanner.Err() != nil {
			return d, errors.New("не удалось прочитать подписку")
		}
	}
	if len(d.Servers) == 0 && len(d.Rules) == 0 {
		return d, errors.New("в источнике нет поддерживаемых записей")
	}
	return d, nil
}

func fetchSmartSource(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !ValidDomain(smartName(u.Hostname())) || u.Port() != "" && u.Port() != "443" {
		return "", errors.New("подписка требует публичного HTTPS без авторизации")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || host != u.Hostname() || port != "443" {
				return nil, errors.New("неверный адрес источника")
			}
			return (HTTPProber{}).dialPublic(ctx, host, port, "tcp4", 5*time.Second, false)
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", errors.New("неверный запрос подписки")
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return "", errors.New("сеть или TLS источника недоступны")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("источник вернул HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if err != nil || len(body) > 256<<10 {
		return "", errors.New("недопустимый размер подписки")
	}
	return string(body), nil
}

func (m *Manager) smartSourcePath() string {
	return filepath.Join(filepath.Dir(m.path), "smart-dns-sources.json")
}
func (m *Manager) smartDraftsLocked() (map[string]smartDNSDraft, error) {
	out := map[string]smartDNSDraft{}
	path := m.smartSourcePath()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err = json.NewDecoder(io.LimitReader(f, 512<<10)).Decode(&out); err != nil || out == nil {
		return nil, errors.New("не удалось прочитать сохранённые подписки")
	}
	return out, nil
}
func (m *Manager) importSmartDNS(ctx context.Context, input smartDNSImport) (smartDNSDraft, error) {
	if !m.smartSourcesMu.TryLock() {
		return smartDNSDraft{}, ErrBusy
	}
	defer m.smartSourcesMu.Unlock()
	return m.importSmartDNSLocked(ctx, input)
}
func (m *Manager) importSmartDNSLocked(ctx context.Context, input smartDNSImport) (smartDNSDraft, error) {
	if len(input.URL) > 2048 || input.URL != "" && input.Text != "" || input.Periodic && input.URL == "" {
		return smartDNSDraft{}, errors.New("укажите текст или HTTPS-источник")
	}
	text := input.Text
	if input.URL != "" {
		var err error
		text, err = fetchSmartSource(ctx, input.URL)
		if err != nil {
			return smartDNSDraft{}, err
		}
	}
	draft, err := smartDraft(input.Kind, text)
	if err != nil {
		return draft, err
	}
	draft.URL, draft.Periodic = input.URL, input.Periodic
	all, err := m.smartDraftsLocked()
	if err != nil {
		return draft, err
	}
	all[input.Kind] = draft
	return draft, WriteJSON(m.smartSourcePath(), all)
}
func (m *Manager) refreshSmartDNSSources(ctx context.Context, now time.Time) {
	if !m.smartSourcesMu.TryLock() {
		return
	}
	defer m.smartSourcesMu.Unlock()
	if now.Before(m.smartSourcesNext) {
		return
	}
	m.smartSourcesNext = now.Add(time.Hour)
	drafts, err := m.smartDraftsLocked()
	if err != nil {
		return
	}
	for _, draft := range drafts {
		if draft.Periodic && now.Sub(draft.Updated) >= 24*time.Hour {
			if _, err := m.importSmartDNSLocked(ctx, smartDNSImport{Kind: draft.Kind, URL: draft.URL, Periodic: true}); err != nil {
				m.log.Add("Smart DNS: подписка не обновилась, сохранена предыдущая версия")
			}
		}
	}
}
