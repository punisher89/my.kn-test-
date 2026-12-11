package pilot

import (
	"context"
	"errors"
	"net"
	"time"
)

type smartDNSComparison struct {
	Source    string   `json:"source"`
	Status    string   `json:"status"`
	Addresses []string `json:"addresses,omitempty"`
	LatencyMS int64    `json:"latency_ms"`
}

func (m *Manager) compareSmartDNS(ctx context.Context, domain, id string) ([]smartDNSComparison, error) {
	domain = smartName(domain)
	if !ValidDomain(domain) {
		return nil, errors.New("укажите полное доменное имя")
	}
	q, packet, err := smartDNSQuestion(domain)
	if err != nil {
		return nil, err
	}
	service := &m.dnsRelay
	service.mutex.Lock()
	var selected smartDNSPeer
	if service.client != nil && service.client.smart != nil {
		selected = service.client.smart.peers[id]
	}
	service.mutex.Unlock()
	if id != "" && selected.run == nil {
		return nil, errors.New("выбранный DNS-сервер не запущен")
	}
	type queryFunc func(context.Context) ([]net.IP, error)
	checks := []struct {
		name  string
		query queryFunc
	}{
		{"Системный", func(ctx context.Context) ([]net.IP, error) { return net.DefaultResolver.LookupIP(ctx, "ip4", domain) }},
	}
	compare := func(peer smartDNSPeer) queryFunc {
		return func(ctx context.Context) ([]net.IP, error) {
			reply, err := peer.query(ctx, packet, q.Header, q.Questions[0])
			if err != nil {
				return nil, err
			}
			return smartDNSAddresses(reply), nil
		}
	}
	if selected.run != nil {
		checks = append(checks, struct {
			name  string
			query queryFunc
		}{id, compare(selected)})
	}
	public := newSmartDNSPeer(builtinSmartServers[0].Server, nil)
	defer public.client.close()
	checks = append(checks, struct {
		name  string
		query queryFunc
	}{"Публичный DoH", compare(public)})
	rows := make([]smartDNSComparison, 0, len(checks))
	for _, check := range checks {
		start := time.Now()
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		addresses, err := check.query(attempt)
		cancel()
		row := smartDNSComparison{Source: check.name, Status: "ok", LatencyMS: time.Since(start).Milliseconds()}
		if err != nil {
			row.Status = "error"
		} else if len(addresses) == 0 {
			row.Status = "no_address"
		}
		for _, ip := range addresses {
			row.Addresses = append(row.Addresses, ip.String())
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (m *Manager) smartDNSDiagnostics() any {
	view := m.dnsRelayStatus()
	type dnsResource struct {
		CPU             *float64 `json:"cpu_percent"`
		AvailableMemory *uint64  `json:"memory_available"`
		TotalMemory     uint64   `json:"memory_total"`
	}
	device := m.Device()
	return struct {
		Running   bool              `json:"running"`
		Active    string            `json:"active,omitempty"`
		Status    *smartDNSStatus   `json:"status,omitempty"`
		Resources dnsResource       `json:"resources"`
		Main      smartDNSRoute     `json:"main"`
		Protocols map[string]string `json:"protocols"`
	}{view.Running, view.Active, view.Smart, dnsResource{device.CPUPercent, device.MemoryAvailable, device.MemoryTotal},
		func() smartDNSRoute {
			if view.Config.Smart != nil {
				return view.Config.Smart.smartDNSRoute
			}
			return smartDNSRoute{}
		}(),
		func() map[string]string {
			out := map[string]string{}
			if view.Config.Smart != nil {
				for _, server := range view.Config.Smart.Servers {
					out[server.ID] = server.Protocol
				}
			}
			return out
		}()}
}
