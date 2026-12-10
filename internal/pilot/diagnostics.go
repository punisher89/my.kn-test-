package pilot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DiagnosticReport is an explicit export allowlist. Never embed Config, Job,
// Snapshot, logs, or arbitrary error text: they can contain URLs or credentials.
type DiagnosticReport struct {
	HistorySummary DiagnosticHistorySummary `json:"history_summary"`
	HealthFindings []string `json:"health_findings"`
	LastVideo            *VideoMeasurement `json:"last_video_check,omitempty"`
	Resources            DiagnosticResources     `json:"resources"`
	Preflight            RouterPreflight         `json:"preflight"`
	ActiveSearch         *DiagnosticActiveSearch `json:"active_search,omitempty"`
	SchemaVersion        int                     `json:"schema_version"`
	GeneratedAt          time.Time               `json:"generated_at"`
	Version              string                  `json:"version"`
	Platform             string                  `json:"platform"`
	Service              DiagnosticService       `json:"service"`
	Settings             DiagnosticSettings      `json:"settings"`
	Profiles             []DiagnosticProfile     `json:"profiles"`
	Methods              []DiagnosticMethod      `json:"methods"`
	Rules                DiagnosticRules         `json:"rules"`
	Generation           uint64                  `json:"generation"`
	ObservationReadError bool                    `json:"observation_read_error"`
	Storage              []DiagnosticSlot        `json:"storage"`
	Current              []DiagnosticObservation `json:"current"`
	History              []DiagnosticObservation `json:"history"`
	Discovered           []string                `json:"discovered"`
	Notes                []string                `json:"notes"`
}

type DiagnosticResources struct {
	CPUPercent      *float64      `json:"cpu_percent"`
	PilotCPUPercent *float64 `json:"pilot_cpu_percent,omitempty"`
	EngineCPUPercent *float64 `json:"engine_cpu_percent,omitempty"`
	CPUCores        int           `json:"cpu_cores"`
	Load            []float64     `json:"load"`
	MemoryTotal     uint64        `json:"memory_total"`
	MemoryAvailable *uint64       `json:"memory_available"`
	Temperatures    []Temperature `json:"temperatures"`
	BackgroundHold  string        `json:"background_hold,omitempty"`
}
type DiagnosticActiveSearch struct {
	Reason    string      `json:"reason,omitempty"`
	Scope     DomainScope `json:"scope"`
	Stage     string      `json:"stage"`
	Candidate string      `json:"candidate,omitempty"`
	Selected  string      `json:"selected,omitempty"`
	Started   time.Time   `json:"started"`
	Finished  *time.Time  `json:"finished,omitempty"`
	NextAt    *time.Time  `json:"next_at,omitempty"`
	Trials    int         `json:"trials"`
	VideoResponses int   `json:"video_responses,omitempty"`
	VideoBytes int       `json:"video_bytes,omitempty"`
	Queue     int         `json:"queue"`
	Saved     int         `json:"saved_confirmations"`
	HasError  bool        `json:"has_error"`
}
type DiagnosticService struct {
	Mode     string `json:"mode"`
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	Busy     bool   `json:"busy"`
	HasError bool   `json:"has_error"`
}
type DiagnosticSettings struct {
	Active            bool   `json:"active_measurements"`
	FastStart         bool   `json:"fast_start"`
	WAN               string `json:"wan"`
	IPv6              bool   `json:"ipv6"`
	PPE               bool   `json:"ppe"`
	QUIC              bool   `json:"quic"`
	DiscordVoice      bool   `json:"discord_voice"`
	TelegramMTProto  bool   `json:"telegram_mtproto"`
	YouTubeStable    bool   `json:"youtube_stable"`
	Adaptive          bool   `json:"adaptive"`
	Reuse             bool   `json:"reuse"`
	CooldownSeconds   int    `json:"cooldown_seconds"`
	MaxSwitches       int    `json:"max_switches_per_ten_minutes"`
	GlobalMaxSwitches int    `json:"global_max_switches_per_ten_minutes"`
	ProbeLoadGuard    bool   `json:"probe_load_guard"`
	BackgroundOtherDomains bool `json:"background_other_domains"`
	BackgroundPaused bool `json:"background_paused"`
	CatalogRevision   uint64 `json:"catalog_revision"`
}
type DiagnosticCheck struct {
	Finished time.Time `json:"finished"`
	Strategy string `json:"strategy"`
	Running bool `json:"running"`
	Stale bool `json:"stale"`
	Complete bool `json:"complete"`
	Passed bool `json:"passed"`
	Attempts int `json:"attempts"`
	Successful int `json:"successful"`
}

type DiagnosticProfile struct {
	Check *DiagnosticCheck `json:"last_https_check,omitempty"`
	ID       string   `json:"id"`
	Domains  []string `json:"domains"`
	Strategy string   `json:"strategy"`
}
type DiagnosticMethod struct {
	ID     string `json:"id"`
	Family string `json:"family"`
}
type DiagnosticPin struct {
	Host     string `json:"host"`
	Strategy string `json:"strategy"`
	TLS      string `json:"tls"`
	Family   string `json:"family"`
	Port     int    `json:"port"`
}
type DiagnosticRules struct {
	Pins       []DiagnosticPin `json:"pins"`
	Paused     []string        `json:"paused_domains"`
	Exclusions []string        `json:"exclusions"`
}
type DiagnosticSlot struct {
	Slot       int    `json:"slot"`
	State      string `json:"state"`
	Generation uint64 `json:"generation"`
	Records    int    `json:"records"`
	Events     int    `json:"events"`
}
type DiagnosticObservation struct {
	Applied       string `json:"applied_strategy,omitempty"`
	Measured      bool   `json:"https_measured,omitempty"`
	EventCount    int64  `json:"event_count"`
	FirstUpdated  int64  `json:"first_updated"`
	Group         string `json:"group"`
	Box           string `json:"box"`
	Host          string `json:"host"`
	TLS           string `json:"tls"`
	Family        string `json:"family"`
	Network       string `json:"network"`
	Port          int    `json:"port"`
	Strategy      string `json:"observed_strategy"`
	StrategyKnown bool   `json:"observed_strategy_known"`
	Status        string `json:"observed_status"`
	Reason        string `json:"reason"`
	Symptom       string `json:"symptom"`
	Origin        string `json:"origin"`
	Updated       int64  `json:"updated"`
	Pinned        string `json:"pinned,omitempty"`
	Paused        bool   `json:"paused"`
	LastSwitch    int64  `json:"last_switch"`
	WindowStart   int64  `json:"window_start"`
	Switches      int    `json:"switches"`
	HoldUntil     int64  `json:"recorded_hold_until"`
	HoldReason    string `json:"recorded_hold_reason"`
}

func diagnosticObservation(r AdaptiveHost, s Snapshot, now int64, history bool) DiagnosticObservation {
	b := boxContext(r)
	_, known := strategyFor(s.Config, r.Strategy)
	d := DiagnosticObservation{
		EventCount: r.EventCount, FirstUpdated: r.FirstUpdated, Group: r.Group, Box: b.ID, Host: r.Host, TLS: b.TLS, Family: b.Family, Network: r.Network, Port: r.Port,
		Applied: r.Applied, Measured: r.Measured, Strategy: r.Strategy, StrategyKnown: known, Status: r.Status, Reason: r.Status,
		Symptom: r.Symptom, Origin: r.Origin, Updated: r.Updated,
		LastSwitch: r.LastSwitch, WindowStart: r.WindowStart, Switches: r.Switches,
		HoldUntil: r.HoldUntil, HoldReason: r.HoldReason,
	}
	if history {
		if r.Status == "held" {
			d.Reason = r.HoldReason
		}
		return d
	}
	d.Pinned, d.Paused = r.Pinned, r.Paused
	switch {
	case r.Paused:
		d.Reason = "paused"
	case r.Pinned != "" && r.Pinned != r.Strategy:
		d.Reason = "pinned_pending"
	case !s.Running:
		d.Reason = "service_stopped"
	case r.Pinned != "":
		d.Reason = "pinned"
	case !s.Config.Adaptive:
		d.Reason = "adaptive_disabled"
	case r.Applied != "" && r.Applied != r.Strategy:
		d.Reason = "awaiting_new_connections"
	case r.Measured:
		d.Reason = "https_confirmed"
	case r.Applied == "" && r.HoldUntil > now && (r.HoldReason == "cooldown" || r.HoldReason == "limit"):
		d.Reason = r.HoldReason
	}
	return d
}

func (m *Manager) Diagnostics() DiagnosticReport {
	s := m.Snapshot()
	now := time.Now().UTC()
	a := ReadAdaptive(s.Config)
	d := DiagnosticReport{
		LastVideo: s.LastVideo, SchemaVersion: 1, GeneratedAt: now, Version: s.Version, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Preflight: m.Preflight(),
		Service:  DiagnosticService{Mode: s.Mode, Enabled: s.Config.Enabled, Running: s.Running, Busy: s.Busy, HasError: s.Error != ""},
		Settings: DiagnosticSettings{Active: s.Config.AdaptiveActive, FastStart: s.Config.AdaptiveFastStart, GlobalMaxSwitches: s.Config.AdaptiveGlobalMaxSwitches, ProbeLoadGuard: s.Config.ProbeLoadGuard, BackgroundOtherDomains: s.Config.BackgroundOtherDomains, BackgroundPaused: s.Config.BackgroundPaused, WAN: s.Config.WAN, IPv6: s.Config.IPv6, PPE: s.Config.PPE, QUIC: s.Config.QUIC, DiscordVoice: s.Config.DiscordVoice, TelegramMTProto: s.Config.TelegramMTProto, YouTubeStable: s.Config.YouTubeStable, Adaptive: s.Config.Adaptive, Reuse: s.Config.AdaptiveReuse, CooldownSeconds: s.Config.AdaptiveCooldownSeconds, MaxSwitches: s.Config.AdaptiveMaxSwitches, CatalogRevision: s.Config.CatalogRevision},
		Profiles: []DiagnosticProfile{}, Methods: []DiagnosticMethod{},
		Rules:      DiagnosticRules{Pins: []DiagnosticPin{}, Paused: append([]string{}, s.Config.PausedDomains...), Exclusions: append([]string{}, s.Config.Exclusions...)},
		Generation: a.Generation, ObservationReadError: a.Error != "", Storage: []DiagnosticSlot{},
		Current: []DiagnosticObservation{}, History: []DiagnosticObservation{}, Discovered: append([]string{}, a.Discovered...),
		Notes: []string{
			"Файл содержит домены, имя WAN-интерфейса и историю соединений; он не анонимный. Пароли, токены, журналы, контрольные URL и свободный текст ошибок исключены.",
			"Снимок всех сохранённых контекстов, независимо от фильтров панели. Выгрузка не запускает пробы, не перезапускает движок и не меняет firewall.",
			"Наблюдения и файлы проверяются при возможной записи движком. История ограничена сохранёнными событиями и не является полным журналом трафика.",
			"connected означает наблюдаемую передачу данных, без проверки содержимого HTTPS, видео и голоса. Окончание паузы разрешает смену после новых сбоев; таймер сам подбор не запускает.",
			"reason описывает действующее правило или сохранённый результат. Причины в history относятся к прошлым событиям; recorded_hold_until может быть в прошлом. Пустые новые файлы имеют статус invalid_or_incomplete.",
		},
	}
	device := m.Device()
	hold := ""
	switch s.BackgroundHold {
	case holdMemory:
		hold = "memory"
	case holdCPU:
		hold = "cpu"
	case holdByUser:
		hold = "user"
	case holdLoad:
		hold = "load"
	}
	d.Resources = DiagnosticResources{CPUPercent: device.CPUPercent, PilotCPUPercent: device.PilotCPUPercent, EngineCPUPercent: device.EngineCPUPercent, CPUCores: device.CPUCores, Load: device.Load, MemoryTotal: device.MemoryTotal, MemoryAvailable: device.MemoryAvailable, Temperatures: device.Temperatures, BackgroundHold: hold}
	if j := s.DomainJob; j != nil && j.Scope.valid() {
		stage := "unknown"
		for _, known := range []string{"direct", "search", "confirm", "applied", "verified", "unmeasured", "exhausted", "waiting", "cancelled", "error"} {
			if j.Stage == known {
				stage = known
			}
		}
		candidate, selected := "", ""
		if _, ok := strategyFor(s.Config, j.Candidate); ok {
			candidate = j.Candidate
		}
		if _, ok := strategyFor(s.Config, j.Selected); ok {
			selected = j.Selected
		}
		d.ActiveSearch = &DiagnosticActiveSearch{Scope: j.Scope, Stage: stage, Candidate: candidate, Selected: selected, Started: j.Started, Finished: j.Finished, NextAt: j.NextAt, Trials: len(j.Trials), Queue: s.DomainQueue, Saved: s.VerifiedDomains, HasError: j.Error != ""}
		d.ActiveSearch.Reason = activeReasonCode(j.Reason)
		if isYouTubeCDNHost(j.Scope.Host) {
			for _, trial := range j.Trials {
				for _, probe := range trial.Results {
					if probe.Status != 0 {
						d.ActiveSearch.VideoResponses++
					}
					d.ActiveSearch.VideoBytes += probe.VideoBytes
				}
			}
		}
	}
	for _, p := range s.Config.Profiles {
		profile := DiagnosticProfile{ID: p.ID, Domains: append([]string{}, p.Domains...), Strategy: p.Strategy}
		if r, ok := s.Checks[p.ID]; ok {
			summary := DiagnosticCheck{Finished: r.Finished, Strategy: r.Strategy, Running: r.Running, Stale: r.Stale, Complete: r.Complete, Passed: r.Passed, Attempts: len(r.Results)}
			for _, probe := range r.Results {
				if probe.OK {
					summary.Successful++
				}
			}
			profile.Check = &summary
		}
		d.Profiles = append(d.Profiles, profile)
	}
	for _, method := range s.Strategies {
		d.Methods = append(d.Methods, DiagnosticMethod{ID: method.ID, Family: StrategyFamily(method)})
	}
	for _, pin := range s.Config.DomainPins {
		d.Rules.Pins = append(d.Rules.Pins, DiagnosticPin{Host: pin.Host, Strategy: pin.Strategy, TLS: pin.TLS, Family: pin.Family, Port: pin.Port})
	}
	for _, r := range a.Hosts {
		d.Current = append(d.Current, diagnosticObservation(r, s, now.Unix(), false))
	}
	for _, r := range a.History {
		d.History = append(d.History, diagnosticObservation(r, s, now.Unix(), true))
	}
	for slot := 0; slot < 2; slot++ {
		generation, records, events, err := readAdaptiveSlot(filepath.Join(s.Config.RuntimeDir, fmt.Sprintf("state%d.tsv", slot)))
		check := DiagnosticSlot{Slot: slot, State: "valid", Generation: generation, Records: len(records), Events: len(events)}
		var pathError *os.PathError
		if os.IsNotExist(err) {
			check.State = "missing"
		} else if errors.As(err, &pathError) {
			check.State = "unreadable"
		} else if err != nil {
			check.State = "invalid_or_incomplete"
		}
		d.Storage = append(d.Storage, check)
	}
	d.HistorySummary = summarizeDiagnosticHistory(d.History, now.Unix())
	d.HealthFindings = diagnosticHealthFindings(d, now.Unix())
	return d
}
