package pilot

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type DomainSearch struct {
	CandidateIndex int         `json:"candidate_index"`
	CandidateTotal int         `json:"candidate_total"`
	Scope          DomainScope `json:"scope"`
	Stage          string      `json:"stage"`
	Started        time.Time   `json:"started"`
	Finished       *time.Time  `json:"finished,omitempty"`
	NextAt         *time.Time  `json:"next_at,omitempty"`
	Candidate      string      `json:"candidate,omitempty"`
	Selected       string      `json:"selected,omitempty"`
	Error          string      `json:"error,omitempty"`
	Reason         string      `json:"reason,omitempty"`
	Trials         []Trial     `json:"trials"`
}
type domainTask struct {
	Cursor          int
	Pool            []string
	Fingerprint     string
	Scope           DomainScope
	Signal, Handled int64
	Next            time.Time
	Attempted       time.Time
	ProofFailures   int
	RetryRounds     int
	CycleStarted    time.Time
	FreshPending    bool
	FreshCycle      bool
	Network         string
	Manual          bool // explicit user queue item, not subject to automatic scope filtering
}

// Stable codes are safe to include in exported diagnostics; raw probe errors
// can contain private URLs and must stay in the authenticated local report.
func activeReasonCode(reason string) string {
	switch reason {
	case "resources", "execution_unconfirmed", "http_response", "dns", "certificate", "client_hello", "probe_unmeasured", "video_url_required", "video_scope", "video_source", "video_response", "video_mismatch", "client_hello_missing", "mixed_direct", "time_slice", "switch_budget":
		return reason
	}
	return ""
}

func activeProbeReason(r ProbeResult) string {
	if r.Status != 0 {
		return "http_response"
	}
	message := strings.ToLower(r.Error)
	if strings.Contains(message, "dns:") || strings.Contains(message, "no such host") {
		return "dns"
	}
	if strings.Contains(message, "certificate") || strings.Contains(message, "x509:") {
		return "certificate"
	}
	if strings.Contains(message, "clienthello") {
		return "client_hello"
	}
	return "probe_unmeasured"
}

type activeEvidence struct {
	Result   ProbeResult
	Executed bool
	Local    bool
	Reason   string
	VideoDigest [sha256.Size]byte
}
type activeProbeFunc func(context.Context, Config, DomainScope, Target, string) activeEvidence

func domainTarget(c Config, s DomainScope) Target {
	for _, p := range c.Profiles {
		for _, target := range p.Targets {
			u, err := url.Parse(target.URL)
			if err == nil && u.Hostname() == s.Host && ((s.Port == 443 && (u.Port() == "" || u.Port() == "443")) || u.Port() == fmt.Sprint(s.Port)) {
				return target
			}
		}
	}
	host := s.Host
	if s.Port != 443 {
		host = net.JoinHostPort(host, fmt.Sprint(s.Port))
	}
	return Target{URL: "https://" + host + "/", Status: 200}
}
func activeLocalError(result ProbeResult) bool {
	// HTTP/auth/rate-limit/body errors, DNS and certificate failures do not
	// establish a DPI failure. No method is rewarded for a 403/451 response.
	if result.OK {
		return false
	}
	if result.Status != 0 {
		return true
	}
	text := strings.ToLower(result.Error)
	for _, part := range []string{"dns:", "непубличный", "no such host", "certificate", "x509:", "operation not permitted", "network is unreachable", "cannot assign requested address", "address family not supported", "protocol not available", "no such device", "permission denied"} {
		if strings.Contains(text, part) {
			return true
		}
	}
	return false
}
func (m *Manager) activeProbe(ctx context.Context, c Config, s DomainScope, target Target, id string, videoURL *url.URL) activeEvidence {
	if m.activeProbeHook != nil {
		return m.activeProbeHook(ctx, c, s, target, id)
	}
	direct := id == "direct"
	if m.activeHello == nil {
		return activeEvidence{Local: true, Result: ProbeResult{Error: "Нет формы ошибочного ClientHello"}}
	}
	sample := *m.activeHello
	if time.Now().Unix()-sample.At > 600 {
		return activeEvidence{Local: true, Result: ProbeResult{Error: "ClientHello клиента устарел; применение остановлено"}}
	}
	start := time.Now()
	prepare := func() (string, error) {
		if direct {
			return "", nil
		}
		return trialCommand(c, s, id)
	}
	nonce, err := prepare()
	if err != nil {
		return activeEvidence{Local: true, Result: ProbeResult{Error: err.Error()}}
	}
	err = probeClientHello(ctx, c, sample, direct)
	executed := direct || trialProof(c, s, id, nonce)
	if err != nil {
		result := ProbeResult{URL: target.URL, TLS: map[string]string{"tls12": "1.2", "tls13": "1.3"}[s.TLS], Family: map[string]string{"ipv4": "tcp4", "ipv6": "tcp6"}[s.Family], Direct: direct, Peer: sample.Peer, Error: "ClientHello клиента: " + err.Error(), DurationMS: time.Since(start).Milliseconds()}
		return activeEvidence{Result: result, Executed: executed, Local: errors.Is(err, errHelloUnmeasured) || activeLocalError(result)}
	}
	if !executed {
		return activeEvidence{Result: ProbeResult{URL: target.URL, ClientHello: true, Peer: sample.Peer, Error: "Нет подтверждения исполнения пробы ClientHello"}}
	}
	nonce, err = prepare()
	if err != nil {
		return activeEvidence{Local: true, Result: ProbeResult{Error: err.Error()}}
	}
	version := uint16(tls.VersionTLS13)
	if s.TLS == "tls12" {
		version = tls.VersionTLS12
	}
	family := "tcp4"
	if s.Family == "ipv6" {
		family = "tcp6"
	}
	prober := HTTPProber{MarkDirect: true, TrialMark: !direct, Interface: c.WAN, PinnedIP: sample.Peer}
	timeout := time.Duration(c.TimeoutSeconds) * time.Second
	if videoURL != nil {
		video := probeVideoFragment(ctx, videoURL, prober, family, version, version, min(timeout, videoProbeTimeout), direct)
		result := ProbeResult{URL: target.URL, TLS: map[string]string{"tls12": "1.2", "tls13": "1.3"}[s.TLS], Family: family, Direct: direct,
			ClientHello: true, Peer: sample.Peer, OK: video.OK, Status: video.Status, VideoBytes: video.Bytes,
			DurationMS: time.Since(start).Milliseconds(), Error: video.Error}
		reason := ""
		if video.local && !video.OK {
			reason = "video_response"
		}
		return activeEvidence{Result: result, Executed: direct || trialProof(c, s, id, nonce), Local: video.local, Reason: reason, VideoDigest: video.digest}
	}
	result := prober.probe(ctx, target, family, version, timeout, direct)
	result.ClientHello = true
	result.Peer = sample.Peer
	result.DurationMS = time.Since(start).Milliseconds()
	return activeEvidence{Result: result, Executed: direct || trialProof(c, s, id, nonce), Local: activeLocalError(result)}
}
func (m *Manager) domainStage(stage, id string) {
	m.mu.Lock()
	m.domainJob.Stage = stage
	m.domainJob.Candidate = id
	m.mu.Unlock()
}
func (m *Manager) domainReason(reason string) {
	m.mu.Lock()
	m.domainJob.Reason = activeReasonCode(reason)
	m.mu.Unlock()
}
func (m *Manager) domainRecord(phase, id string, results []ProbeResult, passed bool, message string) {
	m.mu.Lock()
	m.domainJob.Trials = append(m.domainJob.Trials, Trial{Strategy: phase + ":" + id, Passed: passed, Results: append([]ProbeResult{}, results...), Error: message})
	m.mu.Unlock()
}
func (m *Manager) domainFinish(stage, selected, message string, next time.Time) {
	now := time.Now().UTC()
	m.mu.Lock()
	m.domainJob.Stage = stage
	m.domainJob.Selected = selected
	m.domainJob.Error = message
	m.domainJob.Finished = &now
	if !next.IsZero() {
		t := next.UTC()
		m.domainJob.NextAt = &t
	}
	job := *m.domainJob
	m.mu.Unlock()
	if err := WriteJSON(filepath.Join(filepath.Dir(m.path), "last-domain-search.json"), job); err != nil {
		m.log.Add("Отчёт автоподбора: " + err.Error())
	}
	m.log.Add("Автоподбор " + job.Scope.Host + " " + job.Scope.TLS + " " + job.Scope.Family + ": " + stage + " " + selected)
	if isYouTubeCDNHost(job.Scope.Host) {
		m.log.Add(fmt.Sprintf("Googlevideo %s: %s (%s); %s", job.Scope.Host, stage, job.Reason, message))
	}
}
func (m *Manager) searchDomain(ctx context.Context, c Config, s DomainScope) (string, time.Time) {
	retry := time.Now().Add(10 * time.Minute)
	defer func() {
		if err := atomicControl(filepath.Join(c.RuntimeDir, "probe-command.tsv"), "PILOT_TRIAL1\n"); err != nil {
			m.log.Add("Не удалось очистить пробную команду; проба истечёт автоматически: " + err.Error())
		}
	}()
	finish := func(stage, selected, message string, next time.Time) (string, time.Time) {
		m.domainFinish(stage, selected, message, next)
		return stage, next
	}
	task := m.domainTasks[s]
	if task == nil {
		task = &domainTask{Scope: s}
	}
	fingerprint := domainFingerprint(c, s)
	if task.Fingerprint != fingerprint {
		task.Pool = nil
		task.Cursor = 0
		task.ProofFailures = 0
		task.RetryRounds = 0
		task.CycleStarted = time.Time{}
		task.FreshPending = false
		task.FreshCycle = false
		task.Fingerprint = fingerprint
	}
	task.beginRetryCycle(time.Now())
	videoScope := isYouTubeCDNHost(s.Host)
	var videoCache *videoSourceCache
	interrupted := func() (string, time.Time) {
		if errors.Is(context.Cause(ctx), errForegroundPriority) {
			return finish("waiting", "", "Пауза для ручной операции; поиск продолжится", time.Now())
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			m.domainReason("time_slice")
			return finish("waiting", "", "Отрезок поиска завершён по времени; очередь продолжит с текущего кандидата", time.Now().Add(time.Minute))
		}
		return finish("cancelled", "", "Поиск отменён", time.Time{})
	}
	notMeasured := func(message string) (string, time.Time) {
		m.mu.Lock()
		reason := m.domainJob.Reason
		m.mu.Unlock()
		if reason == "resources" {
			return finish("waiting", "", message, time.Now().Add(30*time.Second))
		}
		if reason == "execution_unconfirmed" {
			// Retry this same candidate, with bounded backoff. A temporary lack
			// of engine proof must not hold the entire search for 15 minutes.
			task.ProofFailures++
			delay := 30 * time.Second
			for i := 1; i < task.ProofFailures && delay < 5*time.Minute; i++ {
				delay *= 2
			}
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			return finish("unmeasured", "", message, time.Now().Add(delay))
		}
		if reason == "video_source" && videoCache != nil {
			return finish("unmeasured", "", message, videoCache.retryAt)
		}
		if reason == "client_hello" || videoScope {
			return finish("unmeasured", "", message, time.Now().Add(time.Minute))
		}
		return finish("unmeasured", "", message, time.Now().Add(15*time.Minute))
	}
	if until := m.domainBudget(c, s, time.Now().Unix()); until > 0 {
		m.domainReason("switch_budget")
		next := time.Unix(until, 0)
		return finish("waiting", "", "Достигнут лимит применения; пробные подключения не запускаются", next)
	}
	if stableYouTubeHost(c, s.Host) {
		m.domainReason("video_url_required")
		return finish("unmeasured", "", "YouTube закреплён в стабильном режиме", time.Time{})
	}
	if videoScope && s.Port != 443 {
		m.domainReason("video_scope")
		return finish("unmeasured", "", "Проверка видеопотока Googlevideo доступна на порту 443", time.Now().Add(5*time.Minute))
	}
	if videoScope && !m.backgroundAllowed(c) {
		m.domainReason("resources")
		return notMeasured("Поиск ждёт свободных ресурсов роутера")
	}
	if m.activeProbeHook == nil {
		sample, err := readHelloSample(c, s)
		if err != nil {
			m.domainReason("client_hello_missing")
			if videoScope {
				return notMeasured(err.Error())
			}
			return finish("unmeasured", "", err.Error(), time.Now().Add(5*time.Minute))
		}
		m.activeHello = &sample
		defer func() { m.activeHello = nil }()
	}
	var videoURL *url.URL
	var videoDigest [sha256.Size]byte
	if videoScope {
		now := time.Now()
		manual := m.videoManual
		if s.Family == "ipv4" && manual.url != nil && manual.wan == c.WAN && s.Host == manual.url.Hostname() && now.Before(manual.until) {
			if valid, err := parseVideoURL(manual.url.String(), now.Add(65*time.Second)); err == nil {
				videoURL, videoDigest = valid, manual.digest
			}
		}
		if videoURL == nil {
			family, index := "tcp4", 0
			if s.Family == "ipv6" {
				family, index = "tcp6", 1
			}
			cache := &m.videoSources[index]
			previous := cache.url
			source, err := m.cachedVideoSource(ctx, cache, c.WAN, family, now)
			if ctx.Err() != nil {
				return interrupted()
			}
			if err != nil {
				videoCache = cache
				m.domainReason("video_source")
				return notMeasured(err.Error() + "; прежний метод сохранён")
			}
			if source != previous {
				m.log.Add("Googlevideo: обновлён временный адрес тестового видео для " + s.Family)
			}
			videoCache = cache
			// Confirm the affected host and observed peer, never a different box.
			// Rejection by this CDN node is inconclusive, regardless of method.
			scoped := *source
			scoped.Host = s.Host
			videoURL = &scoped
		}
	}

	target := domainTarget(c, s)
	if videoScope {
		target = Target{URL: "https://" + s.Host + "/videoplayback", Status: http.StatusPartialContent}
	}
	check := func(id, phase string, attempts int) (bool, bool, string) {
		m.domainStage(phase, id)
		results := []ProbeResult{}
		passed := true
		measured := true
		message := ""
		for i := 1; i <= attempts; i++ {
			if ctx.Err() != nil {
				measured = false
				passed = false
				message = "Поиск отменён или исчерпал время"
				break
			}
			if !m.backgroundAllowed(c) {
				m.domainReason("resources")
				measured = false
				passed = false
				message = "Поиск ждёт свободных ресурсов роутера"
				break
			}
			// Keep the baseline bounded without reducing the confirmation budget of other candidates.
			// Two direct successes are still required; mixed results retain the previous method.
			probeCtx := ctx
			cancelProbe := func() {}
			if videoScope {
				probeCtx, cancelProbe = context.WithTimeout(ctx, min(5*time.Second, time.Duration(c.TimeoutSeconds)*time.Second))
			} else if id == "direct" {
				probeCtx, cancelProbe = context.WithTimeout(ctx, min(4*time.Second, time.Duration(c.TimeoutSeconds)*time.Second))
			}
			evidence := m.activeProbe(probeCtx, c, s, target, id, videoURL)
			cancelProbe()
			if videoScope {
				if videoURLRejected(evidence.Result.Status) {
					if videoCache != nil {
						videoCache.url = nil
					} else {
						m.videoManual = manualVideoSource{}
					}
					evidence.Local = true
					evidence.Reason = "video_source"
					evidence.Result.OK = false
					evidence.Result.Error = fmt.Sprintf("CDN отклонил временный адрес (HTTP %d); запланировано его обновление", evidence.Result.Status)
				}
				if evidence.Result.OK {
					switch {
					case evidence.Result.Status != http.StatusPartialContent || evidence.Result.VideoBytes != videoProbeLimit || evidence.VideoDigest == ([sha256.Size]byte{}):
						evidence.Reason = "video_response"
						evidence.Result.Error = "нет полного контрольного видеофрагмента"
					case evidence.Executed && videoDigest != ([sha256.Size]byte{}) && videoDigest != evidence.VideoDigest:
						evidence.Reason = "video_mismatch"
						evidence.Result.Error = "контрольные видеофрагменты различаются; метод сохранён"
					case evidence.Executed:
						videoDigest = evidence.VideoDigest
					}
					if evidence.Result.Error != "" {
						evidence.Result.OK = false
						evidence.Local = true
					}
				}
			}
			evidence.Result.Attempt = i
			results = append(results, evidence.Result)
			if evidence.Local && !evidence.Result.OK {
				reason := evidence.Reason
				if reason == "" {
					reason = activeProbeReason(evidence.Result)
				}
				m.domainReason(reason)
				measured = false
				passed = false
				message = "Проба не измеряет обход: " + evidence.Result.Error
				break
			}
			if !evidence.Executed {
				m.domainReason("execution_unconfirmed")
				measured = false
				passed = false
				message = "Движок не подтвердил исполнение пробного метода"
				break
			}
			if id != "direct" {
				task.ProofFailures = 0
			}
			if !evidence.Result.OK {
				if phase == "search" {
					continue
				}
				passed = false
				if phase != "direct" {
					break
				}
			}
			if phase == "search" {
				break
			}
		}
		if phase == "search" {
			passed = measured && len(results) > 0 && results[len(results)-1].OK
		} else if len(results) != attempts {
			passed = false
		}
		m.domainRecord(phase, id, results, passed, message)
		return passed, measured, message
	}
	direct, measured, message := check("direct", "direct", 2)
	if ctx.Err() != nil {
		return interrupted()
	}
	if !measured {
		if ctx.Err() != nil {
			return interrupted()
		}
		return notMeasured(message)
	}
	if direct {
		if videoScope {
			return finish("verified", "", "Прямые пробы загрузили одинаковый видеофрагмент; рабочий метод сохранён", time.Time{})
		}
		if err := m.commitDomain(c, s, "none"); err != nil {
			return finish("error", "", err.Error(), retry)
		}
		return finish("applied", "none", "Две прямые HTTPS-пробы прошли", time.Time{})
	}
	// A mixed direct result is a transient or ambiguous line, not proof that a
	// different strategy is needed. Keep serving the previous live method.
	m.mu.Lock()
	baseline := append([]ProbeResult{}, m.domainJob.Trials[0].Results...)
	m.mu.Unlock()
	for _, r := range baseline {
		if r.OK {
			m.domainReason("mixed_direct")
			return finish("unmeasured", "", "Прямые пробы расходятся; рабочий метод сохранён", time.Now().Add(time.Minute))
		}
	}
	p := profileForDomain(c, s.Host)
	p.Domains = []string{s.Host}
	p.Targets = []Target{target}
	if len(task.Pool) == 0 {
		var candidates []Strategy
		if task.FreshCycle {
			// A fresh cycle deliberately ignores learned ranking, not the safety checks.
			candidates = StrategiesFor(c)
		} else {
			candidates = tuningStrategies(c, p, ReadAdaptive(c), time.Now().Unix())
		}
		for _, candidate := range candidates {
			if candidate.ID != "none" {
				task.Pool = append(task.Pool, candidate.ID)
			}
		}
	}
	for index := task.Cursor; index < len(task.Pool); index++ {
		candidate, exists := strategyFor(c, task.Pool[index])
		if !exists {
			task.Cursor = index + 1
			continue
		}
		task.Cursor = index
		m.mu.Lock()
		m.domainJob.CandidateIndex = index + 1
		m.domainJob.CandidateTotal = len(task.Pool)
		m.mu.Unlock()
		if ctx.Err() != nil {
			return interrupted()
		}
		passed, measured, message := check(candidate.ID, "search", 2)
		if ctx.Err() != nil {
			return interrupted()
		}
		if !measured {
			if ctx.Err() != nil {
				return interrupted()
			}
			return notMeasured(message)
		}
		if !passed {
			task.Cursor = index + 1
			continue
		}
		attempts := c.Attempts
		if attempts < 2 {
			attempts = 2
		}
		confirmed, measured, message := check(candidate.ID, "confirm", attempts)
		if ctx.Err() != nil {
			return interrupted()
		}
		if !measured {
			if ctx.Err() != nil {
				return interrupted()
			}
			return notMeasured(message)
		}
		if !confirmed {
			task.Cursor = index + 1
			continue
		}
		if !m.backend.Running() {
			return finish("error", "", "Движок остановился до применения", retry)
		}
		if err := m.commitDomain(c, s, candidate.ID); err != nil {
			return finish("error", "", err.Error(), retry)
		}
		task.Cursor = 0
		task.Pool = nil
		message = "HTTPS подтверждён отдельными соединениями"
		if videoScope {
			message = fmt.Sprintf("Подтверждено загрузкой 64 КиБ видео в %d отдельных соединениях", attempts)
		}
		return finish("applied", candidate.ID, message, time.Time{})
	}
	next := task.scheduleBoxRetry(time.Now())
	message = "Все доступные методы проверены; прежний метод сохранён. Повтор запланирован"
	if task.FreshPending {
		message = "Три полных перебора без результата. После паузы начнётся новый цикл без учёта старого ранжирования; рабочий метод сохранён"
	}
	return finish("exhausted", "", message, next)
}

func (m *Manager) watchActive(ctx context.Context) {
    // Domain history and priority calculations are heavyweight on dual-core
    // routers. Ten seconds is enough for background discovery; active probes
    // are still scheduled sequentially and manual endpoint requests are not
    // blocked by this polling cadence.
    ticker := time.NewTicker(10 * time.Second)
 var lastRun time.Time
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
   now:=time.Now()
   if m.Config().Lightweight && now.Sub(lastRun)<30*time.Second {continue}
   lastRun=now
			m.activeTick(ctx)
		}
	}
}

// Configured services are always eligible for automatic recovery. Sites
// discovered from unrelated browsing require explicit opt-in to prevent a
// flood of expensive TLS probes on small Keenetic CPUs.
func autoSearchEligible(c Config, s DomainScope, manual bool) bool {
    return manual || c.BackgroundOtherDomains || servicePriority(c,s)==0
}

func servicePriority(c Config, s DomainScope) int {
	for _, p := range c.Profiles {
		for _, domain := range p.Domains {
			if hostMatches(s.Host, domain) {
				return 0
			}
		}
	}
	return 1
}
// Only recheck recent unresolved observations in the same live route context.
// History is evidence, never a reason to reapply an old method.
const boxRetryLifetime = 24 * time.Hour

func boxRetryDelay(round int) time.Duration {
	switch {
	case round <= 1:
		return 10 * time.Minute
	case round == 2:
		return 30 * time.Minute
	default:
		return time.Hour
	}
}

const boxFreshCycleInterval = 4 * time.Hour
const boxMaxFailedRounds = 3

// Clear only the transient search state. Never delete observations, pins or
// verified live plans, and never bypass proof or resource guards.
func (t *domainTask) beginRetryCycle(now time.Time) {
	if t.FreshPending {
		t.FreshPending = false
		t.FreshCycle = true
		t.RetryRounds = 0
		t.ProofFailures = 0
		t.Cursor = 0
		t.Pool = nil
		t.CycleStarted = now
	}
	if t.CycleStarted.IsZero() || now.Before(t.CycleStarted) {
		t.CycleStarted = now
	}
}

func (t *domainTask) scheduleBoxRetry(now time.Time) time.Time {
	t.Cursor = 0
	t.Pool = nil
	t.RetryRounds++
	next := now.Add(boxRetryDelay(t.RetryRounds))
	if t.RetryRounds >= boxMaxFailedRounds {
		t.FreshPending = true
		// Keep the one-hour minimum and allow a new cycle no sooner than
		// four hours from the start of the current cycle.
		if earliest := t.CycleStarted.Add(boxFreshCycleInterval); earliest.After(next) {
			next = earliest
		}
	}
	return next
}

func boxRetryOutcomes(data AdaptiveSnapshot, c Config, now time.Time, live func(DomainScope) string) map[DomainScope]AdaptiveHost {
	out := map[DomainScope]AdaptiveHost{}
	methods := map[DomainScope]string{}
	observe := func(r AdaptiveHost, history bool) {
		if (r.Status != "failed" && r.Status != "connected") || r.Network != c.WAN ||
			r.Updated <= 0 || r.Updated > now.Unix() || now.Unix()-r.Updated >= int64(boxRetryLifetime/time.Second) {
			return
		}
		tls, family := observationProtocol(r.Group)
		s := DomainScope{r.Host, tls, family, r.Port}
		if !s.valid() || !autoSearchEligible(c, s, false) || stableYouTubeHost(c, s.Host) ||
			c.excludedBy(s.Host) != "" || c.pinFor(s.Host, s.TLS, s.Family, s.Port) != "" ||
			(s.Family == "ipv6" && !c.IPv6) {
			return
		}
		id, ok := methods[s]
		if !ok { id = live(s); methods[s] = id }
		if r.Strategy != id { return }
		old, ok := out[s]
		if !ok || r.Updated > old.Updated || (history && r.Updated == old.Updated) {
			out[s] = r
		}
	}
	for _, r := range data.Hosts { observe(r, false) }
	for _, r := range data.History { observe(r, true) }
	return out
}

// Called under op. Publish only a small immutable queue snapshot to the panel.
func (m *Manager) publishDomainRetryView(c Config) {
 view := map[DomainScope]int64{}
 now := time.Now().Unix()
 for s,t := range m.domainTasks {
  if t.Signal<=t.Handled || now-t.Signal>=int64(boxRetryLifetime/time.Second) || (t.Network!="" && t.Network!=c.WAN) ||
   !autoSearchEligible(c,s,t.Manual) || stableYouTubeHost(c,s.Host) || c.excludedBy(s.Host)!="" ||
   c.pinFor(s.Host,s.TLS,s.Family,s.Port)!="" || (s.Family=="ipv6"&&!c.IPv6) {continue}
  next:=now
  if !t.Next.IsZero() && t.Next.Unix()>now {next=t.Next.Unix()}
  view[s]=next
 }
 m.mu.Lock()
 m.domainRetryView=view
 m.mu.Unlock()
}

func (m *Manager) activeTick(parent context.Context) {
	if m.manualPending.Load()>0 || m.updateRequested.Load() {
		return
	}
	if !m.op.TryLock() {
		return
	}
	defer m.op.Unlock()
	if m.manualPending.Load()>0 || m.updateRequested.Load() {
		return
	}
	c := m.Config()
	if m.backend.Kind() != "router" || !c.Enabled || !c.Adaptive || !c.AdaptiveActive || !m.backend.Running() {
		return
	}
	// Avoid scanning hundreds of captured connections, and do not launch
	// more full HTTPS probes while the router is already CPU-bound.
	// A manual check remains available; the running nfqws2 is unaffected.
	defer m.publishDomainRetryView(c)
	if !m.backgroundAllowed(c) {
		return
	}
	if err := m.syncDomainPlans(c); err != nil {
		m.log.Add("Подтверждённые методы: " + err.Error())
		return
	}
	// The scheduler consumes recorded events only. Build the dashboard views on demand.
	data := readAdaptiveState(c)
	now := time.Now()
	latest := map[DomainScope]int64{}
	// This cache lives for a single tick only. Config is immutable under op,
	// and a changed profile is therefore visible on the next scheduler tick.
	priorities := map[string]int{}
	priority := func(s DomainScope) int {
		if p, ok := priorities[s.Host]; ok { return p }
		p := servicePriority(c, s)
		priorities[s.Host] = p
		return p
	}
	eligible := func(s DomainScope, manual bool) bool {
		return manual || c.BackgroundOtherDomains || priority(s) == 0
	}
	outcomes := boxRetryOutcomes(data, c, now, func(s DomainScope) string {
		if plan, ok := m.planFor(c, s); ok { return plan.Strategy }
		return profileForDomain(c, s.Host).Strategy
	})
	for s, r := range outcomes {
		if r.Status == "failed" { latest[s] = r.Updated }
	}
	if m.domainTasks == nil {
        m.domainTasks = map[DomainScope]*domainTask{}
    }
    // On upgrade, old queued unknown sites are discarded unless manually
    // queued or broad search was explicitly enabled. This is memory-only;
    // saved strategies, pinned methods and live nfqws2 remain unchanged.
    if !c.BackgroundOtherDomains {
        for s, task := range m.domainTasks {
            if !eligible(s,task.Manual) {
                delete(m.domainTasks,s)
            }
        }
    }
	scopes := make([]DomainScope, 0, len(latest))
	for s := range latest {
		scopes = append(scopes, s)
	}
	sort.Slice(scopes, func(i, j int) bool {
		if a, b := priority(scopes[i]), priority(scopes[j]); a != b {
			return a < b
		}
		return scopes[i].key() < scopes[j].key()
	})
	for _, s := range scopes {
		task := m.domainTasks[s]
		if task == nil && len(m.domainTasks) >= 64 {
			var oldest *domainTask
			for _, candidate := range m.domainTasks {
				if candidate.Handled >= candidate.Signal && (oldest == nil || candidate.Signal < oldest.Signal) {
					oldest = candidate
				}
			}
			// A full queue of unrelated unresolved sites must not prevent a
			// configured service from entering the search at all.
			if oldest == nil && priority(s) == 0 {
				for _, candidate := range m.domainTasks {
					if priority(candidate.Scope) > 0 && (oldest == nil || candidate.Signal < oldest.Signal) {
						oldest = candidate
					}
				}
			}
			if oldest != nil {
				delete(m.domainTasks, oldest.Scope)
			}
		}
		if task == nil && len(m.domainTasks) < 64 {
			task = &domainTask{Scope: s}
			m.domainTasks[s] = task
		}
		if task != nil && latest[s] > task.Signal {
			task.Signal = latest[s]
			task.Network = c.WAN
		}
	}
	pending := []*domainTask{}
	for s, task := range m.domainTasks {
		if now.Unix()-task.Signal >= int64(boxRetryLifetime/time.Second) || (task.Network != "" && task.Network != c.WAN) || (s.Family == "ipv6" && !c.IPv6) {
			delete(m.domainTasks, s)
			continue
		}
		if task.Network == "" { task.Network = c.WAN }
		if r, ok := outcomes[s]; ok && r.Status == "connected" && r.Updated >= task.Signal && !task.Manual {
			task.Handled = task.Signal
			task.Next = time.Time{}
			task.Cursor = 0
			task.Pool = nil
			task.RetryRounds = 0
			task.CycleStarted = time.Time{}
			task.FreshPending = false
			task.FreshCycle = false
		}
		if task.Signal > task.Handled && eligible(s,task.Manual) && !stableYouTubeHost(c, s.Host) && c.excludedBy(s.Host) == "" && c.pinFor(s.Host, s.TLS, s.Family, s.Port) == "" {
			pending = append(pending, task)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].Manual != pending[j].Manual {return pending[i].Manual}
		if a, b := priority(pending[i].Scope), priority(pending[j].Scope); a != b {
			return a < b
		}
		if !pending[i].Attempted.Equal(pending[j].Attempted) {
			return pending[i].Attempted.Before(pending[j].Attempted)
		}
		if pending[i].Signal != pending[j].Signal {
			return pending[i].Signal < pending[j].Signal
		}
		return pending[i].Scope.key() < pending[j].Scope.key()
	})
	m.mu.Lock()
	m.domainQueue = len(pending)
	closed := m.closed
	m.mu.Unlock()
	m.publishDomainRetryView(c)
	if closed || !m.backgroundAllowed(c) {
		return
	}
	var task *domainTask
	for _, candidate := range pending {
		if !now.Before(candidate.Next) {
			task = candidate
			break
		}
	}
	if task == nil {
		return
	}
	task.Attempted = now
	// Keep background auto-selection cooperative: a single failing domain may
    // otherwise monopolize the operation lock and delay service repairs for
    // six minutes. Resume the same candidate in a later turn.
    priorityCtx, priorityCancel := context.WithCancelCause(parent)
	defer priorityCancel(nil)
    ctx, cancel := context.WithTimeout(priorityCtx, 55*time.Second)
	defer cancel()
	m.mu.Lock()
	if m.manualPending.Load()>0 {m.mu.Unlock();return}
	m.backgroundCancel = priorityCancel
	m.cancel = cancel
	m.domainJob = &DomainSearch{Scope: task.Scope, Stage: "direct", Started: now.UTC(), Trials: []Trial{}}
	m.mu.Unlock()
	stage, next := m.searchDomain(ctx, c, task.Scope)
	task.Next = next
	if stage == "applied" || stage == "verified" || stage == "cancelled" {
		task.Cursor = 0
		task.Pool = nil
		task.Handled = now.Unix()
		task.RetryRounds = 0
		task.CycleStarted = time.Time{}
		task.FreshPending = false
		task.FreshCycle = false
	}
	m.mu.Lock()
	m.cancel = nil
	m.backgroundCancel = nil
	m.mu.Unlock()
}

func (m *Manager) QueueDomain(s DomainScope) error {
	if !s.valid() {
		return errors.New("неверный домен, TLS, семейство IP или порт")
	}
	if !m.op.TryLock() {
		return ErrBusy
	}
	defer m.op.Unlock()
	c := m.Config()
	if m.backend.Kind() != "router" || !c.Enabled || !c.Adaptive || !c.AdaptiveActive {
		return errors.New("включите полный автоподбор на роутере")
	}
	if stableYouTubeHost(c, s.Host) { return errors.New("YouTube закреплён в стабильном режиме; отключите режим для автоподбора") }
	if c.excludedBy(s.Host) != "" || c.pinFor(s.Host, s.TLS, s.Family, s.Port) != "" {
		return errors.New("домен приостановлен или метод закреплён")
	}
	if s.Family == "ipv6" && !c.IPv6 {
		return errors.New("IPv6 выключен")
	}
	if m.domainTasks == nil {
		m.domainTasks = map[DomainScope]*domainTask{}
	}
	if _, exists := m.domainTasks[s]; !exists && len(m.domainTasks) >= 64 {
		return errors.New("очередь заполнена; дождитесь завершения поиска")
	}
	m.domainTasks[s] = &domainTask{Scope: s, Signal: time.Now().Unix(), Manual: true, Network: c.WAN}
	queued := 0
	for _, task := range m.domainTasks {
		if task.Signal > task.Handled {
			queued++
		}
	}
	m.mu.Lock()
	m.domainQueue = queued
	m.mu.Unlock()
	m.publishDomainRetryView(c)
	return nil
}
