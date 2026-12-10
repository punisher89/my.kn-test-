package pilot

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testPlaybackURL(expires time.Time) string {
	return fmt.Sprintf("https://source.googlevideo.com/videoplayback?expire=%d&sig=PRIVATE_TOKEN", expires.Unix())
}

func TestVideoSourceReadsOnlyFreshPublicSupportedVideo(t *testing.T) {
	now := time.Now()
	fresh := testPlaybackURL(now.Add(time.Hour))
	page := func(formats string) *strings.Reader {
		return strings.NewReader(`<script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"OK"},"streamingData":{"formats":` + formats + `}};</script>`)
	}
	format := func(typ, href string) string {
		b, err := json.Marshal(map[string]string{"mimeType": typ, "url": href})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	wrongHost := strings.Replace(fresh, "source.googlevideo.com", "source.googlevideo.com.evil.example", 1)
	for _, invalid := range []string{
		format("video/mp4", wrongHost), format("audio/mp4", fresh), format("video/mp4", testPlaybackURL(now.Add(-time.Hour))),
		format("video/mp4", testPlaybackURL(now.Add(30*time.Second))), format("video/mp4", fresh+"&range=0-99"),
		`{"mimeType":"video/mp4","signatureCipher":"private-value"}`,
	} {
		if _, err := videoURLFromPage(page("["+invalid+"]"), now); err == nil {
			t.Fatal("accepted an unusable source")
		}
	}
	formats := format("video/webm", fresh+"&itag=43") + "," + format("video/mp4; codecs=avc1", fresh)
	if u, err := videoURLFromPage(page("["+formats+"]"), now); err != nil || u.String() != fresh {
		t.Fatalf("did not select the direct MP4: %v", err)
	}
	large := strings.NewReader(strings.Repeat("x", videoPageLimit) + "ytInitialPlayerResponse = {}")
	if _, err := videoURLFromPage(large, now); err == nil || large.Len() == 0 {
		t.Fatal("metadata reader exceeded the page budget")
	}
}

func TestVideoSourceCacheRefreshAndBackoff(t *testing.T) {
	var cache videoSourceCache
	now := time.Now()
	expires, calls := now.Add(3*time.Minute), 0
	resolve := func(context.Context) (*url.URL, error) {
		calls++
		return url.Parse(testPlaybackURL(expires))
	}
	get := func(wan string, at time.Time, wantCalls int, wantOK bool) {
		t.Helper()
		_, err := cache.get(context.Background(), wan, at, resolve)
		if calls != wantCalls || (err == nil) != wantOK {
			t.Fatalf("calls=%d, want %d; error=%v", calls, wantCalls, err)
		}
	}
	get("wan0", now, 1, true)
	get("wan0", now.Add(time.Minute), 1, true)
	get("wan0", now.Add(2*time.Minute), 2, false)
	get("wan0", now.Add(2*time.Minute+time.Second), 2, false)
	expires = now.Add(time.Hour)
	get("wan0", now.Add(3*time.Minute), 3, true)
	get("wan1", now.Add(3*time.Minute), 4, true)
	get("wan1", now.Add(13*time.Minute), 5, true)
}

func videoSearchFixture(t *testing.T) (*Manager, Config, DomainScope) {
	t.Helper()
	m, c, _, s := activeFixture(t)
	s.Host, s.TLS = "rr1---sn-ab.googlevideo.com", "tls12"
	m.domainJob.Scope = s
	m.videoSourceHook = func(context.Context) (*url.URL, error) {
		return url.Parse(testPlaybackURL(time.Now().Add(time.Hour)))
	}
	return m, c, s
}

func measuredVideo(executed bool) activeEvidence {
	return activeEvidence{Executed: executed, Result: ProbeResult{OK: true, Status: http.StatusPartialContent, VideoBytes: videoProbeLimit}}
}

func TestVideoSearchCommitsOnlyConfirmedVideoWithEngineProof(t *testing.T) {
	for _, mode := range []string{"candidate", "direct", "mixed", "generic", "proof", "exhausted", "cancelled", "rejected", "write-failure"} {
		t.Run(mode, func(t *testing.T) {
			m, c, s := videoSearchFixture(t)
			if err := m.commitDomain(c, s, "split-sni"); err != nil {
				t.Fatal(err)
			}
			m.domainPlans.Plans[0].LastSwitch = 0 // This test starts after the switch cooldown.
			control := filepath.Join(c.RuntimeDir, "verified-domains.tsv")
			old, err := os.ReadFile(control)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "write-failure" {
				if err := os.Rename(m.planPath(), m.planPath()+".previous"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(m.planPath(), 0700); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := map[string]int{}
			m.activeProbeHook = func(_ context.Context, _ Config, scope DomainScope, target Target, id string) activeEvidence {
				if scope != s || target.URL != "https://"+s.Host+"/videoplayback" || target.Status != http.StatusPartialContent {
					t.Fatal("probe escaped the affected domain scope or exposed the signed query")
				}
				calls[id]++
				if mode == "cancelled" && id != "direct" {
					cancel()
				}
				if mode == "rejected" {
					return activeEvidence{Executed: true, Result: ProbeResult{Status: http.StatusGone}}
				}
				if id == "direct" {
					if mode == "direct" || mode == "mixed" && calls[id] == 1 {
						return measuredVideo(true)
					}
					return evidence(false, true)
				}
				if id != "fake-md5" || mode == "exhausted" {
					return evidence(false, true)
				}
				if mode == "generic" {
					return evidence(true, true)
				}
				return measuredVideo(mode != "proof")
			}
			stage, next := m.searchDomain(ctx, c, s)
			plan, ok := m.planFor(c, s)
			if !ok {
				t.Fatal("last confirmed strategy is missing")
			}
			wantStage := map[string]string{"candidate": "applied", "direct": "applied", "exhausted": "exhausted", "cancelled": "cancelled", "write-failure": "error"}[mode]
			if wantStage == "" {
				wantStage = "unmeasured"
			}
			if stage != wantStage {
				t.Fatalf("stage=%s, want %s: %+v", stage, wantStage, m.domainJob)
			}
			if mode == "candidate" || mode == "direct" {
				selected, attempts := "fake-md5", c.Attempts+1
				if mode == "direct" {
					selected, attempts = "direct", 2
				}
				if calls[selected] != attempts || (selected == "direct" && plan.Strategy != "none") || (selected != "direct" && plan.Strategy != selected) {
					t.Fatalf("confirmation or persisted plan missing: calls=%v, plan=%+v", calls, plan)
				}
				restored := NewManager(c, m.path, m.backend, successfulProber{}, &LogBuffer{})
				if saved, ok := restored.planFor(c, s); !ok || saved.Strategy != plan.Strategy {
					t.Fatal("video strategy lost on restart")
				}
			} else {
				body, err := os.ReadFile(control)
				if plan.Strategy != "split-sni" || err != nil || string(old) != string(body) {
					t.Fatal("unconfirmed attempt changed the working strategy")
				}
			}
			command, err := os.ReadFile(filepath.Join(c.RuntimeDir, "probe-command.tsv"))
			if err != nil || string(command) != "PILOT_TRIAL1\n" {
				t.Fatal("trial command was not cleared")
			}
			if mode == "rejected" && (m.videoSources[0].url != nil || calls["direct"] != 1 || next.IsZero() || next.Sub(time.Now()) > videoSourceRetry) {
				t.Fatal("expired stream was not scheduled for a bounded refresh")
			}
			report, err := os.ReadFile(filepath.Join(filepath.Dir(m.path), "last-domain-search.json"))
			if err != nil || strings.Contains(string(report), "PRIVATE_TOKEN") {
				t.Fatal("report missing or signed link leaked")
			}
		})
	}
}
