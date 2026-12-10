package pilot

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
		return strings.NewReader(`<script>var ytInitialPlayerResponse = {"videoDetails":{"videoId":"` + youtubeProbeID + `"},"playabilityStatus":{"status":"OK"},"streamingData":{"formats":` + formats + `}};</script>`)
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
		format("video/mp4", testPlaybackURL(now.Add(30*time.Second))), format("video/mp4", fresh+"&range=0-99"), format("video/mp4", strings.ReplaceAll(fresh, "&sig=", "&other=")),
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
	data, _ := io.ReadAll(page("[" + formats + "]"))
	wrongVideo := strings.Replace(string(data), youtubeProbeID, "different-id", 1)
	if _, err := videoURLFromPage(strings.NewReader(wrongVideo), now); err == nil {
		t.Fatal("accepted player data for another video")
	}
	marker := `window["ytInitialPlayerResponse"]`
	early := strings.Repeat("x", 4090) + strings.Replace(string(data), "<script>var ytInitialPlayerResponse", marker, 1)
	padded := strings.NewReader(early + strings.Repeat("x", videoPageLimit))
	if u, err := videoURLFromPage(padded, now); err != nil || u.String() != fresh || padded.Len() < videoPageLimit-4096 {
		t.Fatalf("streaming parser failed to stop after the player object: %v", err)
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
	return activeEvidence{Executed: executed, VideoDigest: sha256.Sum256(mp4TestFragment()), Result: ProbeResult{OK: true, Status: http.StatusPartialContent, VideoBytes: videoProbeLimit}}
}

func TestVideoSearchCommitsOnlyConfirmedVideoWithEngineProof(t *testing.T) {
	for _, mode := range []string{"candidate", "direct", "mixed", "generic", "proof", "exhausted", "cancelled", "rejected", "mismatch", "cdn-network", "write-failure"} {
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
					return activeEvidence{Executed: true, Result: ProbeResult{Status: http.StatusForbidden}}
				}
				if mode == "cdn-network" {
					return activeEvidence{Local: true, Result: ProbeResult{Error: "DNS: temporary failure"}}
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
				result := measuredVideo(mode != "proof")
				if mode == "mismatch" && calls[id] == 2 {
					result.VideoDigest[0] ^= 0xff
				}
				return result
			}
			stage, next := m.searchDomain(ctx, c, s)
			plan, ok := m.planFor(c, s)
			if !ok {
				t.Fatal("last confirmed strategy is missing")
			}
			wantStage := map[string]string{"candidate": "applied", "direct": "verified", "exhausted": "exhausted", "cancelled": "cancelled", "write-failure": "error"}[mode]
			if wantStage == "" {
				wantStage = "unmeasured"
			}
			if stage != wantStage {
				t.Fatalf("stage=%s, want %s: %+v", stage, wantStage, m.domainJob)
			}
			if mode == "candidate" {
				if calls["fake-md5"] != c.Attempts+1 || plan.Strategy != "fake-md5" {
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
			if mode == "cdn-network" && (next.IsZero() || next.Sub(time.Now()) > time.Minute) {
				t.Fatalf("CDN network error fell back to the legacy 15-minute pause: %v", next)
			}
			if mode == "mismatch" && m.domainJob.Reason != "video_mismatch" {
				t.Fatalf("changed payload was accepted: %+v", m.domainJob)
			}

			report, err := os.ReadFile(filepath.Join(filepath.Dir(m.path), "last-domain-search.json"))
			if err != nil || strings.Contains(string(report), "PRIVATE_TOKEN") {
				t.Fatal("report missing or signed link leaked")
			}
		})
	}
}

type videoTestTransport func(*http.Request) (*http.Response, error)

func (f videoTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVideoSourceHTTPAndRefreshAfterCDNRejection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		generation := calls.Add(1)
		if generation == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `var ytInitialPlayerResponse = {"videoDetails":{"videoId":%q},"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[{"mimeType":"video/mp4","url":%q}]}};`, youtubeProbeID, testPlaybackURL(time.Now().Add(time.Hour))+fmt.Sprintf("&generation=%d", generation))
	}))
	defer server.Close()
	transport := videoTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != youtubeProbePage {
			t.Fatalf("unexpected metadata source %s", r.URL.Path)
		}
		req := r.Clone(r.Context())
		req.URL, _ = url.Parse(server.URL)
		return http.DefaultTransport.RoundTrip(req)
	})
	resolve := func(ctx context.Context) (*url.URL, error) { return requestVideoSource(ctx, transport) }
	m, c, scope := videoSearchFixture(t)
	m.videoSourceHook = resolve
	var cache videoSourceCache
	now := time.Now()
	if _, err := cache.get(t.Context(), c.WAN, now, resolve); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("metadata HTTP rejection missing: %v", err)
	}
	old, err := cache.get(t.Context(), c.WAN, now.Add(time.Minute), resolve)
	if err != nil {
		t.Fatal(err)
	}
	cache.retryAt = now.Add(-time.Second)
	m.videoSources[0] = cache
	m.activeProbeHook = func(context.Context, Config, DomainScope, Target, string) activeEvidence {
		return activeEvidence{Executed: true, Result: ProbeResult{Status: http.StatusForbidden}}
	}
	if stage, next := m.searchDomain(t.Context(), c, scope); stage != "unmeasured" || next.After(time.Now()) {
		t.Fatalf("aged rejected link should refresh on next scheduler tick: %s %v", stage, next)
	}
	fresh, err := m.cachedVideoSource(t.Context(), &m.videoSources[0], c.WAN, "tcp4", time.Now())
	if err != nil || calls.Load() != 3 || fresh.RawQuery == old.RawQuery {
		t.Fatalf("rejected signed link was not replaced: calls=%d err=%v", calls.Load(), err)
	}
}
