package pilot

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// Use a fixed public clip, with no account, cookies, or local browser dependency.
	youtubeProbeID   = "jNQXAC9IVRw"
	youtubeProbePage = "https://www.youtube.com/watch?v=" + youtubeProbeID
	videoPageLimit   = 1 << 20
	videoSourceRetry = time.Minute
	videoSourceTTL   = 10 * time.Minute
)

var errVideoSource = errors.New("YouTube не предоставил прямой действующий адрес видео")

type videoSourceCache struct {
	wan       string
	url       *url.URL
	refreshAt time.Time
	retryAt   time.Time
}

type manualVideoSource struct {
	wan    string
	url    *url.URL
	digest [sha256.Size]byte
	until  time.Time
}

func (m *Manager) cachedVideoSource(ctx context.Context, cache *videoSourceCache, wan, family string, now time.Time) (*url.URL, error) {
	resolve := m.videoSourceHook
	if resolve == nil {
		resolve = func(ctx context.Context) (*url.URL, error) { return resolveVideoSource(ctx, wan, family) }
	}
	return cache.get(ctx, wan, now, resolve)
}

// A fresh URL is needed before starting a turn, not halfway through a trial.
// This cache is only accessed with Manager.op held, and never written to disk.
func (cache *videoSourceCache) get(ctx context.Context, wan string, now time.Time, resolve func(context.Context) (*url.URL, error)) (*url.URL, error) {
	if cache.wan != wan {
		*cache = videoSourceCache{wan: wan}
	}
	if cache.url != nil && now.Before(cache.refreshAt) {
		return cache.url, nil
	}
	if now.Before(cache.retryAt) {
		return nil, errors.New("обновление адреса видео ожидает повторной попытки")
	}
	cache.url = nil
	cache.retryAt = now.Add(videoSourceRetry)
	u, err := resolve(ctx)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errVideoSource
	}
	u, err = parseVideoURL(u.String(), now.Add(65*time.Second))
	if err != nil {
		return nil, err
	}
	expires, _ := strconv.ParseInt(u.Query().Get("expire"), 10, 64)
	cache.url = u
	cache.refreshAt = time.Unix(expires, 0).Add(-75 * time.Second)
	if limit := now.Add(videoSourceTTL); cache.refreshAt.After(limit) {
		cache.refreshAt = limit
	}
	return u, nil
}

func resolveVideoSource(ctx context.Context, wan, family string) (*url.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			if address != "www.youtube.com:443" {
				return nil, errVideoSource
			}
			return (HTTPProber{Interface: wan}).dialPublic(ctx, "www.youtube.com", "443", family, 6*time.Second, false)
		},
	}
	defer transport.CloseIdleConnections()
	return requestVideoSource(ctx, transport)
}

func requestVideoSource(ctx context.Context, transport http.RoundTripper) (*url.URL, error) {
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, youtubeProbePage, nil)
	if err != nil {
		return nil, errVideoSource
	}
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("истекло время получения адреса видео YouTube")
		}
		return nil, errors.New("ошибка сети при получении адреса видео YouTube")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("страница тестового видео YouTube вернула HTTP %d", resp.StatusCode)
	}
	return videoURLFromPage(resp.Body, time.Now())
}

func videoURLFromPage(body io.Reader, now time.Time) (*url.URL, error) {
	page := bufio.NewReader(io.LimitReader(body, videoPageLimit))
	// Stop reading as soon as the player object is decoded. Keep only the
	// tail of a long HTML fragment when a marker spans two buffer fills.
	var tail [64]byte
	var tailLen int
	for {
		chunk, err := page.ReadSlice('=')
		if err != nil && err != bufio.ErrBufferFull {
			return nil, errVideoSource
		}
		item := chunk
		if err == nil {
			item = bytes.TrimSpace(chunk[:len(chunk)-1])
			if len(item) < len(tail) && tailLen > 0 {
				var joined [128]byte
				n := copy(joined[:], tail[:tailLen])
				n += copy(joined[n:], item)
				item = bytes.TrimSpace(joined[:n])
			}
			if bytes.HasSuffix(item, []byte("var ytInitialPlayerResponse")) ||
				bytes.HasSuffix(item, []byte(`window["ytInitialPlayerResponse"]`)) ||
				bytes.HasSuffix(item, []byte("window.ytInitialPlayerResponse")) {
				break
			}
			tailLen = 0
			continue
		}
		tailLen = copy(tail[:], chunk[len(chunk)-len(tail):])
	}
	type format struct {
		URL      string `json:"url"`
		MIMEType string `json:"mimeType"`
	}
	var player struct {
		Playability struct{ Status string } `json:"playabilityStatus"`
		Details     struct {
			VideoID string `json:"videoId"`
		} `json:"videoDetails"`
		Streaming struct {
			Formats         []format `json:"formats"`
			AdaptiveFormats []format `json:"adaptiveFormats"`
		} `json:"streamingData"`
	}
	if err := json.NewDecoder(page).Decode(&player); err != nil || player.Playability.Status != "OK" || player.Details.VideoID != youtubeProbeID {
		return nil, errVideoSource
	}
	var webm *url.URL
	for _, f := range append(player.Streaming.Formats, player.Streaming.AdaptiveFormats...) {
		if !strings.HasPrefix(f.MIMEType, "video/") {
			continue
		}
		u, err := parseVideoURL(f.URL, now.Add(65*time.Second))
		if err != nil {
			continue
		}
		query := u.Query()
		if query.Has("range") || query.Get("sig") == "" && query.Get("signature") == "" {
			continue
		}
		if strings.HasPrefix(f.MIMEType, "video/mp4") {
			return u, nil
		}
		if webm == nil && strings.HasPrefix(f.MIMEType, "video/webm") {
			webm = u
		}
	}
	if webm != nil {
		return webm, nil
	}
	return nil, errVideoSource
}
