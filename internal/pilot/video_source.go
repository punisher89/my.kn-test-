package pilot

import (
	"bytes"
	"context"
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
	youtubeProbePage = "https://www.youtube.com/watch?v=jNQXAC9IVRw"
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
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, youtubeProbePage, nil)
	if err != nil {
		return nil, errVideoSource
	}
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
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
	page, err := io.ReadAll(io.LimitReader(body, videoPageLimit))
	if err != nil {
		return nil, errors.New("не удалось прочитать страницу тестового видео YouTube")
	}
	const marker = "var ytInitialPlayerResponse"
	_, jsonStart, _ := bytes.Cut(page, []byte(marker))
	jsonStart = bytes.TrimSpace(jsonStart)
	if len(jsonStart) == 0 || jsonStart[0] != '=' {
		return nil, errVideoSource
	}
	type format struct {
		URL      string `json:"url"`
		MIMEType string `json:"mimeType"`
	}
	var player struct {
		Playability struct{ Status string } `json:"playabilityStatus"`
		Streaming   struct {
			Formats         []format `json:"formats"`
			AdaptiveFormats []format `json:"adaptiveFormats"`
		} `json:"streamingData"`
	}
	if err := json.NewDecoder(bytes.NewReader(jsonStart[1:])).Decode(&player); err != nil || player.Playability.Status != "OK" {
		return nil, errVideoSource
	}
	var webm *url.URL
	for _, f := range append(player.Streaming.Formats, player.Streaming.AdaptiveFormats...) {
		if !strings.HasPrefix(f.MIMEType, "video/") {
			continue
		}
		u, err := parseVideoURL(f.URL, now.Add(65*time.Second))
		if err != nil || u.Query().Has("range") {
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
