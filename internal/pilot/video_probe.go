package pilot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const videoProbeLimit = 64 << 10

const videoProbeTimeout = 12 * time.Second

// VideoProbeResult deliberately contains no URL, signed query, client IP or headers
// that might expose an expiring YouTube playback token.
type VideoProbeResult struct {
	OK           bool   `json:"ok"`
	Status       int    `json:"status"`
	MediaType    string `json:"media_type,omitempty"`
	ContentRange string `json:"content_range,omitempty"`
	Bytes        int    `json:"bytes"`
	HeadersMS    int64  `json:"headers_ms"`
	FirstByteMS  int64  `json:"first_byte_ms,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
	Error        string `json:"error,omitempty"`
	digest       [sha256.Size]byte
	local        bool // HTTP, DNS, certificate or local routing error; inconclusive for tuning
}

// Only numeric measurements are retained for the status page and diagnostic export.
type VideoMeasurement struct {
	Finished   time.Time `json:"finished"`
	OK         bool      `json:"ok"`
	Status     int       `json:"status"`
	Bytes      int       `json:"bytes"`
	DurationMS int64     `json:"duration_ms"`
}

func (m *Manager) recordVideo(r VideoProbeResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastVideo = VideoMeasurement{Finished: time.Now().UTC(), OK: r.OK, Status: r.Status, Bytes: r.Bytes, DurationMS: r.DurationMS}
}

// A generic HTTPS response from a YouTube CDN host does not prove video playback.
func isYouTubeCDNHost(host string) bool {
	return ValidDomain(host) && strings.HasSuffix(strings.ToLower(host), ".googlevideo.com")
}

func parseVideoURL(raw string, now time.Time) (*url.URL, error) {
	if len(raw) < 50 || len(raw) > 8192 || strings.ContainsAny(raw, "\r\n") {
		return nil, errors.New("нужна действующая временная ссылка на видеопоток")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("разрешена только HTTPS-ссылка на YouTube CDN")
	}
	host := strings.ToLower(u.Hostname())
	path := u.EscapedPath()
	playbackPath := path == "/videoplayback" || strings.HasPrefix(path, "/videoplayback/")
	if !isYouTubeCDNHost(host) || u.Port() != "" && u.Port() != "443" || !playbackPath || u.RawQuery == "" {
		return nil, errors.New("нужен адрес videoplayback на поддомене googlevideo.com")
	}
	expires := u.Query().Get("expire")
	if expires == "" {
		return nil, errors.New("в ссылке нет временного параметра expire")
	}
	unix, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || unix <= now.Add(10*time.Second).Unix() || unix > now.Add(24*time.Hour).Unix() {
		return nil, errors.New("ссылка истекла или время её действия некорректно")
	}
	return u, nil
}

func videoContentRange(raw string) (int, error) {
	s, ok := strings.CutPrefix(raw, "bytes ")
	if !ok {
		return 0, errors.New("нет корректного Content-Range")
	}
	bounds, total, ok := strings.Cut(s, "/")
	if !ok {
		return 0, errors.New("нет корректного Content-Range")
	}
	first, last, ok := strings.Cut(bounds, "-")
	if !ok {
		return 0, errors.New("нет корректного Content-Range")
	}
	a, e1 := strconv.ParseInt(first, 10, 64)
	b, e2 := strconv.ParseInt(last, 10, 64)
	size, e3 := strconv.ParseInt(total, 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || a != 0 || b < 0 || b >= videoProbeLimit || size <= b ||
		b != int64(videoProbeLimit-1) && b != size-1 {
		return 0, errors.New("сервер вернул неожиданный диапазон")
	}
	return int(b + 1), nil
}

func readVideoFragment(ctx context.Context, resp *http.Response, start time.Time, result VideoProbeResult) VideoProbeResult {
	result.local = true
	result.Status = resp.StatusCode
	result.DurationMS = time.Since(start).Milliseconds()
	if resp.StatusCode != http.StatusPartialContent {
		result.Error = fmt.Sprintf("HTTP %d вместо 206 Partial Content", resp.StatusCode)
		return result
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (contentType != "video/mp4" && contentType != "video/webm") {
		result.Error = "получен не видеофрагмент (ожидалось video/mp4 или video/webm)"
		return result
	}
	result.MediaType = contentType
	needed, err := videoContentRange(resp.Header.Get("Content-Range"))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.ContentRange = fmt.Sprintf("bytes 0-%d", needed-1)
	if resp.ContentLength >= 0 && resp.ContentLength != int64(needed) {
		result.Error = "Content-Length не совпадает с диапазоном"
		return result
	}
	buffer := make([]byte, needed+1)
	emptyReads := 0
	for result.Bytes < len(buffer) {
		if ctx.Err() != nil {
			result.local = false
			result.Error = "таймаут получения видеофрагмента"
			break
		}
		offset := result.Bytes
		n, readErr := resp.Body.Read(buffer[offset:])
		if n > 0 {
			result.Bytes += n
			if offset == 0 {
				result.FirstByteMS = time.Since(start).Milliseconds()
			}
			if offset < 16 && result.Bytes >= 16 && !videoContainerPrefix(contentType, buffer[:16]) {
				result.Error = "сигнатура контейнера не соответствует типу видео"
				break
			}
			emptyReads = 0
		} else {
			emptyReads++
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			result.local = false
			result.Error = "не удалось полностью получить видеофрагмент"
			break
		}
		if emptyReads >= 4 {
			result.Error = "сервер не передаёт видеоданные"
			break
		}
	}
	result.DurationMS = time.Since(start).Milliseconds()
	if result.Error == "" && result.Bytes != needed {
		result.Error = "размер полученного видеофрагмента не совпадает с Content-Range"
	}
	if result.Error == "" && !videoHasMedia(contentType, buffer[:result.Bytes]) {
		result.Error = "диапазон не содержит медиаданные"
	}
	result.OK = result.Error == ""
	if result.OK {
		result.digest = sha256.Sum256(buffer[:result.Bytes])
	}
	return result
}

func videoContainerPrefix(mediaType string, prefix []byte) bool {
	if mediaType == "video/mp4" {
		return binary.BigEndian.Uint32(prefix[:4]) >= 16 && bytes.Equal(prefix[4:8], []byte("ftyp"))
	}
	return bytes.Equal(prefix[:4], []byte{0x1a, 0x45, 0xdf, 0xa3})
}

// A container header alone may be an initialization segment. Require part of
// an MP4 media-data box or a WebM cluster in the downloaded range as well.
func videoHasMedia(mediaType string, data []byte) bool {
	if len(data) < 16 {
		return false
	}
	if mediaType == "video/webm" {
		marker := []byte{0x1f, 0x43, 0xb6, 0x75} // Cluster element ID
		return bytes.Contains(data[4:len(data)-2], marker)
	}
	for len(data) >= 8 {
		size := uint64(binary.BigEndian.Uint32(data[:4]))
		header := uint64(8)
		if size == 1 {
			if len(data) < 16 {
				return false
			}
			header = 16
			size = binary.BigEndian.Uint64(data[8:16])
		}
		if bytes.Equal(data[4:8], []byte("mdat")) {
			return uint64(len(data)) > header && (size == 0 || size > header)
		}
		if size < header || size > uint64(len(data)) {
			return false
		}
		data = data[size:]
	}
	return false
}

func probeVideoFragment(ctx context.Context, u *url.URL, p HTTPProber, family string, minTLS, maxTLS uint16, timeout time.Duration, direct bool) VideoProbeResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{MinVersion: minTLS, MaxVersion: maxTLS, ServerName: u.Hostname()},
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || !strings.EqualFold(host, u.Hostname()) || port != "443" {
				return nil, errors.New("неожиданный узел или порт")
			}
			return p.dialPublic(ctx, host, port, family, timeout, direct)
		},
	}
	defer transport.CloseIdleConnections()
	return requestVideoFragment(ctx, u, transport)
}

func requestVideoFragment(ctx context.Context, u *url.URL, transport http.RoundTripper) VideoProbeResult {
	var result VideoProbeResult
	start := time.Now()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		result.Error = "не удалось подготовить запрос"
		return result
	}
	request.Header.Set("Range", fmt.Sprintf("bytes=0-%d", videoProbeLimit-1))
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Cache-Control", "no-cache")
	request.Header.Set("User-Agent", "Keenetic-Pilot/"+Version)
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(request)
	if err != nil {
		// url.Error may include the entire signed videoplayback URL. Never return it.
		if cause := errors.Unwrap(err); cause != nil {
			result.local = activeLocalError(ProbeResult{Error: cause.Error()})
		}
		result.Error = "не удалось подключиться к CDN или завершить TLS"
		switch {
		case ctx.Err() != nil:
			result.Error = "истекло время подключения к CDN"
		case result.local:
			result.Error = "CDN недоступен из-за DNS, сертификата или маршрута"
		}
		result.DurationMS = time.Since(start).Milliseconds()
		return result
	}
	defer resp.Body.Close()
	result.HeadersMS = time.Since(start).Milliseconds()
	return readVideoFragment(ctx, resp, start, result)
}

// CheckYouTubeVideo probes the automatic source when no URL is supplied. A
// successful manual probe can seed a later search of that exact IPv4 CDN host.
// Signed addresses and digests stay in memory and never enter reports.
func (m *Manager) CheckYouTubeVideo(ctx context.Context, raw string) (VideoProbeResult, error) {
	var u *url.URL
	if raw != "" {
		var err error
		u, err = parseVideoURL(raw, time.Now())
		if err != nil {
			return VideoProbeResult{}, err
		}
	}
	if !m.op.TryLock() {
		return VideoProbeResult{}, ErrBusy
	}
	defer m.op.Unlock()
	now := time.Now()
	if now.Sub(m.lastVideoProbeAt) < 15*time.Second {
		return VideoProbeResult{}, errors.New("повторная проверка доступна через 15 секунд")
	}
	m.lastVideoProbeAt = now
	var result VideoProbeResult
	defer func() { m.recordVideo(result) }()
	wan := m.Config().WAN
	if m.backend.Kind() != "router" {
		wan = ""
	}
	manual := u != nil
	cache := &m.videoSources[0]
	if !manual {
		var err error
		u, err = m.cachedVideoSource(ctx, cache, wan, "tcp4", now)
		if err != nil {
			result.Error = err.Error()
			return result, nil
		}
	}
	result = probeVideoFragment(ctx, u, HTTPProber{Interface: wan}, "tcp4", tls.VersionTLS12, 0, videoProbeTimeout, false)
	if !manual {
		if videoURLRejected(result.Status) {
			cache.url = nil
		}
		if result.OK && result.Bytes != videoProbeLimit {
			result.OK = false
			result.Error = "нет полного контрольного видеофрагмента"
		}
	}
	if manual && result.OK && result.Bytes == videoProbeLimit {
		if valid, err := parseVideoURL(u.String(), now.Add(65*time.Second)); err == nil {
			m.videoManual = manualVideoSource{wan: wan, url: valid, digest: result.digest, until: now.Add(videoSourceTTL)}
		}
	}
	return result, nil
}

func videoURLRejected(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return true
	default:
		return false
	}
}
