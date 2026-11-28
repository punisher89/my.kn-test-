package pilot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const routerAppOpkg = "/opt/bin/opkg"
const maxRouterAppSize = 48 << 20

type routerAppSpec struct {
	id, title, repo, release, suffix string
}

var routerApps = []routerAppSpec{
	{"awg-manager", "AWG Manager", "hoaxisr/awg-manager", "latest", "-kn"},
	{"routerforge-core", "RouterForge", "Fifth-Ace/routerforge", "tags/routerforge-stable", ""},
}

type routerAppView struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Source    string `json:"source"`
	Installed string `json:"installed,omitempty"`
	Detected  bool   `json:"detected,omitempty"`
	Latest    string `json:"latest,omitempty"`
	Action    string `json:"action,omitempty"`
	Error     string `json:"error,omitempty"`
}

type routerAppAsset struct {
	version, target, hash string
	size                  int64
}

type routerAppMetadata struct {
	asset routerAppAsset
	err   error
}

type routerAppCenter struct {
	mu      sync.Mutex
	install sync.Mutex
	cached  map[string]routerAppMetadata
	arch    string
	checked time.Time
}

func routerAppClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" || req.URL.User != nil {
			return errors.New("недопустимый адрес загрузки")
		}
		if via[0].URL.Host == "bin.entware.net" {
			if req.URL.Host == "bin.entware.net" {
				return nil
			}
			return errors.New("недопустимое перенаправление Entware")
		}
		if req.URL.Host == "github.com" || req.URL.Host == "release-assets.githubusercontent.com" || req.URL.Host == "objects.githubusercontent.com" {
			return nil
		}
		return errors.New("недопустимый адрес загрузки")
	}}
}

func fetchRouterApp(ctx context.Context, spec routerAppSpec, arch string) (routerAppAsset, error) {
	endpoint := "https://api.github.com/repos/" + spec.repo + "/releases/" + spec.release
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return routerAppAsset{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := routerAppClient(10 * time.Second).Do(req)
	if err != nil {
		return routerAppAsset{}, errors.New("GitHub недоступен")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return routerAppAsset{}, fmt.Errorf("GitHub: HTTP %d", resp.StatusCode)
	}
	return selectRouterApp(resp.Body, spec, arch)
}

func selectRouterApp(body io.Reader, spec routerAppSpec, arch string) (routerAppAsset, error) {
	var release struct {
		Assets []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 1<<20)).Decode(&release); err != nil {
		return routerAppAsset{}, errors.New("не удалось прочитать данные выпуска")
	}
	prefix, suffix := spec.id+"_", "_"+arch+spec.suffix+".ipk"
	for _, asset := range release.Assets {
		version := strings.TrimSuffix(strings.TrimPrefix(asset.Name, prefix), suffix)
		if asset.Name != prefix+version+suffix || !routerAppVersion.MatchString(version) {
			continue
		}
		parsed, err := url.Parse(asset.URL)
		hash := strings.TrimPrefix(asset.Digest, "sha256:")
		_, hashErr := hex.DecodeString(hash)
		if err != nil || parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil ||
			parsed.RawQuery != "" || parsed.Fragment != "" ||
			!strings.HasPrefix(parsed.Path, "/"+spec.repo+"/releases/download/") ||
			!strings.HasSuffix(parsed.Path, "/"+asset.Name) ||
			hashErr != nil || len(hash) != 64 || hash == asset.Digest ||
			asset.Size <= 0 || asset.Size > maxRouterAppSize {
			return routerAppAsset{}, errors.New("выпуск не содержит проверяемого пакета")
		}
		return routerAppAsset{version: version, target: asset.URL, hash: hash, size: asset.Size}, nil
	}
	return routerAppAsset{}, errors.New("в выпуске нет пакета для этой архитектуры")
}

var routerAppVersion = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+:~-]{0,63}$`)

func installedRouterApps(output string) map[string]string {
	installed := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		name, rest, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		version, _, _ := strings.Cut(rest, " - ")
		if routerAppVersion.MatchString(version) {
			installed[name] = version
		}
	}
	return installed
}

func routerAppArch(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "arch" {
			continue
		}
		value := strings.TrimSuffix(strings.TrimSuffix(fields[1], "_kn"), "-kn")
		switch value {
		case "aarch64-3.10", "mips-3.4", "mipsel-3.4":
			return value
		}
	}
	return ""
}

func routerAppVersionLess(ctx context.Context, installed, latest string) bool {
	if !routerAppVersion.MatchString(installed) || !routerAppVersion.MatchString(latest) {
		return false
	}
	return exec.CommandContext(ctx, routerAppOpkg, "compare-versions", installed, "<<", latest).Run() == nil
}

func (m *Manager) routerAppInventory(ctx context.Context) (string, map[string]string, error) {
	if m.backend.Kind() != "router" {
		return "", nil, errors.New("каталог доступен на Keenetic с Entware")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	arch, err := exec.CommandContext(ctx, routerAppOpkg, "print-architecture").Output()
	if err != nil || routerAppArch(string(arch)) == "" {
		return "", nil, errors.New("архитектура Entware не определена или не поддерживается")
	}
	out, err := exec.CommandContext(ctx, routerAppOpkg, "list-installed").Output()
	if err != nil {
		return "", nil, errors.New("не удалось прочитать список пакетов Entware")
	}
	return routerAppArch(string(arch)), installedRouterApps(string(out)), nil
}

func appCatalog() []routerAppSpec {
	return append(append([]routerAppSpec{}, routerApps...), entwareApps...)
}

func routerAppManual(id string) bool {
	var paths []string
	switch id {
	case "awg-manager":
		paths = []string{"/opt/bin/awg-manager"}
	case "routerforge-core":
		paths = []string{"/opt/bin/routerforge", "/opt/sbin/routerforge"}
	case "adguardhome-go":
		paths = []string{"/opt/bin/AdGuardHome", "/opt/AdGuardHome/AdGuardHome"}
	case "tailscale":
		paths = []string{"/opt/bin/tailscale", "/opt/sbin/tailscaled"}
	}
	for _, path := range paths {
		st, err := os.Stat(path)
		if err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return true
		}
	}
	return false
}

func (m *Manager) listRouterApps(ctx context.Context, refresh bool) ([]routerAppView, error) {
	arch, installed, err := m.routerAppInventory(ctx)
	if err != nil {
		return nil, err
	}
	center := &m.apps
	center.mu.Lock()
	defer center.mu.Unlock()
	if center.arch != arch || time.Since(center.checked) > 5*time.Minute || (refresh && time.Since(center.checked) > 15*time.Second) {
		items := make(chan struct {
			id   string
			meta routerAppMetadata
		}, len(routerApps))
		type entwareResult struct {
			assets map[string]routerAppAsset
			err    error
		}
		entware := make(chan entwareResult, 1)
		go func() { assets, err := fetchEntwareApps(ctx, arch); entware <- entwareResult{assets, err} }()
		for _, spec := range routerApps {
			go func(spec routerAppSpec) {
				asset, err := fetchRouterApp(ctx, spec, arch)
				items <- struct {
					id   string
					meta routerAppMetadata
				}{spec.id, routerAppMetadata{asset, err}}
			}(spec)
		}
		cache := make(map[string]routerAppMetadata, len(routerApps))
		for range routerApps {
			item := <-items
			cache[item.id] = item.meta
		}
		feed := <-entware
		for _, spec := range entwareApps {
			asset, ok := feed.assets[spec.id]
			err := feed.err
			if !ok && err == nil {
				err = errors.New("пакет отсутствует в индексе для этой архитектуры")
			}
			cache[spec.id] = routerAppMetadata{asset, err}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		center.cached, center.arch, center.checked = cache, arch, time.Now()
	}
	specs := appCatalog()
	result := make([]routerAppView, 0, len(specs))
	for _, spec := range specs {
		source := entwareFeed + entwareAppDirectory(arch) + "/"
		if spec.repo != "" {
			source = "https://github.com/" + spec.repo
		}
		view := routerAppView{ID: spec.id, Title: spec.title, Source: source, Installed: installed[spec.id]}
		view.Detected = view.Installed == "" && routerAppManual(spec.id)
		data := center.cached[spec.id]
		if data.err != nil {
			view.Error = data.err.Error()
		} else {
			view.Latest = data.asset.version
			switch {
			case view.Installed == "" && !view.Detected:
				view.Action = "install"
			case routerAppVersionLess(ctx, view.Installed, view.Latest):
				view.Action = "upgrade"
			}
		}
		result = append(result, view)
	}
	return result, nil
}

func downloadRouterApp(ctx context.Context, asset routerAppAsset, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.target, nil)
	if err != nil {
		return err
	}
	resp, err := routerAppClient(90 * time.Second).Do(req)
	if err != nil {
		return errors.New("не удалось скачать пакет")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("загрузка пакета: HTTP %d", resp.StatusCode)
	}
	return writeRouterApp(resp.Body, asset, path)
}

func writeRouterApp(body io.Reader, asset routerAppAsset, path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	hash := sha256.New()
	count, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(body, asset.size+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || count != asset.size || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), asset.hash) {
		return errors.New("размер или SHA-256 пакета не совпадает с данными выпуска")
	}
	return nil
}

func (m *Manager) installRouterApp(ctx context.Context, id, version string) (string, error) {
	if !routerAppVersion.MatchString(version) {
		return "", errors.New("неверная версия пакета")
	}
	if !m.apps.install.TryLock() {
		return "", ErrBusy
	}
	defer m.apps.install.Unlock()
	if m.Updates().Running {
		return "", ErrBusy
	}
	var spec routerAppSpec
	for _, app := range appCatalog() {
		if app.id == id {
			spec = app
			break
		}
	}
	if spec.id == "" {
		return "", errors.New("пакет отсутствует в каталоге")
	}
	arch, installed, err := m.routerAppInventory(ctx)
	if err != nil {
		return "", err
	}
	if current := installed[id]; current != "" && !routerAppVersionLess(ctx, current, version) {
		return "", errors.New("эта или более новая версия уже установлена")
	}
	if installed[id] == "" && routerAppManual(id) {
		return "", errors.New("найдена установка вне opkg; автоматическая замена недоступна")
	}
	var asset routerAppAsset
	if spec.repo == "" {
		feed, err := fetchEntwareApps(ctx, arch)
		if err != nil {
			return "", err
		}
		asset = feed[id]
		if asset.version == "" {
			return "", errors.New("пакет для этой архитектуры недоступен")
		}
	} else {
		asset, err = fetchRouterApp(ctx, spec, arch)
		if err != nil {
			return "", err
		}
	}
	if asset.version != version {
		return "", errors.New("выпуск изменился. Обновите список приложений")
	}
	dir, err := os.MkdirTemp(filepath.Dir(m.path), ".pilot-router-app-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, id+".ipk")
	if err := downloadRouterApp(ctx, asset, name); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// A closed browser tab must not interrupt the package transaction.
	installCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	if err := exec.CommandContext(installCtx, routerAppOpkg, "install", name).Run(); err != nil {
		return "", errors.New("Entware не установил пакет. Проверьте зависимости, свободное место и систему Entware")
	}
	_, installed, err = m.routerAppInventory(installCtx)
	if err != nil || installed[id] != version {
		return "", errors.New("Entware завершил установку, но версия пакета не подтверждена")
	}
	return installed[id], nil
}
