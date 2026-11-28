package pilot

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const entwareFeed = "https://bin.entware.net/"

var entwareApps = []routerAppSpec{
	{id: "adguardhome-go", title: "AdGuard Home"},
	{id: "tailscale", title: "Tailscale"},
	{id: "dnscrypt-proxy2", title: "DNSCrypt Proxy"},
	{id: "knot-dig", title: "kdig"},
	{id: "iperf3", title: "iPerf3"},
	{id: "vnstat2", title: "vnStat"},
}

func entwareAppDirectory(arch string) string {
	switch arch {
	case "aarch64-3.10":
		return "aarch64-k3.10"
	case "mips-3.4":
		return "mipssf-k3.4"
	case "mipsel-3.4":
		return "mipselsf-k3.4"
	default:
		return ""
	}
}

func fetchEntwareApps(ctx context.Context, arch string) (map[string]routerAppAsset, error) {
	dir := entwareAppDirectory(arch)
	if dir == "" {
		return nil, errors.New("нет индекса Entware для этой архитектуры")
	}
	base := entwareFeed + dir + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"Packages.gz", nil)
	if err != nil {
		return nil, err
	}
	resp, err := routerAppClient(10 * time.Second).Do(req)
	if err != nil {
		return nil, errors.New("репозиторий Entware недоступен")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("репозиторий Entware: HTTP %d", resp.StatusCode)
	}
	archive, err := gzip.NewReader(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, errors.New("индекс Entware не распознан")
	}
	defer archive.Close()
	return parseEntwareApps(archive, arch, base)
}

var entwareFilename = regexp.MustCompile(`^[A-Za-z0-9_.+~%-]+\.ipk$`)

func parseEntwareApps(index io.Reader, arch, base string) (map[string]routerAppAsset, error) {
	wanted := make(map[string]bool, len(entwareApps))
	for _, item := range entwareApps {
		wanted[item.id] = true
	}
	out := make(map[string]routerAppAsset)
	limit := &io.LimitedReader{R: index, N: 4 << 20}
	reader := bufio.NewScanner(limit)
	reader.Buffer(make([]byte, 4096), 128<<10)
	fields := make(map[string]string)
	flush := func() {
		id, version, name, sha := fields["Package"], fields["Version"], fields["Filename"], fields["SHA256sum"]
		if wanted[id] && fields["Architecture"] == arch && routerAppVersion.MatchString(version) &&
			entwareFilename.MatchString(name) && !strings.Contains(name, "%") &&
			strings.HasPrefix(name, id+"_") && strings.HasSuffix(name, "_"+arch+".ipk") {
			size, sizeErr := strconv.ParseInt(fields["Size"], 10, 64)
			_, hashErr := hex.DecodeString(sha)
			if sizeErr == nil && size > 0 && size <= maxRouterAppSize && len(sha) == 64 && hashErr == nil {
				out[id] = routerAppAsset{version: version, target: base + name, hash: sha, size: size}
			}
		}
		clear(fields)
	}
	for reader.Scan() {
		line := reader.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if key, value, ok := strings.Cut(line, ": "); ok {
			switch key {
			case "Package", "Version", "Filename", "SHA256sum", "Size", "Architecture":
				fields[key] = strings.TrimSpace(value)
			}
		}
	}
	if reader.Err() != nil || limit.N == 0 {
		return nil, errors.New("не удалось прочитать индекс Entware")
	}
	flush()
	return out, nil
}
