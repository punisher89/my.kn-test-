package pilot

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestRouterAppsInventoryParsing(t *testing.T) {
	installed := installedRouterApps("awg-manager - 2.21.2\nrouterforge-core - 1.0.0 - RouterForge\nignored - invalid\n")
	if installed["awg-manager"] != "2.21.2" || installed["routerforge-core"] != "1.0.0" || installed["ignored"] != "" {
		t.Fatalf("unexpected packages: %v", installed)
	}
	if arch := routerAppArch("arch all 100\narch aarch64-3.10_kn 200"); arch != "aarch64-3.10" {
		t.Fatalf("unexpected architecture: %q", arch)
	}
	if arch := routerAppArch("arch x64 200"); arch != "" {
		t.Fatalf("unexpected architecture: %q", arch)
	}
}

func TestRouterAppPackageMetadataAndDigest(t *testing.T) {
	const payload = "test-ipk"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	metadata := fmt.Sprintf(`{"assets":[{"name":"awg-manager_2.21.2_aarch64-3.10-kn.ipk",
	  "browser_download_url":"https://github.com/hoaxisr/awg-manager/releases/download/v2.21.2/awg-manager_2.21.2_aarch64-3.10-kn.ipk",
	  "digest":"sha256:%s","size":%d}]}`, digest, len(payload))
	spec := routerApps[0]
	asset, err := selectRouterApp(strings.NewReader(metadata), spec, "aarch64-3.10")
	if err != nil || asset.version != "2.21.2" {
		t.Fatalf("asset=%+v, error=%v", asset, err)
	}
	for _, value := range []string{
		strings.ReplaceAll(metadata, "github.com/hoaxisr/awg-manager", "github.com/other/project"),
		strings.ReplaceAll(metadata, "sha256:", ""),
		strings.ReplaceAll(metadata, "aarch64-3.10", "mipsel-3.4"),
	} {
		if _, err := selectRouterApp(strings.NewReader(value), spec, "aarch64-3.10"); err == nil {
			t.Fatal("accepted package with invalid metadata")
		}
	}
	dir := t.TempDir()
	if err := writeRouterApp(strings.NewReader(payload), asset, filepath.Join(dir, "valid.ipk")); err != nil {
		t.Fatal(err)
	}
	if err := writeRouterApp(strings.NewReader("fake-ipk"), asset, filepath.Join(dir, "invalid.ipk")); err == nil {
		t.Fatal("accepted payload with mismatched SHA-256")
	}
}
