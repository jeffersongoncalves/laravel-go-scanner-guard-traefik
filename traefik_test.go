package scannerguardtraefik_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
	sgtraefik "github.com/jeffersongoncalves/laravel-go-scanner-guard-traefik"
	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"
)

type dynamic struct {
	HTTP struct {
		Middlewares map[string]struct {
			Plugin map[string]map[string][]string `json:"plugin"`
		} `json:"middlewares"`
	} `json:"http"`
}

func ips(t *testing.T, body []byte) []string {
	t.Helper()
	var d dynamic
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return d.HTTP.Middlewares["scanner-guard"].Plugin["denyip"]["ipDenyList"]
}

func TestDynamicConfigurationNeverHasAnEmptyList(t *testing.T) {
	cfg := sgtraefik.DefaultConfig()
	body, _ := json.Marshal(cfg.Dynamic([]sg.DenylistEntry{{IP: "185.177.72.0/24"}, {IP: "203.0.113.7"}}))
	if string(body) != `{"http":{"middlewares":{"scanner-guard":{"plugin":{"denyip":{"ipDenyList":["185.177.72.0/24","203.0.113.7"]}}}}}}` {
		t.Errorf("got %s", body)
	}
	empty, _ := json.Marshal(cfg.Dynamic(nil))
	if got := ips(t, empty); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("empty = %v", got)
	}
}

func TestTheEndpointNeedsTheTokenAndTheSinkWritesTheFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "scanner-guard.yml")
	traefik := sgtraefik.New()
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{vf.New(), sg.New(func(cfg *sg.Config) {
			cfg.SyncOnBan = false
			cfg.Sinks = append(cfg.Sinks, traefik)
		}), traefik},
	}, laraveltest.Env(map[string]string{
		"DATABASE_URL":                  "sqlite::memory:",
		"SCANNER_GUARD_TRAEFIK_ENABLED": "true",
		"SCANNER_GUARD_TRAEFIK_TOKEN":   "secret-token",
		"SCANNER_GUARD_TRAEFIK_FILE":    file,
	}), laraveltest.RefreshDatabase)

	get := func(token string) (int, []byte) {
		req := httptest.NewRequest("GET", "http://example.com/scanner-guard/traefik", nil)
		req.RemoteAddr = "192.0.2.200:1234"
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := client.Do(req)
		return res.Status, []byte(res.Body)
	}
	if status, _ := get(""); status != 403 {
		t.Errorf("no token = %d", status)
	}
	if status, _ := get("wrong"); status != 403 {
		t.Errorf("wrong token = %d", status)
	}

	ctx := client.Context()
	guard := sg.From(ctx)
	if _, err := guard.Ban(ctx, sg.BanRequest{IP: "203.0.113.7", Reason: "scanner_path", MatchedValue: "x"}); err != nil {
		t.Fatal(err)
	}
	if failed, err := guard.SyncDenylist(ctx); err != nil || len(failed) > 0 {
		t.Fatalf("sync = %v, %v", failed, err)
	}

	status, body := get("secret-token")
	if status != 200 || !slices.Equal(ips(t, body), []string{"203.0.113.7"}) {
		t.Errorf("endpoint = %d %s", status, body)
	}
	written, err := os.ReadFile(file)
	if err != nil || !slices.Equal(ips(t, written), []string{"203.0.113.7"}) {
		t.Errorf("file = %s, %v", written, err)
	}
}
