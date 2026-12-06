// Package scannerguardtraefik is the Traefik integration for laravel-go-scanner-guard: the
// denylist as a Traefik dynamic configuration (a denyip plugin middleware), written to a file for
// the file provider or served to the HTTP provider.
package scannerguardtraefik

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

// Config holds the SCANNER_GUARD_TRAEFIK_* settings.
type Config struct {
	Enabled bool   // SCANNER_GUARD_TRAEFIK_ENABLED: register the GET endpoint. Default false
	Path    string // SCANNER_GUARD_TRAEFIK_PATH, default scanner-guard/traefik
	Token   string // SCANNER_GUARD_TRAEFIK_TOKEN: required bearer token; "" = the endpoint always answers 403
	// SCANNER_GUARD_TRAEFIK_FILE: the file provider's file. "" = Sync does nothing.
	File       string
	Middleware string // SCANNER_GUARD_TRAEFIK_MIDDLEWARE: name routers reference (scanner-guard@file)
	Plugin     string // SCANNER_GUARD_TRAEFIK_PLUGIN: key under experimental.plugins, default denyip
	ListKey    string // SCANNER_GUARD_TRAEFIK_LIST_KEY: the plugin's IP list option, default ipDenyList
	// Served when nothing is banned (denyip refuses an empty list): TEST-NET-1, never a client.
	Placeholder string
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{
		Path: "scanner-guard/traefik", Middleware: "scanner-guard", Plugin: "denyip",
		ListKey: "ipDenyList", Placeholder: "192.0.2.1",
	}
}

// Dynamic is the dynamic configuration holding the deny middleware with entries' IPs.
func (c Config) Dynamic(entries []sg.DenylistEntry) map[string]any {
	ips := make([]string, 0, max(len(entries), 1))
	for _, entry := range entries {
		ips = append(ips, entry.IP)
	}
	if len(ips) == 0 {
		ips = append(ips, c.Placeholder)
	}
	plugin := map[string]any{c.Plugin: map[string]any{c.ListKey: ips}}
	return map[string]any{"http": map[string]any{"middlewares": map[string]any{c.Middleware: map[string]any{"plugin": plugin}}}}
}

// Sink is the package (it reads SCANNER_GUARD_TRAEFIK_*, adds the endpoint and the command) and
// the file sink: hand it to scanner-guard's Config.Sinks.
type Sink struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *Sink {
	s := &Sink{configure: configure}
	s.load(func(string) string { return "" })
	return s
}

func (s *Sink) load(env func(name string) string) {
	cfg := DefaultConfig()
	set := func(target *string, name string) {
		if v := strings.TrimSpace(env("SCANNER_GUARD_TRAEFIK_" + name)); v != "" {
			*target = v
		}
	}
	cfg.Enabled = strings.EqualFold(strings.TrimSpace(env("SCANNER_GUARD_TRAEFIK_ENABLED")), "true")
	set(&cfg.Path, "PATH")
	set(&cfg.Token, "TOKEN")
	set(&cfg.File, "FILE")
	set(&cfg.Middleware, "MIDDLEWARE")
	set(&cfg.Plugin, "PLUGIN")
	set(&cfg.ListKey, "LIST_KEY")
	for _, configure := range s.configure {
		configure(&cfg)
	}
	s.config = cfg
}

// Register reads SCANNER_GUARD_TRAEFIK_*, adds scanner-guard:traefik-write and, when enabled,
// GET /{path} (bare: a machine-to-machine GET needs no session or CSRF).
func (s *Sink) Register(app *laravel.Registrar) error {
	env := app.Env()
	s.load(func(name string) string { return env.String(name, "") })
	app.Services(s)
	app.Commands(&WriteCommand{})
	if s.config.Enabled {
		app.Bare(func(route *routing.Router, _ *config.Config) {
			route.Get("/"+strings.Trim(s.config.Path, "/"), s.dynamicConfig)
		})
	}
	return nil
}

// From returns the package installed on ctx's application.
func From(ctx context.Context) *Sink { return laravel.ServicesOf[*Sink](ctx) }

// Config returns the settings in use.
func (s *Sink) Config() Config { return s.config }

// Name is "traefik".
func (*Sink) Name() string { return "traefik" }

// Sync writes the file (when one is set). The file outlives the app: when the app is down
// Traefik keeps the last list.
func (s *Sink) Sync(_ context.Context, entries []sg.DenylistEntry) error {
	if s.config.File == "" {
		return nil
	}
	return s.Write(s.config.File, entries)
}

// Write writes the dynamic configuration to path (JSON, which is valid YAML) when it changed.
func (s *Sink) Write(path string, entries []sg.DenylistEntry) error {
	if path == "" {
		return errors.New("no Traefik file: set SCANNER_GUARD_TRAEFIK_FILE")
	}
	body, err := json.MarshalIndent(s.config.Dynamic(entries), "", "  ")
	if err != nil {
		return err
	}
	return sg.SyncFile(path, string(body)+"\n", "")
}

// dynamicConfig is GET /{path}, polled by Traefik's HTTP provider. 403 unless
// Authorization: Bearer <token>.
func (s *Sink) dynamicConfig(r *web.Request) *web.Response {
	sent := r.BearerToken()
	if s.config.Token == "" || subtle.ConstantTimeCompare([]byte(s.config.Token), []byte(sent)) != 1 {
		return web.Abort(403)
	}
	entries, err := sg.From(r).DenylistEntries(r)
	if err != nil {
		return web.Fail(err)
	}
	res := web.JSON(s.config.Dynamic(entries))
	res.Header.Set("Cache-Control", "no-store")
	return res
}

// WriteCommand is scanner-guard:traefik-write [path]: write the file once (at boot, or by hand).
type WriteCommand struct{}

func (*WriteCommand) Name() string { return "scanner-guard:traefik-write" }
func (*WriteCommand) Description() string {
	return "Write the denylist as a Traefik dynamic configuration file"
}
func (*WriteCommand) Flags(*flag.FlagSet) {}
func (*WriteCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "path", Description: "Defaults to SCANNER_GUARD_TRAEFIK_FILE"}}
}
func (*WriteCommand) Run(ctx context.Context, out *console.Console) error {
	s := From(ctx)
	path := s.config.File
	if len(out.Args) > 0 {
		path = out.Args[0]
	}
	entries, err := sg.From(ctx).DenylistEntries(ctx)
	if err != nil {
		return err
	}
	if err := s.Write(path, entries); err != nil {
		return err
	}
	out.Successf("Traefik file is up to date.")
	return nil
}
