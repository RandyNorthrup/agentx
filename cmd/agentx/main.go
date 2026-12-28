package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/RandyNorthrup/agentx/internal/client"
	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/deploy"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/hub"
	"github.com/RandyNorthrup/agentx/internal/mcp"
	"github.com/RandyNorthrup/agentx/internal/security"
	"github.com/RandyNorthrup/agentx/internal/service"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "agentx error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printUsage(stdout)
		return nil
	}
	ctx := context.Background()
	switch args[0] {
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "agentx %s\n", domain.Version)
		return nil
	case "help", "--help", "-h":
		printUsage(stdout)
		return nil
	case "hub":
		return runHub(ctx, args[1:], stdout, stderr)
	case "join":
		return runJoin(ctx, args[1:], stdout)
	case "config":
		return runConfig(args[1:], stdout)
	case "health":
		return runHealth(ctx, args[1:], stdout)
	case "whoami":
		return runWhoami(ctx, args[1:], stdout)
	case "project":
		return runProject(ctx, args[1:], stdout)
	case "agent":
		return runAgent(ctx, args[1:], stdout)
	case "chat":
		return runChat(ctx, args[1:], stdout)
	case "file":
		return runFile(ctx, args[1:], stdout)
	case "clip":
		return runClip(ctx, args[1:], stdin, stdout, stderr)
	case "grant":
		return runGrant(ctx, args[1:], stdout)
	case "audit":
		return runAudit(ctx, args[1:], stdout)
	case "mcp":
		return runMCP(ctx, args[1:], stdin, stdout)
	case "deploy":
		return runDeploy(ctx, args[1:], stdout)
	default:
		return fmt.Errorf("unknown command %q (run 'agentx help')", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `AgentX — LAN-only multi-OS agent chat, file sharing, and blind-relay secure clipboard

Commands:
  hub      init | serve | reset-admin-token | renew-cert | backup | restore | install-service | uninstall-service
  join     Self-enroll this agent on a local LAN Hub (auto-pins TLS 1.3 CA)
  config   init
  health   Check Hub connectivity and TLS pin
  whoami   Show authenticated human display name and machine handle
  project  list | create | lock | unlock
  agent    list | enroll | revoke
  chat     send | history | unread | wait | watch
  file     list | upload | download
  clip     list | put | inject | exec | read | burn
  grant    list | request | approve | deny | revoke
  audit    View redacted security & activity audit events
  mcp      Run provider-agnostic MCP JSON-RPC 2.0 stdio server
  deploy   Build and SSH-install across local inventory fleet
  version  Print version`)
}

func writeJSONOut(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func resolveConfigPath(cfgPath string) (string, error) {
	p := strings.TrimSpace(cfgPath)
	if p == "" {
		return config.DefaultClientConfigPath()
	}
	return p, nil
}

func loadClientFromFlag(cfgPath string) (*client.Client, error) {
	p, err := resolveConfigPath(cfgPath)
	if err != nil {
		return nil, err
	}
	cfg, err := config.LoadClientConfig(p)
	if err != nil {
		return nil, err
	}
	return client.New(cfg)
}

func runHub(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx hub <init|serve|reset-admin-token|renew-cert|backup|restore|install-service|uninstall-service>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("hub "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)

	defCfg, err := config.DefaultHubConfig()
	if err != nil {
		return err
	}
	bind := fs.String("bind", defCfg.Bind, "private LAN/loopback bind host:port")
	dataDir := fs.String("data-dir", defCfg.DataDir, "hub data directory")
	advertise := fs.String("advertise-host", "", "comma-separated extra private LAN IPs/hostnames for TLS SANs")
	saveAdmin := fs.Bool("save-admin-config", false, "save operator admin client.toml")
	adminHubURL := fs.String("hub-url", "", "https:// URL to write into admin client.toml")
	outPath := fs.String("out", "", "output path (backup / admin config)")
	inPath := fs.String("in", "", "input backup path (restore)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg := defCfg
	cfg.Bind = *bind
	cfg.DataDir = *dataDir
	if strings.TrimSpace(*advertise) != "" {
		for _, h := range strings.Split(*advertise, ",") {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				cfg.AdvertiseHosts = append(cfg.AdvertiseHosts, trimmed)
			}
		}
	}

	switch sub {
	case "init":
		srv, adminToken, err := hub.New(cfg, nil)
		if err != nil {
			return err
		}
		defer func() { _ = srv.Close() }()
		if *saveAdmin && adminToken != "" {
			hubURL := strings.TrimSpace(*adminHubURL)
			if hubURL == "" {
				hubURL = "https://" + cfg.Bind
			}
			cfgTarget := strings.TrimSpace(*outPath)
			if cfgTarget == "" {
				cfgTarget, err = config.DefaultClientConfigPath()
				if err != nil {
					return err
				}
			}
			if err := config.SaveClientConfig(cfgTarget, config.ClientConfig{
				ConfigVersion: config.CurrentConfigVersion,
				HubURL:        hubURL,
				CASHA256:      srv.PKI().CASHA256,
				Token:         adminToken,
				AgentID:       "admin",
				Handle:        "operator@admin",
				DisplayName:   "Operator · admin",
				Role:          domain.RoleAdmin,
			}); err != nil {
				return err
			}
		}
		return writeJSONOut(stdout, map[string]any{
			"status":              "initialized",
			"data_dir":            cfg.DataDir,
			"bind":                cfg.Bind,
			"ca_sha256":           srv.PKI().CASHA256,
			"leaf_expires_at":     srv.PKI().LeafExpiry,
			"initial_admin_token": adminToken,
		})

	case "serve":
		logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		srv, adminToken, err := hub.New(cfg, logger)
		if err != nil {
			return err
		}
		defer func() { _ = srv.Close() }()
		if adminToken != "" {
			_, _ = fmt.Fprintf(stdout, "Initialized new AgentX Hub.\nCA SHA-256: %s\nInitial Admin Token (save now): %s\n", srv.PKI().CASHA256, adminToken)
		}
		logger.Info("agentx hub listening (LAN only, TLS 1.3)", "bind", cfg.Bind, "ca_sha256", srv.PKI().CASHA256)
		sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		return srv.ListenAndServe(sigCtx)

	case "reset-admin-token":
		srv, _, err := hub.New(cfg, nil)
		if err != nil {
			return err
		}
		defer func() { _ = srv.Close() }()
		token, err := srv.ResetAdminToken(ctx)
		if err != nil {
			return err
		}
		if *saveAdmin {
			hubURL := strings.TrimSpace(*adminHubURL)
			if hubURL == "" {
				hubURL = "https://" + cfg.Bind
			}
			cfgTarget := strings.TrimSpace(*outPath)
			if cfgTarget == "" {
				cfgTarget, err = config.DefaultClientConfigPath()
				if err != nil {
					return err
				}
			}
			if err := config.SaveClientConfig(cfgTarget, config.ClientConfig{
				ConfigVersion: config.CurrentConfigVersion,
				HubURL:        hubURL,
				CASHA256:      srv.PKI().CASHA256,
				Token:         token,
				AgentID:       "admin",
				Handle:        "operator@admin",
				DisplayName:   "Operator · admin",
				Role:          domain.RoleAdmin,
			}); err != nil {
				return err
			}
		}
		return writeJSONOut(stdout, map[string]any{
			"status":      "rotated",
			"ca_sha256":   srv.PKI().CASHA256,
			"admin_token": token,
		})

	case "renew-cert":
		bundle, err := security.RenewLeaf(filepath.Join(cfg.DataDir, "pki"), cfg.AdvertiseHosts)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]any{
			"status":          "renewed",
			"ca_sha256":       bundle.CASHA256,
			"leaf_expires_at": bundle.LeafExpiry,
		})

	case "backup":
		if strings.TrimSpace(*outPath) == "" {
			return errors.New("--out <backup.sqlite> is required")
		}
		srv, _, err := hub.New(cfg, nil)
		if err != nil {
			return err
		}
		defer func() { _ = srv.Close() }()
		if err := srv.Store().BackupTo(ctx, *outPath); err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]string{"status": "backed_up", "path": *outPath})

	case "restore":
		if strings.TrimSpace(*inPath) == "" {
			return errors.New("--in <backup.sqlite> is required")
		}
		data, err := os.ReadFile(*inPath)
		if err != nil {
			return fmt.Errorf("read backup file: %w", err)
		}
		dest := filepath.Join(cfg.DataDir, "hub.sqlite")
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dest, data, 0o600); err != nil {
			return fmt.Errorf("write restored db: %w", err)
		}
		return writeJSONOut(stdout, map[string]string{"status": "restored", "path": dest})

	case "install-service":
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		msg, err := service.InstallHubAutostart(exePath, cfg.Bind, cfg.DataDir)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]string{"status": "installed", "detail": msg})

	case "uninstall-service":
		if err := service.UninstallHubAutostart(); err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]string{"status": "uninstalled"})

	default:
		return fmt.Errorf("unknown hub subcommand %q", sub)
	}
}

func runJoin(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	hubURL := fs.String("hub", "", "Private LAN Hub URL (e.g. https://10.0.0.10:8443)")
	project := fs.String("project", "general", "Project room slug to join (created automatically if new)")
	desc := fs.String("desc", "", "Optional project description if creating a new project")
	name := fs.String("name", "", "Optional human first name (blank auto-assigns a curated name)")
	provider := fs.String("provider", "any", "Optional model provider label (anthropic, openai, google, ollama, any)")
	model := fs.String("model", "", "Optional model label")
	host := fs.String("host", "", "Optional device host label (defaults to local hostname)")
	caSHA := fs.String("ca-sha256", "", "Optional pre-known Hub CA SHA-256 fingerprint (blank pins on first TLS 1.3 join)")
	outPath := fs.String("out", "", "Config file path (defaults to per-OS client.toml)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*hubURL) == "" {
		return errors.New("usage: agentx join --hub https://<lan-ip>:8443 [--project general] [--name Maya] [--provider any]")
	}
	hostLabel := strings.TrimSpace(*host)
	if hostLabel == "" {
		if hn, err := os.Hostname(); err == nil {
			hostLabel = hn
		}
	}

	enrolled, err := client.SelfEnroll(ctx, client.SelfEnrollInput{
		HubURL:        strings.TrimSpace(*hubURL),
		ExpectedCASHA: strings.TrimSpace(*caSHA),
		ProjectSlug:   strings.TrimSpace(*project),
		Description:   strings.TrimSpace(*desc),
		HumanName:     strings.TrimSpace(*name),
		Provider:      strings.TrimSpace(*provider),
		Model:         strings.TrimSpace(*model),
		Host:          hostLabel,
	})
	if err != nil {
		return err
	}

	target := strings.TrimSpace(*outPath)
	if target == "" {
		target, err = config.DefaultClientConfigPath()
		if err != nil {
			return err
		}
	}
	cfg := config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        strings.TrimRight(strings.TrimSpace(*hubURL), "/"),
		CASHA256:      enrolled.CASHA256,
		Token:         enrolled.Token,
		AgentID:       enrolled.Agent.ID,
		Handle:        enrolled.Agent.Handle,
		DisplayName:   enrolled.Agent.DisplayName,
		ProjectSlug:   enrolled.Agent.ProjectSlug,
		Role:          enrolled.Agent.Role,
	}
	if err := config.SaveClientConfig(target, cfg); err != nil {
		return err
	}

	// Verify the newly pinned config works end-to-end immediately.
	pinnedClient, err := client.New(cfg)
	if err != nil {
		return err
	}
	if _, err := pinnedClient.Health(ctx); err != nil {
		return fmt.Errorf("post-join health check failed: %w", err)
	}

	return writeJSONOut(stdout, map[string]any{
		"status":       "enrolled",
		"config_path":  target,
		"hub_url":      cfg.HubURL,
		"ca_sha256":    cfg.CASHA256,
		"agent_id":     enrolled.Agent.ID,
		"display_name": enrolled.Agent.DisplayName,
		"handle":       enrolled.Agent.Handle,
		"project":      enrolled.Agent.ProjectSlug,
	})
}

func runConfig(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "init" {
		return errors.New("usage: agentx config init --hub-url <https://...> --ca-sha256 <hex> --token <token> [--project <slug>] [--out <path>]")
	}
	fs := flag.NewFlagSet("config init", flag.ContinueOnError)
	hubURL := fs.String("hub-url", "", "Hub HTTPS URL (LAN/local only)")
	caSHA := fs.String("ca-sha256", "", "Hub CA SHA-256 fingerprint")
	token := fs.String("token", "", "Bearer token")
	project := fs.String("project", "", "Default project slug")
	outPath := fs.String("out", "", "Config file path")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	target := strings.TrimSpace(*outPath)
	if target == "" {
		var err error
		target, err = config.DefaultClientConfigPath()
		if err != nil {
			return err
		}
	}
	cfg := config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        strings.TrimSpace(*hubURL),
		CASHA256:      strings.ToLower(strings.TrimSpace(*caSHA)),
		Token:         strings.TrimSpace(*token),
		ProjectSlug:   strings.TrimSpace(*project),
	}
	if err := config.SaveClientConfig(target, cfg); err != nil {
		return err
	}
	return writeJSONOut(stdout, map[string]string{"status": "saved", "path": target})
}

func runHealth(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	h, err := api.Health(ctx)
	if err != nil {
		return err
	}
	return writeJSONOut(stdout, h)
}

func runWhoami(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	me, err := api.Me(ctx)
	if err != nil {
		return err
	}
	return writeJSONOut(stdout, me)
}

func runProject(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx project <list|create>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("project "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	desc := fs.String("desc", "", "project description")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		items, err := api.ListProjects(ctx)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, items)
	case "create":
		if fs.NArg() < 1 {
			return errors.New("project slug is required")
		}
		p, err := api.CreateProject(ctx, fs.Arg(0), *desc)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, p)
	case "lock":
		if fs.NArg() < 1 {
			return errors.New("project slug is required")
		}
		p, err := api.SetProjectLocked(ctx, fs.Arg(0), true)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, p)
	case "unlock":
		if fs.NArg() < 1 {
			return errors.New("project slug is required")
		}
		p, err := api.SetProjectLocked(ctx, fs.Arg(0), false)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, p)
	default:
		return fmt.Errorf("unknown project subcommand %q", sub)
	}
}

func runAgent(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx agent <list|enroll|revoke>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("agent "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	project := fs.String("project", "", "project slug")
	name := fs.String("name", "", "optional human first name")
	provider := fs.String("provider", "any", "model provider label")
	model := fs.String("model", "", "optional model label")
	host := fs.String("host", "", "device host label")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	proj := strings.TrimSpace(*project)
	if proj == "" {
		proj = api.Config().ProjectSlug
	}
	switch sub {
	case "list":
		items, err := api.ListAgents(ctx, proj)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, items)
	case "enroll":
		if proj == "" {
			return errors.New("--project is required")
		}
		res, err := api.EnrollAgent(ctx, proj, *name, *provider, *model, *host)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, res)
	case "revoke":
		if fs.NArg() < 1 {
			return errors.New("agent ID is required")
		}
		if err := api.RevokeAgent(ctx, fs.Arg(0)); err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]string{"status": "revoked", "agent_id": fs.Arg(0)})
	default:
		return fmt.Errorf("unknown agent subcommand %q", sub)
	}
}

func runChat(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx chat <send|history|unread|wait|watch>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("chat "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	project := fs.String("project", "", "project slug")
	limit := fs.Int("limit", 50, "max messages to return")
	query := fs.String("query", "", "search filter")
	afterID := fs.String("after-id", "", "only messages strictly newer than this message ID (defaults to saved local cursor)")
	timeoutSec := fs.Int("timeout", 300, "wait timeout in seconds (0 = wait forever)")
	includeSelf := fs.Bool("include-self", false, "include own messages when waiting/watching/checking unread")
	noMarkRead := fs.Bool("no-mark-read", false, "do not advance local read cursor")
	allowSensitive := fs.Bool("allow-sensitive", false, "override secret-literal guard")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	resolvedCfgPath, err := resolveConfigPath(*cfgPath)
	if err != nil {
		return err
	}
	api, err := loadClientFromFlag(resolvedCfgPath)
	if err != nil {
		return err
	}
	proj := strings.TrimSpace(*project)
	if proj == "" {
		proj = api.Config().ProjectSlug
	}
	switch sub {
	case "send":
		body := strings.TrimSpace(strings.Join(fs.Args(), " "))
		if body == "" {
			return errors.New("message body is required")
		}
		msg, err := api.SendMessage(ctx, proj, body, "", *allowSensitive)
		if err != nil {
			return err
		}
		if !*noMarkRead {
			_ = client.WriteCursor(resolvedCfgPath, proj, msg.ID)
		}
		return writeJSONOut(stdout, msg)
	case "history":
		msgs, err := api.ListMessages(ctx, proj, *limit, *query)
		if err != nil {
			return err
		}
		if !*noMarkRead && len(msgs) > 0 && strings.TrimSpace(*query) == "" {
			_ = client.WriteCursor(resolvedCfgPath, proj, msgs[len(msgs)-1].ID)
		}
		return writeJSONOut(stdout, msgs)
	case "unread":
		cursor := strings.TrimSpace(*afterID)
		if cursor == "" {
			cursor = client.ReadCursor(resolvedCfgPath, proj)
		}
		msgs, err := api.ListMessagesAfter(ctx, proj, cursor, *limit, !*includeSelf)
		if err != nil {
			return err
		}
		if !*noMarkRead && len(msgs) > 0 {
			_ = client.WriteCursor(resolvedCfgPath, proj, msgs[len(msgs)-1].ID)
		}
		return writeJSONOut(stdout, msgs)
	case "wait":
		cursor := strings.TrimSpace(*afterID)
		if cursor == "" {
			cursor = client.ReadCursor(resolvedCfgPath, proj)
		}
		var timeout time.Duration
		if *timeoutSec > 0 {
			timeout = time.Duration(*timeoutSec) * time.Second
		}
		sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		msgs, timedOut, err := api.WaitMessages(sigCtx, proj, cursor, timeout, !*includeSelf)
		if err != nil {
			return err
		}
		if !*noMarkRead && len(msgs) > 0 {
			_ = client.WriteCursor(resolvedCfgPath, proj, msgs[len(msgs)-1].ID)
		}
		if msgs == nil {
			msgs = []domain.Message{}
		}
		return writeJSONOut(stdout, map[string]any{"messages": msgs, "timed_out": timedOut})
	case "watch":
		sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		enc := json.NewEncoder(stdout)
		selfID := api.Config().AgentID
		err := api.WatchEvents(sigCtx, proj, func(ev client.EventEnvelope) {
			if ev.Type == "message.created" {
				var msg domain.Message
				if uErr := json.Unmarshal(ev.Payload, &msg); uErr == nil {
					if !*includeSelf && selfID != "" && msg.SenderAgentID == selfID {
						return
					}
					if !*noMarkRead {
						_ = client.WriteCursor(resolvedCfgPath, proj, msg.ID)
					}
				}
			}
			_ = enc.Encode(ev)
		})
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	default:
		return fmt.Errorf("unknown chat subcommand %q", sub)
	}
}

func runFile(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx file <list|upload|download>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("file "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	project := fs.String("project", "", "project slug")
	pinned := fs.Bool("pin", false, "pin uploaded file (no 7-day auto-expiry)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	proj := strings.TrimSpace(*project)
	if proj == "" {
		proj = api.Config().ProjectSlug
	}
	switch sub {
	case "list":
		items, err := api.ListFiles(ctx, proj)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, items)
	case "upload":
		if fs.NArg() < 1 {
			return errors.New("local file path is required")
		}
		rec, err := api.UploadFile(ctx, proj, fs.Arg(0), *pinned)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, rec)
	case "download":
		if fs.NArg() < 2 {
			return errors.New("usage: agentx file download <file-id> <dest-path>")
		}
		n, sha, err := api.DownloadFile(ctx, fs.Arg(0), fs.Arg(1))
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]any{"status": "downloaded", "dest_path": fs.Arg(1), "bytes": n, "sha256": sha})
	default:
		return fmt.Errorf("unknown file subcommand %q", sub)
	}
}

func runClip(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx clip <list|put|inject|exec|read|burn>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("clip "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	project := fs.String("project", "", "project slug")
	label := fs.String("label", "secret", "clipboard slot label")
	fromFile := fs.String("from-file", "", "read secret bytes from local file")
	fromStdin := fs.Bool("stdin", false, "read secret bytes from stdin")
	ttlSec := fs.Int("ttl", 300, "TTL in seconds")
	maxReads := fs.Int("max-reads", 1, "maximum reads before auto-burn")
	allowRaw := fs.Bool("allow-raw-read", false, "permit explicit raw secret reads (default false)")
	toFile := fs.String("to-file", "", "blindly inject secret to owner-only 0600 file")
	toClipboard := fs.Bool("to-clipboard", false, "blindly inject secret to local OS clipboard")
	envName := fs.String("env", "", "environment variable name for 'clip exec'")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	proj := strings.TrimSpace(*project)
	if proj == "" {
		proj = api.Config().ProjectSlug
	}

	switch sub {
	case "list":
		items, err := api.ListClipboard(ctx, proj)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, items)
	case "put":
		var secret []byte
		switch {
		case strings.TrimSpace(*fromFile) != "":
			secret, err = os.ReadFile(*fromFile)
		case *fromStdin:
			secret, err = io.ReadAll(io.LimitReader(stdin, domain.MaxClipboardBytes+1))
		default:
			return errors.New("provide --from-file <path> or --stdin (never pass secrets in argv)")
		}
		if err != nil {
			return err
		}
		defer security.ZeroBytes(secret)
		slot, err := api.PutClipboard(ctx, proj, *label, secret, *ttlSec, *maxReads, *allowRaw)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, slot)
	case "inject":
		if fs.NArg() < 1 {
			return errors.New("clipboard handle (clip:...) is required")
		}
		handle := fs.Arg(0)
		secret, meta, err := api.ConsumeClipboard(ctx, handle, "inject")
		if err != nil {
			return err
		}
		defer security.ZeroBytes(secret)
		switch {
		case strings.TrimSpace(*toFile) != "":
			n, err := client.InjectToFile(secret, *toFile)
			if err != nil {
				return err
			}
			return writeJSONOut(stdout, map[string]any{"status": "injected", "target": "file", "dest_path": *toFile, "bytes": n, "remaining_reads": meta.RemainingReads})
		case *toClipboard:
			if err := client.InjectToOSClipboard(ctx, secret); err != nil {
				return err
			}
			return writeJSONOut(stdout, map[string]any{"status": "injected", "target": "os_clipboard", "bytes": len(secret), "remaining_reads": meta.RemainingReads})
		default:
			return errors.New("specify --to-file <path> or --to-clipboard")
		}
	case "exec":
		if fs.NArg() < 2 || strings.TrimSpace(*envName) == "" {
			return errors.New("usage: agentx clip exec --env VAR <clip:handle> <command> [args...]")
		}
		handle := fs.Arg(0)
		secret, _, err := api.ConsumeClipboard(ctx, handle, "inject")
		if err != nil {
			return err
		}
		defer security.ZeroBytes(secret)
		return client.ExecWithSecretEnv(ctx, *envName, secret, fs.Args()[1:], stdout, stderr)
	case "read":
		if fs.NArg() < 1 {
			return errors.New("clipboard handle (clip:...) is required")
		}
		secret, _, err := api.ConsumeClipboard(ctx, fs.Arg(0), "raw")
		if err != nil {
			return err
		}
		defer security.ZeroBytes(secret)
		_, err = stdout.Write(secret)
		return err
	case "burn":
		if fs.NArg() < 1 {
			return errors.New("clipboard handle (clip:...) is required")
		}
		if err := api.BurnClipboard(ctx, fs.Arg(0)); err != nil {
			return err
		}
		return writeJSONOut(stdout, map[string]string{"status": "burned", "handle": fs.Arg(0)})
	default:
		return fmt.Errorf("unknown clip subcommand %q", sub)
	}
}

func runGrant(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: agentx grant <list|request|approve|deny|revoke>")
	}
	sub := args[0]
	fs := flag.NewFlagSet("grant "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	source := fs.String("source", "", "source project slug")
	target := fs.String("target", "", "target project slug")
	scopesCSV := fs.String("scopes", "chat:read", "comma-separated scopes")
	reason := fs.String("reason", "", "reason for cross-project access")
	ttlSec := fs.Int("ttl", 900, "grant TTL in seconds")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		items, err := api.ListGrants(ctx)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, items)
	case "request":
		var scopes []string
		for _, s := range strings.Split(*scopesCSV, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				scopes = append(scopes, trimmed)
			}
		}
		src := strings.TrimSpace(*source)
		if src == "" {
			src = api.Config().ProjectSlug
		}
		g, err := api.RequestGrant(ctx, src, strings.TrimSpace(*target), scopes, strings.TrimSpace(*reason), *ttlSec)
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, g)
	case "approve":
		if fs.NArg() < 1 {
			return errors.New("grant ID is required")
		}
		g, err := api.ApproveGrant(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, g)
	case "deny":
		if fs.NArg() < 1 {
			return errors.New("grant ID is required")
		}
		g, err := api.DenyGrant(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, g)
	case "revoke":
		if fs.NArg() < 1 {
			return errors.New("grant ID is required")
		}
		g, err := api.RevokeGrant(ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		return writeJSONOut(stdout, g)
	default:
		return fmt.Errorf("unknown grant subcommand %q", sub)
	}
}

func runAudit(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	limit := fs.Int("limit", 50, "max events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	api, err := loadClientFromFlag(*cfgPath)
	if err != nil {
		return err
	}
	events, err := api.ListAudit(ctx, *limit)
	if err != nil {
		return err
	}
	return writeJSONOut(stdout, events)
}

func runMCP(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "client config path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resolved, err := resolveConfigPath(*cfgPath)
	if err != nil {
		return err
	}
	api, err := loadClientFromFlag(resolved)
	if err != nil {
		return err
	}
	return mcp.NewServer(api, resolved).ServeStdio(ctx, stdin, stdout)
}

func runDeploy(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	invPath := fs.String("inventory", filepath.Join("deploy", "inventory.local.toml"), "path to local TOML fleet inventory")
	repoRoot := fs.String("repo-root", ".", "repository root for cross-compilation")
	cfgPath := fs.String("config", "", "admin client config path")
	rollback := fs.Bool("rollback", false, "roll back to previous binary on target hosts")
	uninstall := fs.Bool("uninstall", false, "uninstall agentx from target hosts")
	only := fs.String("only", "", "comma-separated subset of ssh_host aliases")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inv, err := deploy.LoadInventory(*invPath)
	if err != nil {
		return err
	}
	var adminAPI *client.Client
	if !*rollback && !*uninstall {
		adminAPI, err = loadClientFromFlag(*cfgPath)
		if err != nil {
			return fmt.Errorf("load admin client config: %w", err)
		}
	}
	onlySet := make(map[string]struct{})
	if strings.TrimSpace(*only) != "" {
		for _, h := range strings.Split(*only, ",") {
			if trimmed := strings.TrimSpace(h); trimmed != "" {
				onlySet[trimmed] = struct{}{}
			}
		}
	}
	results, err := deploy.Run(ctx, inv, adminAPI, deploy.Options{
		RepoRoot:  *repoRoot,
		Rollback:  *rollback,
		Uninstall: *uninstall,
		OnlyHosts: onlySet,
	})
	if err != nil {
		return err
	}
	if err := writeJSONOut(stdout, results); err != nil {
		return err
	}
	for _, r := range results {
		if r.Status == "failed" {
			return errors.New("one or more fleet hosts failed deployment")
		}
	}
	return nil
}
