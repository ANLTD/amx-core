// Command amxd runs the AMX core as a standalone service next to a
// provider written in any language. See the README of the repository and
// service/openapi.yaml.
//
//	amxd           run the service, configured by environment variables
//	amxd keygen ID make a new server key
package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/service"
)

// version is set at build time: -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usage = `amxd runs the AMX core as a service.

Environment:
  AMX_API_URL          public base URL of the server API, e.g. https://mx.example.com/amx (required)
  AMX_KEY              server key, "id:seed" with a base64 32-byte seed (required; make one with: amxd keygen ID)
  AMX_PREVIOUS_KEYS    earlier keys still published, "id:publicKey,..." (base64)
  AMX_PROVIDER_URL     base URL of the provider's webhooks, e.g. http://app:3000/api/amx (required)
  AMX_TOKEN            shared secret for the internal API and the webhooks, 16+ characters (required)
  AMX_LISTEN           public address, default :8443
  AMX_TLS_CERT         certificate file (PEM); with AMX_TLS_KEY the public side serves HTTPS
  AMX_TLS_KEY          private key file (PEM). Without them the public side is plain HTTP for a
                       proxy in front, which must allow only TLS 1.3 with X25519MLKEM768
  AMX_INTERNAL_LISTEN  internal address for the provider, default :8080 (keep it private)
  AMX_MESSAGE_BYTES    message size limit, default 1048576
  AMX_FILE_BYTES       file size limit, default 26214400
  AMX_EXTENSIONS       extensions this server understands, comma-separated
`

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "keygen":
			if err := keygen(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			return
		default:
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	}
	cfg, err := config(log)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := run(cfg, log); err != nil {
		log.Error("amxd stopped", "err", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: amxd keygen ID   (for example: amxd keygen k2026-12)")
	}
	k, err := amx.GenerateSigningKey(args[0])
	if err != nil {
		return err
	}
	pub, _ := k.PublicKey()
	seed := k.Signer.(interface{ Bytes() []byte }).Bytes()
	fmt.Printf("AMX_KEY=%s:%s\n", k.ID, base64.StdEncoding.EncodeToString(seed))
	fmt.Printf("# public key (published in amx.json; keep it for AMX_PREVIOUS_KEYS after the next change)\n")
	fmt.Printf("# %s:%s\n", k.ID, base64.StdEncoding.EncodeToString(pub))
	return nil
}

func config(log *slog.Logger) (service.Config, error) {
	var cfg service.Config
	get := func(name string, required bool) (string, error) {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" && required {
			return "", fmt.Errorf("%s is required\n\n%s", name, usage)
		}
		return v, nil
	}
	var err error
	if cfg.APIURL, err = get("AMX_API_URL", true); err != nil {
		return cfg, err
	}
	if cfg.ProviderURL, err = get("AMX_PROVIDER_URL", true); err != nil {
		return cfg, err
	}
	if cfg.Token, err = get("AMX_TOKEN", true); err != nil {
		return cfg, err
	}
	key, err := get("AMX_KEY", true)
	if err != nil {
		return cfg, err
	}
	id, seed, err := idValue(key)
	if err != nil {
		return cfg, fmt.Errorf("AMX_KEY: %w", err)
	}
	if cfg.Key, err = amx.NewSigningKey(id, seed); err != nil {
		return cfg, fmt.Errorf("AMX_KEY: %w", err)
	}
	if prev, _ := get("AMX_PREVIOUS_KEYS", false); prev != "" {
		for _, p := range strings.Split(prev, ",") {
			id, pub, err := idValue(p)
			if err != nil {
				return cfg, fmt.Errorf("AMX_PREVIOUS_KEYS: %w", err)
			}
			if _, err := amx.NewPublicKey(id, pub); err != nil {
				return cfg, fmt.Errorf("AMX_PREVIOUS_KEYS: %w", err)
			}
			cfg.PreviousKeys = append(cfg.PreviousKeys, amx.ServerKey{ID: id, PublicKey: pub})
		}
	}
	for name, dst := range map[string]*int64{"AMX_MESSAGE_BYTES": &cfg.Limits.MessageBytes, "AMX_FILE_BYTES": &cfg.Limits.FileBytes} {
		if v, _ := get(name, false); v != "" {
			if *dst, err = strconv.ParseInt(v, 10, 64); err != nil {
				return cfg, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if ext, _ := get("AMX_EXTENSIONS", false); ext != "" {
		for _, e := range strings.Split(ext, ",") {
			cfg.Extensions = append(cfg.Extensions, strings.TrimSpace(e))
		}
	}
	cfg.Log = log
	return cfg, nil
}

func idValue(s string) (string, []byte, error) {
	id, v, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok || id == "" {
		return "", nil, errors.New(`expected "id:base64"`)
	}
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return "", nil, fmt.Errorf("key %s: %w", id, err)
	}
	return id, b, nil
}

func run(cfg service.Config, log *slog.Logger) error {
	svc, err := service.New(cfg)
	if err != nil {
		return err
	}
	log.Info("amxd starting", "version", version, "amx", amx.Versions)
	listen := envOr("AMX_LISTEN", ":8443")
	internal := envOr("AMX_INTERNAL_LISTEN", ":8080")
	cert, keyFile := os.Getenv("AMX_TLS_CERT"), os.Getenv("AMX_TLS_KEY")

	public := &http.Server{Addr: listen, Handler: svc.PublicHandler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	private := &http.Server{Addr: internal, Handler: svc.InternalHandler(), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}

	errs := make(chan error, 2)
	go func() {
		if cert != "" || keyFile != "" {
			public.TLSConfig = amx.TLSConfig(&tls.Config{})
			log.Info("amxd public side", "addr", listen, "tls", "TLS 1.3, X25519MLKEM768 only", "api", cfg.APIURL)
			errs <- public.ListenAndServeTLS(cert, keyFile)
			return
		}
		log.Warn("amxd public side without TLS: the proxy in front must allow only TLS 1.3 with X25519MLKEM768",
			"addr", listen, "api", cfg.APIURL)
		errs <- public.ListenAndServe()
	}()
	go func() {
		log.Info("amxd internal side", "addr", internal, "provider", cfg.ProviderURL)
		errs <- private.ListenAndServe()
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errs:
		return err
	case <-stop:
	}
	log.Info("amxd stopping")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = public.Shutdown(ctx)
	_ = private.Shutdown(ctx)
	return nil
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}
