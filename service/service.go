// Package service runs the AMX core as a standalone service, for a
// provider written in any language. It has two HTTP sides:
//
//   - the public side, for other AMX servers: the server API and
//     /.well-known/amx.json (package inbound);
//   - the internal side, for the provider: send a message, send a status
//     report, download a file of a received message, read another
//     server's mailbox information.
//
// For everything it does not keep, the service calls the provider back
// (webhooks): check the recipients of a message, store it, give the
// information of a mailbox, give a file, record a status report. Both
// directions carry the same bearer token. The service keeps no state.
//
// The HTTP API is described in openapi.yaml next to this file.
package service

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	amx "github.com/ANLTD/amx-core"
	"github.com/ANLTD/amx-core/discovery"
	"github.com/ANLTD/amx-core/inbound"
	"github.com/ANLTD/amx-core/internal/jsonio"
	"github.com/ANLTD/amx-core/outbound"
)

// Config is the configuration of a service.
type Config struct {
	// APIURL is the public base URL of the server API, the api of the
	// discovery document, for example https://mx.example.com/amx.
	APIURL string
	// Key is the current server signing key.
	Key amx.SigningKey
	// PreviousKeys are earlier server keys, still published so that
	// messages signed shortly before a change verify.
	PreviousKeys []amx.ServerKey
	// Limits are this server's size limits. Zero values mean the minimum.
	Limits amx.Limits
	// Extensions this server understands, published for information.
	Extensions []string

	// ProviderURL is the base URL of the provider's webhooks, for example
	// http://app:3000/api/amx.
	ProviderURL string
	// Token is the shared secret: the provider sends it to the internal
	// API, the service sends it to the webhooks, as "Authorization:
	// Bearer <token>".
	Token string
	// ProviderClient calls the webhooks. Default: a plain client with a
	// 30 second timeout.
	ProviderClient *http.Client

	// Resolver finds other servers. Default: a new discovery.Resolver.
	Resolver *discovery.Resolver
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// Log receives what goes wrong. Default slog.Default().
	Log *slog.Logger
}

// Service is a running configuration. Make it with New.
type Service struct {
	cfg      Config
	doc      *amx.Discovery
	server   *inbound.Server
	sender   *outbound.Sender
	provider *webhooks
	apiPath  string
}

// New checks the configuration and makes a service.
func New(cfg Config) (*Service, error) {
	u, err := url.Parse(cfg.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("service: APIURL must be an https URL")
	}
	if cfg.Key.Signer == nil || cfg.Key.ID == "" {
		return nil, errors.New("service: a server key is required")
	}
	pub, err := cfg.Key.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("service: %w", err)
	}
	if _, err := url.Parse(cfg.ProviderURL); err != nil || cfg.ProviderURL == "" {
		return nil, errors.New("service: ProviderURL is required")
	}
	if len(cfg.Token) < 16 {
		return nil, errors.New("service: Token must have at least 16 characters")
	}
	if cfg.Limits.MessageBytes == 0 {
		cfg.Limits.MessageBytes = amx.MinMessageBytes
	}
	if cfg.Limits.FileBytes == 0 {
		cfg.Limits.FileBytes = amx.MinFileBytes
	}
	if cfg.ProviderClient == nil {
		cfg.ProviderClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Resolver == nil {
		cfg.Resolver = &discovery.Resolver{}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}

	doc := &amx.Discovery{
		AMX:        amx.Versions,
		API:        strings.TrimSuffix(cfg.APIURL, "/"),
		Keys:       []amx.ServerKey{{ID: cfg.Key.ID, Alg: amx.AlgMLDSA65, PublicKey: pub, Status: amx.KeyCurrent}},
		Limits:     cfg.Limits,
		Extensions: cfg.Extensions,
	}
	for _, k := range cfg.PreviousKeys {
		k.Status = amx.KeyPrevious
		if k.Alg == "" {
			k.Alg = amx.AlgMLDSA65
		}
		doc.Keys = append(doc.Keys, k)
	}
	// Check the document as another server will.
	b, err := jsonio.Marshal(doc)
	if err != nil {
		return nil, err
	}
	if _, err := amx.ParseDiscovery(b); err != nil {
		return nil, fmt.Errorf("service: discovery document: %w", err)
	}

	s := &Service{cfg: cfg, doc: doc, apiPath: strings.TrimSuffix(u.Path, "/")}
	s.provider = &webhooks{base: strings.TrimSuffix(cfg.ProviderURL, "/"), token: cfg.Token, client: cfg.ProviderClient}
	s.server = &inbound.Server{Provider: s.provider, Resolver: cfg.Resolver, Discovery: doc, Now: cfg.Now, Log: cfg.Log}
	s.sender = &outbound.Sender{Resolver: cfg.Resolver}
	return s, nil
}

// Discovery returns the discovery document the service publishes.
func (s *Service) Discovery() *amx.Discovery { return s.doc }

// PublicHandler serves other AMX servers: /.well-known/amx.json and the
// server API under the path of APIURL. Serve it over HTTPS with
// amx.TLSConfig, or behind a proxy that enforces the same TLS rules.
func (s *Service) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/.well-known/amx.json", s.server.WellKnownHandler())
	api := s.server.Handler()
	if s.apiPath == "" {
		mux.Handle("/", api)
	} else {
		mux.Handle(s.apiPath+"/", http.StripPrefix(s.apiPath, api))
	}
	return mux
}

// InternalHandler serves the provider. Do not expose it to the internet.
func (s *Service) InternalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		jsonio.Write(w, http.StatusOK, map[string]any{"ok": true, "amx": amx.Versions})
	})
	mux.Handle("POST /send", s.auth(s.send))
	mux.Handle("POST /status", s.auth(s.sendStatus))
	mux.Handle("POST /files/fetch", s.auth(s.fetchFile))
	mux.Handle("GET /inboxes/{address}", s.auth(s.inbox))
	mux.Handle("GET /discovery", s.auth(func(w http.ResponseWriter, r *http.Request) {
		jsonio.Write(w, http.StatusOK, s.doc)
	}))
	return mux
}
