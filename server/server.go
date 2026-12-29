package server

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

const fetchMetadataTimeout = 30 * time.Second

func Start(ctx context.Context, listener net.Listener, logger *zap.Logger, cfg *Config) error {
	keyPair, err := tls.LoadX509KeyPair(cfg.SpCertPath, cfg.SpKeyPath)
	if err != nil {
		return fmt.Errorf("failed to load SP key and certificate: %w", err)
	}

	keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return fmt.Errorf("failed to parse SP certificate: %w", err)
	}
	privateKey, ok := keyPair.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("unsupported SP private key type %T: key must implement crypto.Signer", keyPair.PrivateKey)
	}

	idpMetadataUrl, err := url.Parse(cfg.IdpMetadataUrl)
	if err != nil {
		return fmt.Errorf("failed to parse IdP metdata URL: %w", err)
	}

	rootUrl, err := url.Parse(cfg.BaseUrl)
	if err != nil {
		return fmt.Errorf("failed to parse base URL: %w", err)
	}

	httpClient, err := setupHttpClient(cfg.IdpCaPath)
	if err != nil {
		return fmt.Errorf("failed to setup HTTP client: %w", err)
	}

	samlOpts := samlsp.Options{
		URL:               *rootUrl,
		Key:               privateKey,
		Certificate:       keyPair.Leaf,
		AllowIDPInitiated: cfg.AllowIdpInitiated,
		SignRequest:       cfg.SignRequests,
	}
	if cfg.EntityID != "" {
		samlOpts.EntityID = cfg.EntityID
	}

	samlOpts.IDPMetadata, err = fetchMetadata(ctx, httpClient, idpMetadataUrl)
	if err != nil {
		return fmt.Errorf("failed to fetch/load IdP metadata: %w", err)
	}

	middleware, err := samlsp.New(samlOpts)
	if err != nil {
		return fmt.Errorf("failed to initialize SP: %w", err)
	}

	switch cfg.NameIdFormat {
	case "unspecified":
		middleware.ServiceProvider.AuthnNameIDFormat = saml.UnspecifiedNameIDFormat
	case "transient":
		middleware.ServiceProvider.AuthnNameIDFormat = saml.TransientNameIDFormat
	case "email":
		middleware.ServiceProvider.AuthnNameIDFormat = saml.EmailAddressNameIDFormat
	case "persistent":
		middleware.ServiceProvider.AuthnNameIDFormat = saml.PersistentNameIDFormat
	default:
		middleware.ServiceProvider.AuthnNameIDFormat = saml.NameIDFormat(cfg.NameIdFormat)
	}

	var cookieDomain = cfg.CookieDomain
	if cookieDomain == "" {
		cookieDomain = rootUrl.Hostname()
	}
	middleware.RequestTracker = CookieRequestTracker{
		CookieRequestTracker: samlsp.DefaultRequestTracker(samlsp.Options{
			URL: *rootUrl,
			Key: privateKey,
		}, &middleware.ServiceProvider),
		CookieDomain:          cookieDomain,
		StaticRelayState:      cfg.StaticRelayState,
		TrustForwardedHeaders: cfg.AuthVerify,
	}
	cookieSessionProvider := samlsp.DefaultSessionProvider(samlOpts)
	cookieSessionProvider.Name = cfg.CookieName
	cookieSessionProvider.Domain = cookieDomain
	cookieSessionProvider.MaxAge = cfg.CookieMaxAge
	cookieSessionProvider.HTTPOnly = true
	codec := samlsp.DefaultSessionCodec(samlOpts)
	codec.MaxAge = cfg.CookieMaxAge
	cookieSessionProvider.Codec = codec

	if cfg.EncryptJWT {
		jweSessionCodec, err := NewJWESessionCodec(codec, codec.Key.Public(), privateKey)
		if err != nil {
			return fmt.Errorf("failed to create jwe session codec: %w", err)
		}
		cookieSessionProvider.Codec = jweSessionCodec
	}

	if cfg.InitiateSessionPath != "" {
		middleware.Session = NewInitAnonymousSessionProvider(logger, cfg.InitiateSessionPath, cookieSessionProvider)
	} else {
		middleware.Session = cookieSessionProvider
	}

	proxy, err := NewProxy(logger, cfg)
	if err != nil {
		return fmt.Errorf("failed to create proxy: %w", err)
	}

	mux := http.NewServeMux()
	app := http.HandlerFunc(proxy.handler)
	if cfg.AuthVerify {
		if cfg.AuthVerifyRequireLogin {
			mux.Handle(cfg.AuthVerifyPath, authVerifyWithLogin(logger, proxy, middleware))
		} else {
			mux.Handle(cfg.AuthVerifyPath, authVerify(middleware))
		}
	}

	preHandleNonInteractive := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isNonInteractiveRequest(r) {
				session, err := middleware.Session.GetSession(r)
				if errors.Is(err, samlsp.ErrNoSession) {
					logger.Debug("Fail-fast non-interactive request without auth session", zap.String("path", r.URL.Path))
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				if err != nil {
					logger.Warn("Unexpected error while evaluating non-interactive request session",
						zap.String("path", r.URL.Path),
						zap.Error(err))
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if session == nil {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}

	mux.Handle("/saml/sign_in", http.HandlerFunc(middleware.HandleStartAuthFlow))
	mux.Handle("/saml/", middleware)
	mux.Handle("/_health", http.HandlerFunc(proxy.health))
	mux.Handle("/",
		preHandleNonInteractive(
			middleware.RequireAccount(
				app,
			)))

	logger.
		With(zap.String("baseUrl", cfg.BaseUrl)).
		With(zap.String("backendUrl", cfg.BackendUrl)).
		With(zap.String("binding", cfg.Bind)).
		Info("Serving requests")
	return http.Serve(listener, mux)
}

func isNonInteractiveRequest(r *http.Request) bool {
	// Legacy AJAX signal
	if strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		return true
	}

	// Modern browser fetch metadata
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))

	if mode != "" && mode != "navigate" {
		return true
	}
	if dest == "empty" {
		return true
	}

	// Fallback for non-browser clients
	accept := strings.ToLower(r.Header.Get("Accept"))
	if accept == "" {
		return false
	}
	if strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml") {
		return false
	}
	if strings.Contains(accept, "application/json") || strings.Contains(accept, "text/plain") {
		return true
	}

	return false
}

func fetchMetadata(ctx context.Context, client *http.Client, idpMetadataUrl *url.URL) (*saml.EntityDescriptor, error) {
	if idpMetadataUrl.Scheme == "file" {
		data, err := os.ReadFile(idpMetadataUrl.Path)
		if err != nil {
			return nil, fmt.Errorf("failed to read IdP metadata file.: %w", err)
		}
		idpMetadata := &saml.EntityDescriptor{}
		err = xml.Unmarshal(data, idpMetadata)
		if err != nil {
			return nil, fmt.Errorf("failed to unmarshal IdP metadata XML.: %w", err)
		}
		return idpMetadata, nil
	} else {
		reqCtx, cancel := context.WithTimeout(ctx, fetchMetadataTimeout)
		defer cancel()
		return samlsp.FetchMetadata(reqCtx, client, *idpMetadataUrl)
	}
}

func setupHttpClient(idpCaFile string) (*http.Client, error) {
	if idpCaFile == "" {
		return http.DefaultClient, nil
	}

	rootCAs, _ := x509.SystemCertPool()
	if rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}

	certs, err := os.ReadFile(idpCaFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read IdP CA file: %w", err)
	}

	if ok := rootCAs.AppendCertsFromPEM(certs); !ok {
		log.Println("INF No certs appended, using system certs only")
	}

	config := &tls.Config{
		RootCAs: rootCAs,
	}

	tr := &http.Transport{TLSClientConfig: config}
	client := &http.Client{Transport: tr}

	return client, nil
}

func authVerifyWithLogin(logger *zap.Logger, proxy *Proxy, middleware *samlsp.Middleware) http.Handler {
	return middleware.RequireAccount(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := samlsp.SessionFromContext(r.Context())

		sessionClaims, ok := session.(samlsp.JWTSessionClaims)
		if !ok {
			logger.Error("session is not expected type")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		proxy.addHeaders(sessionClaims, w.Header()) // pass over SAML attrs as headers

		w.WriteHeader(http.StatusNoContent)
	}))
}

func authVerify(middleware *samlsp.Middleware) http.Handler {

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		session, err := middleware.Session.GetSession(r)

		if session != nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if err == samlsp.ErrNoSession {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

	})
}
