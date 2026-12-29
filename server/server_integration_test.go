package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestServerProxiesAuthenticatedRequest(t *testing.T) {
	// Provide a service-provider certificate and local IdP metadata.
	key, certPath, keyPath := createTestCertificate(t)

	const idpEntityID = "https://idp.example.test"
	metadataURL := startTestIDPMetadata(t, idpEntityID)

	// Capture the request received by the backend and return a recognizable response.
	type backendRequest struct {
		request *http.Request
		body    string
		err     error
	}
	requests := make(chan backendRequest, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		requests <- backendRequest{request: r.Clone(r.Context()), body: string(body), err: err}
		w.Header().Set("X-Backend", "yes")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, "backend response")
	}))
	t.Cleanup(backend.Close)

	// Start the real proxy with authorization and identity-header mappings.
	cfg := &Config{
		BackendUrl:              backend.URL,
		IdpMetadataUrl:          metadataURL,
		SpCertPath:              certPath,
		SpKeyPath:               keyPath,
		CookieName:              "token",
		CookieMaxAge:            time.Hour,
		NameIdMapping:           "X-User",
		AttributeHeaderMappings: map[string]string{"email": "X-Email"},
		AuthorizeAttribute:      "groups",
		AuthorizeValues:         []string{"admins"},
	}
	baseURL := startProxyToTest(t, cfg)
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()

	// Issue a session as if Alice had already authenticated with the IdP.
	token := createTestSessionToken(t, samlsp.Options{
		URL:         *baseURL,
		Key:         key,
		IDPMetadata: &saml.EntityDescriptor{EntityID: idpEntityID},
	}, cfg.CookieMaxAge, &saml.Assertion{
		Subject: &saml.Subject{NameID: &saml.NameID{Value: "alice"}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
			{Name: "email", Values: []saml.AttributeValue{{Value: "alice@example.test"}}},
			{Name: "groups", Values: []saml.AttributeValue{{Value: "admins"}}},
		}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: time.Now()}},
	})

	// Send an authenticated request with both a session and a normal cookie.
	req, err := http.NewRequest(http.MethodPost, baseURL.String()+"/reports?year=2026", strings.NewReader("request body"))
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "token", Value: token})
	req.AddCookie(&http.Cookie{Name: "preference", Value: "dark"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Verify the backend response and the request forwarded after authorization.
	assert.Equal(t, http.StatusCreated, resp.StatusCode)
	assert.Equal(t, "yes", resp.Header.Get("X-Backend"))
	assert.Equal(t, "backend response", string(body))
	select {
	case received := <-requests:
		require.NoError(t, received.err)
		forwarded := received.request
		assert.Equal(t, http.MethodPost, forwarded.Method)
		assert.Equal(t, "/reports?year=2026", forwarded.URL.RequestURI())
		assert.Equal(t, "request body", received.body)
		assert.Equal(t, "alice", forwarded.Header.Get("X-User"))
		assert.Equal(t, "alice@example.test", forwarded.Header.Get("X-Email"))
		assert.Equal(t, "groups=admins", forwarded.Header.Get(HeaderAuthorizedUsing))
		assert.Equal(t, "preference=dark", forwarded.Header.Get("Cookie"))
	default:
		t.Fatal("backend did not receive request")
	}
}

// createTestSessionToken signs a session from an assertion without an IdP login.
// The options and maxAge must match the proxy's session settings.
func createTestSessionToken(t *testing.T, opts samlsp.Options, maxAge time.Duration, assertion *saml.Assertion) string {
	t.Helper()

	codec := samlsp.DefaultSessionCodec(opts)
	codec.MaxAge = maxAge
	session, err := codec.New(assertion)
	require.NoError(t, err)
	token, err := codec.Encode(session)
	require.NoError(t, err)
	return token
}

// startTestIDPMetadata serves minimal metadata for entityID and returns its URL.
// The server is closed when the test ends.
func startTestIDPMetadata(t *testing.T, entityID string) string {
	t.Helper()

	metadata := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="`+entityID+`"/>`)
	}))
	t.Cleanup(metadata.Close)
	return metadata.URL
}

// startProxyToTest starts the proxy on an ephemeral loopback port, updates
// cfg.BaseUrl, and returns its URL once healthy. It stops the server during cleanup.
func startProxyToTest(t *testing.T, cfg *Config) *url.URL {
	t.Helper()

	// Reserve the port before configuring the proxy's external URL.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	baseURL, err := url.Parse("http://" + listener.Addr().String())
	require.NoError(t, err)
	cfg.BaseUrl = baseURL.String()

	serverDone := make(chan error, 1)
	go func() { serverDone <- Start(context.Background(), listener, zap.NewNop(), cfg) }()
	t.Cleanup(func() {
		_ = listener.Close()
		<-serverDone
	})

	// Wait for metadata loading and handler registration before returning.
	client := &http.Client{Timeout: time.Second}
	defer client.CloseIdleConnections()
	require.Eventually(t, func() bool {
		resp, err := client.Get(baseURL.String() + "/_health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 20*time.Millisecond)

	return baseURL
}

// createTestCertificate returns a private key and paths to a matching
// self-signed certificate and key in a temporary directory.
func createTestCertificate(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test service provider"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "sp.crt"), filepath.Join(dir, "sp.key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600))
	return key, certPath, keyPath
}
