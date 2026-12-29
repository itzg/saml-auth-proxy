package server

import (
	"net/http"
	"testing"

	"github.com/crewjam/saml/samlsp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestProxyAuthorized(t *testing.T) {
	tests := []struct {
		name      string
		config    *Config
		claims    samlsp.JWTSessionClaims
		wantUsing string
		wantAllow bool
	}{
		{
			name:      "authorization disabled",
			config:    &Config{},
			claims:    samlsp.JWTSessionClaims{},
			wantUsing: "",
			wantAllow: true,
		},
		{
			name: "matching authorized value",
			config: &Config{
				AuthorizeAttribute: "groups",
				AuthorizeValues:    []string{"operators", "admins"},
			},
			claims: samlsp.JWTSessionClaims{
				Attributes: map[string][]string{"groups": {"users", "admins"}},
			},
			wantUsing: "groups=admins",
			wantAllow: true,
		},
		{
			name: "missing attribute",
			config: &Config{
				AuthorizeAttribute: "groups",
				AuthorizeValues:    []string{"admins"},
			},
			claims:    samlsp.JWTSessionClaims{Attributes: map[string][]string{}},
			wantUsing: "",
			wantAllow: false,
		},
		{
			name: "no matching value",
			config: &Config{
				AuthorizeAttribute: "groups",
				AuthorizeValues:    []string{"admins"},
			},
			claims: samlsp.JWTSessionClaims{
				Attributes: map[string][]string{"groups": {"users"}},
			},
			wantUsing: "",
			wantAllow: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Proxy{config: tt.config, logger: zap.NewNop()}
			using, allowed := p.authorized(&tt.claims)
			assert.Equal(t, tt.wantUsing, using)
			assert.Equal(t, tt.wantAllow, allowed)
		})
	}
}

func TestProxyAddHeaders(t *testing.T) {
	p := &Proxy{config: &Config{
		AttributeHeaderMappings: map[string]string{
			"email": "X-Email",
		},
		AttributeHeaderWildcard: "X-SAML-",
	}}
	claims := samlsp.JWTSessionClaims{
		Attributes: map[string][]string{
			"email":     {"first@example.com", "second@example.com"},
			"test/role": {"admin"},
		},
	}
	headers := make(http.Header)

	p.addHeaders(claims, headers)

	require.Equal(t, []string{"first@example.com", "second@example.com"}, headers.Values("X-Email"))
	assert.Equal(t, "admin", headers.Get("X-SAML-test-role"))
	assert.Equal(t, []string{"first@example.com", "second@example.com"}, headers.Values("X-SAML-email"))
}
