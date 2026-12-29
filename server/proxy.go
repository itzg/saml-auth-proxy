package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"go.uber.org/zap"

	"github.com/crewjam/saml/samlsp"
	"github.com/patrickmn/go-cache"
)

const (
	newTokenCacheExpiration      = 5 * time.Second
	newTokenCacheCleanupInterval = 1 * time.Minute
)

// responseCopyBufferSize matches the buffer size used by io.Copy
const responseCopyBufferSize = 32 * 1024

const (
	HeaderAuthorizedUsing = "X-Authorized-Using"
	HeaderForwardedProto  = "X-Forwarded-Proto"
	HeaderForwardedFor    = "X-Forwarded-For"
	HeaderForwardedHost   = "X-Forwarded-Host"
	HeaderForwardedURI    = "X-Forwarded-Uri"
)

type Proxy struct {
	config        *Config
	backendUrl    *url.URL
	client        *http.Client
	newTokenCache *cache.Cache
	logger        *zap.Logger
	upgrader      websocket.Upgrader
}

func NewProxy(logger *zap.Logger, cfg *Config) (*Proxy, error) {
	backendUrl, err := url.Parse(cfg.BackendUrl)
	if err != nil {
		return nil, fmt.Errorf("failed to parse backend URL: %w", err)
	}

	client := &http.Client{
		// don't follow redirects
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	proxy := &Proxy{
		config:        cfg,
		client:        client,
		backendUrl:    backendUrl,
		newTokenCache: cache.New(newTokenCacheExpiration, newTokenCacheCleanupInterval),
		logger:        logger,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  1024,
			WriteBufferSize: 1024,
			CheckOrigin: func(r *http.Request) bool {
				return true
			},
		},
	}

	return proxy, nil
}

func (p *Proxy) health(respOutWriter http.ResponseWriter, _ *http.Request) {
	p.logger.Debug("Responding to health check")
	respOutWriter.Header().Set("Content-Type", "text/plain")
	respOutWriter.WriteHeader(200)
	_, err := respOutWriter.Write([]byte("OK"))
	if err != nil {
		p.logger.
			With(zap.Error(err)).
			Error("failed to write health response body")
	}
}

func (p *Proxy) handler(respOutWriter http.ResponseWriter, reqIn *http.Request) {
	// Check if this is a WebSocket upgrade request
	if websocket.IsWebSocketUpgrade(reqIn) {
		p.logger.Debug("Upgrading to WebSocket")
		p.handleWebSocket(respOutWriter, reqIn)
		return
	}

	session := samlsp.SessionFromContext(reqIn.Context())

	reqInPath := reqIn.URL.Path
	var reqOut *http.Request
	if IsAnonymousSession(session) {
		p.logger.Debug("Proxying anonymous request", zap.String("path", reqInPath))
		reqOut = p.setupRequest(respOutWriter, reqIn)
		if reqOut == nil {
			return
		}

	} else {
		sessionClaims, ok := session.(samlsp.JWTSessionClaims)
		if !ok {
			p.logger.Error("session is not expected type",
				zap.String("path", reqInPath))
			respOutWriter.WriteHeader(http.StatusInternalServerError)
			return
		}

		authUsing, authorized := p.authorized(&sessionClaims)
		if !authorized {
			p.logger.Debug("Responding Unauthorized",
				zap.String("path", reqInPath),
			)
			respOutWriter.WriteHeader(http.StatusUnauthorized)
			return
		}

		reqOut = p.setupRequest(respOutWriter, reqIn)
		if reqOut == nil {
			return
		}
		p.logger.Debug("Setup proxy request",
			zap.String("from", reqInPath),
			zap.String("authUsing", authUsing),
			zap.String("to", reqOut.URL.Path),
		)

		p.checkForNewAuth(&sessionClaims)

		p.addHeaders(sessionClaims, reqOut.Header)

		if p.config.NameIdMapping != "" {
			reqOut.Header.Set(p.config.NameIdMapping,
				sessionClaims.Subject)
		}

		if authUsing != "" {
			reqOut.Header.Set(HeaderAuthorizedUsing, authUsing)
		}
	}

	reqOut.Header.Set(HeaderForwardedHost, reqIn.Host)
	remoteHost, _, err := net.SplitHostPort(reqIn.RemoteAddr)
	if err == nil {
		reqOut.Header.Add(HeaderForwardedFor, remoteHost)
	} else {
		p.logger.
			With(zap.Error(err)).
			With(zap.String("remoteAddr", reqIn.RemoteAddr)).
			Error("unable to parse host and port")
	}
	protoParts := strings.Split(reqIn.Proto, "/")
	reqOut.Header.Set(HeaderForwardedProto, strings.ToLower(protoParts[0]))

	respIn, err := p.client.Do(reqOut)
	if err != nil {
		respOutWriter.WriteHeader(http.StatusBadGateway)
		_, _ = respOutWriter.Write([]byte(err.Error()))
		return
	}
	//goland:noinspection GoUnhandledErrorResult
	defer respIn.Body.Close()
	copyHeaders(respOutWriter.Header(), respIn.Header)
	respOutWriter.WriteHeader(respIn.StatusCode)
	err = copyResponseBody(respOutWriter, respIn)
	if err != nil {
		p.logger.
			With(zap.Error(err)).
			Error("failed to transfer backend response body")
	}
}

// copyResponseBody copies the backend response body to the client. Responses of
// known length are copied with io.Copy, so the HTTP server can batch writes
// through its buffers. Streamed responses have no known length and are copied
// chunk by chunk with a flush after every chunk, since otherwise small chunks
// are held in the server's write buffer until enough data accumulates.
func copyResponseBody(respOutWriter http.ResponseWriter, respIn *http.Response) error {
	if respIn.ContentLength >= 0 && !isEventStream(respIn) {
		_, err := io.Copy(respOutWriter, respIn.Body)
		return err
	}

	return copyStreamingResponseBody(respOutWriter, respIn.Body)
}

// isEventStream reports whether the response is a server-sent event stream,
// which should be forwarded incrementally even when its length is known.
func isEventStream(respIn *http.Response) bool {
	mediaType, _, err := mime.ParseMediaType(respIn.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return mediaType == "text/event-stream"
}

// copyStreamingResponseBody copies the response body to the client and flushes
// the response after every chunk so that each chunk is delivered immediately.
func copyStreamingResponseBody(respOutWriter http.ResponseWriter, body io.Reader) error {
	controller := http.NewResponseController(respOutWriter)
	buf := make([]byte, responseCopyBufferSize)

	for {
		n, readErr := body.Read(buf)
		if n > 0 {
			nw, writeErr := respOutWriter.Write(buf[:n])
			if writeErr != nil {
				return writeErr
			}
			if nw != n {
				return io.ErrShortWrite
			}
			// ignore ErrNotSupported so that writers which don't support
			// flushing still work
			if flushErr := controller.Flush(); flushErr != nil && !errors.Is(flushErr, http.ErrNotSupported) {
				return flushErr
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func (p *Proxy) setupRequest(respOutWriter http.ResponseWriter, reqIn *http.Request) *http.Request {
	resolved, err := p.backendUrl.Parse(reqIn.URL.Path)
	if err != nil {
		p.logger.
			With(zap.String("urlPath", reqIn.URL.Path)).
			With(zap.Error(err)).
			Error("failed to resolve backend URL")

		respOutWriter.WriteHeader(500)
		_, _ = respOutWriter.Write([]byte(fmt.Sprintf("Failed to resolve backend URL: %s", err.Error())))
		return nil
	}
	resolved.RawQuery = reqIn.URL.RawQuery

	reqOut, err := http.NewRequest(reqIn.Method, resolved.String(), reqIn.Body)
	if err != nil {
		p.logger.
			With(zap.String("method", reqIn.Method)).
			With(zap.Any("url", reqIn.URL)).
			With(zap.Error(err)).
			Error("unable to create new request")
		respOutWriter.WriteHeader(http.StatusInternalServerError)
		return nil
	}

	copyHeaders(reqOut.Header, reqIn.Header)

	reqOut.Header.Del("Cookie")
	cookies := reqIn.Cookies()
	for _, cookie := range cookies {
		if cookie.Name != p.config.CookieName {
			reqOut.AddCookie(cookie)
		}
	}
	return reqOut
}

func (p *Proxy) addHeaders(sessionClaims samlsp.JWTSessionClaims, headers http.Header) {
	if p.config.AttributeHeaderMappings != nil {
		for attr, hdr := range p.config.AttributeHeaderMappings {
			if values, ok := sessionClaims.GetAttributes()[attr]; ok {
				for _, value := range values {
					headers.Add(hdr, value)
				}
			}
		}
	}

	if p.config.AttributeHeaderWildcard != "" {
		for attr, values := range sessionClaims.GetAttributes() {
			for _, value := range values {
				if uri, err := url.Parse(attr); err == nil {
					attr = strings.Trim(strings.Replace(uri.Path, "/", "-", -1), "-")
				}
				headers.Add(p.config.AttributeHeaderWildcard+attr, value)
			}
		}
	}
}

func (p *Proxy) checkForNewAuth(sessionClaims *samlsp.JWTSessionClaims) {
	// the offset by one second allows for a small tolerance such as slight clock skew
	if p.config.NewAuthWebhookUrl != "" && sessionClaims.IssuedAt.Time.After(time.Now().Add(-1*time.Second)) {
		err := p.newTokenCache.Add(sessionClaims.ID, sessionClaims, cache.DefaultExpiration)
		if err == nil {
			p.logger.
				With(zap.Any("sessionClaims", sessionClaims)).
				Info("Issued new authentication token")

			var postBody bytes.Buffer
			encoder := json.NewEncoder(&postBody)
			err := encoder.Encode(sessionClaims.GetAttributes())
			if err == nil {
				p.logger.Debug("Posting new auth webhook",
					zap.String("url", p.config.NewAuthWebhookUrl),
				)
				resp, err := http.Post(p.config.NewAuthWebhookUrl, "application/json", &postBody)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err != nil {
					p.logger.
						With(zap.Error(err)).
						Error("unable to post new auth webhook")
				}
			} else {
				p.logger.
					With(zap.Error(err)).
					Error("unable to encode auth token attributes")
			}
		}
	}
}

// authorized returns a boolean indication if the request is authorized.
// The initial string return value is an attribute=value pair that was used to authorize the request.
// If authorization was not configured the returned string is empty.
func (p *Proxy) authorized(sessionClaims *samlsp.JWTSessionClaims) (string, bool) {
	if p.config.AuthorizeAttribute != "" {
		values, exists := sessionClaims.GetAttributes()[p.config.AuthorizeAttribute]
		if !exists {
			p.logger.Debug("AuthorizeAttribute not present in session claims")
			return "", false
		}

		for _, value := range values {
			if slices.Contains(p.config.AuthorizeValues, value) {
				return fmt.Sprintf("%s=%s", p.config.AuthorizeAttribute, value), true
			}
		}

		p.logger.
			With(zap.Strings("values", values)).
			Debug("AuthorizeAttribute did not match required value")
		return "", false
	} else {
		return "", true
	}
}

func copyHeaders(dst http.Header, src http.Header) {
	for k, values := range src {
		for _, value := range values {
			dst.Add(k, value)
		}
	}
}
