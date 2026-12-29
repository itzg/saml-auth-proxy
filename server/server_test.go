package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsNonInteractiveRequest(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
		want   bool
	}{
		{
			name:   "legacy AJAX header",
			header: http.Header{"X-Requested-With": []string{"XMLHttpRequest"}},
			want:   true,
		},
		{
			name: "fetch mode",
			header: http.Header{
				"Sec-Fetch-Mode": []string{"cors"},
				"Accept":         []string{"application/json"},
			},
			want: true,
		},
		{
			name:   "empty fetch destination",
			header: http.Header{"Sec-Fetch-Dest": []string{"empty"}},
			want:   true,
		},
		{
			name:   "browser navigation",
			header: http.Header{"Accept": []string{"text/html"}},
			want:   false,
		},
		{
			name:   "JSON API request",
			header: http.Header{"Accept": []string{"application/json"}},
			want:   true,
		},
		{
			name:   "plain text API request",
			header: http.Header{"Accept": []string{"text/plain"}},
			want:   true,
		},
		{
			name:   "missing Accept",
			header: http.Header{},
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{Header: tt.header}
			assert.Equal(t, tt.want, isNonInteractiveRequest(req))
		})
	}
}
