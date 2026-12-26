//go:build !windows

package pcurl

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExec_SecretValueIsSentVerbatim(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header.Get("X-Org") }))
	defer srv.Close()

	for _, value := range []string{`quote"back\\slash`, "tab\tinside", "кириллица", "nbsp\u00a0inside", "latin1-\xe9"} {
		ex, kc := newTestExecuter(t)
		require.NoError(t, kc.Set("p/x-org", value))
		require.NoError(t, ex.CM.Save(&Config{Profiles: map[string]*Profile{"p": {Headers: []string{"X-Org: keychain:p/x-org"}}}}))

		code, err := ex.Exec([]string{"@p", srv.URL, "-s"}, io.Discard)
		require.NoError(t, err)
		require.Zero(t, code)
		assert.Equal(t, value, <-got)
	}
}

func TestExec_SecretHeadersKeepStdin(t *testing.T) {
	type request struct{ token, body string }
	got := make(chan request, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- request{token: r.Header.Get("PRIVATE-TOKEN"), body: string(body)} //nolint:canonicalheader // as sent by GitLab clients
	}))
	defer srv.Close()

	ex, kc := newTestExecuter(t)
	require.NoError(t, kc.Set("p/private-token", `glpat-"quoted"`))
	require.NoError(t, ex.CM.Save(&Config{Profiles: map[string]*Profile{
		"p": {MatchHosts: []string{"127.0.0.1"}, Headers: []string{"PRIVATE-TOKEN: keychain:p/private-token"}},
	}}))

	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close()
	_, err = w.WriteString("request body")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	stdin := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = stdin }()

	code, err := ex.Exec([]string{"@p", srv.URL, "-s", "-d", "@-"}, io.Discard)
	require.NoError(t, err)
	require.Zero(t, code)
	assert.Equal(t, request{token: `glpat-"quoted"`, body: "request body"}, <-got)
}
