package pcurl

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/vmkteam/pcurl/internal/keyring"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestExecuter(t *testing.T) (*Executer, *keyring.Mock) {
	t.Helper()
	// Add and Delete rewrite agent rules under the home directory: keep tests
	// away from the developer's real ~/.claude/CLAUDE.md.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	cm := NewConfigManagerWithDir(t.TempDir())
	kc := keyring.NewMock()
	return &Executer{CM: cm, Keyring: kc}, kc
}

func TestAdd_SimpleHeader(t *testing.T) {
	ex, kc := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://api.github.com/user", "-H", "Authorization: Bearer ghp_test_token", "-H", "Accept: application/json"},
		AddOptions{},
		&out, strings.NewReader("\nk\n"), false,
	)
	require.NoError(t, err)

	c, _ := ex.CM.Load()
	p := c.FindProfile("api.github.com")
	require.NotNil(t, p)
	assert.Equal(t, []string{"api.github.com"}, p.MatchHosts)

	val, err := kc.Get("api.github.com/authorization")
	require.NoError(t, err)
	assert.Equal(t, "Bearer ghp_test_token", val)
	assert.Contains(t, p.Headers, "Accept: application/json")
}

func TestAdd_Force(t *testing.T) {
	ex, kc := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://api.example.com/data", "-H", "X-API-Key: sk-secret"},
		AddOptions{Force: true, Name: "myapi"},
		&out, strings.NewReader(""), false,
	)
	require.NoError(t, err)

	c, _ := ex.CM.Load()
	require.NotNil(t, c.FindProfile("myapi"))
	val, _ := kc.Get("myapi/x-api-key")
	assert.Equal(t, "sk-secret", val)
}

func TestAdd_StoreInConfig(t *testing.T) {
	ex, kc := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://ci.example.com/api", "-H", "Authorization: Bearer ci_token"},
		AddOptions{},
		&out, strings.NewReader("c\n"), false, // no non-secret headers, no picker
	)
	require.NoError(t, err)

	c, _ := ex.CM.Load()
	p := c.FindProfile("ci.example.com")
	require.NotNil(t, p)

	_, err = kc.Get("ci.example.com/authorization")
	require.Error(t, err, "should NOT be in keychain")
	assert.Contains(t, p.Headers, "Authorization: Bearer ci_token")
}

func TestAdd_Skip(t *testing.T) {
	ex, _ := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://example.com", "-H", "Authorization: Bearer skip_me", "-H", "Accept: text/html"},
		AddOptions{},
		&out, strings.NewReader("\ns\n"), false,
	)
	require.NoError(t, err)

	c, _ := ex.CM.Load()
	p := c.FindProfile("example.com")
	require.NotNil(t, p)
	assert.Len(t, p.Headers, 1, "only Accept should remain")
}

func TestAdd_UpdateExisting_Confirm(t *testing.T) {
	ex, _ := newTestExecuter(t)
	c := &Config{Profiles: map[string]*Profile{
		"api.github.com": {
			Description: "Old",
			MatchHosts:  []string{"api.github.com"},
			Headers:     []string{"Accept: old"},
		},
	}}
	require.NoError(t, ex.CM.Save(c))
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://api.github.com/user", "-H", "Authorization: Bearer new_token"},
		AddOptions{},
		&out, strings.NewReader("\n\nk\n"), false,
	)
	require.NoError(t, err)

	c, _ = ex.CM.Load()
	p := c.FindProfile("api.github.com")
	assert.Equal(t, "Old", p.Description, "description should be preserved")
}

func TestAdd_UpdateExisting_Decline(t *testing.T) {
	ex, _ := newTestExecuter(t)
	c := &Config{Profiles: map[string]*Profile{
		"example.com": {MatchHosts: []string{"example.com"}, Headers: []string{"Accept: old"}},
	}}
	require.NoError(t, ex.CM.Save(c))
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://example.com", "-H", "Authorization: Bearer new"},
		AddOptions{},
		&out, strings.NewReader("n\n"), false, // decline update, no header picker shown
	)
	require.NoError(t, err)

	c, _ = ex.CM.Load()
	p := c.FindProfile("example.com")
	assert.Equal(t, []string{"Accept: old"}, p.Headers, "headers should be unchanged")
}

func TestAdd_HostConflict_Confirm(t *testing.T) {
	ex, _ := newTestExecuter(t)
	c := &Config{Profiles: map[string]*Profile{
		"example.com": {MatchHosts: []string{"example.com"}, Headers: []string{"Accept: old"}},
	}}
	require.NoError(t, ex.CM.Save(c))
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://example.com", "-H", "Authorization: Bearer new"},
		AddOptions{Name: "alt-account"},
		&out, strings.NewReader("y\nk\n"), false,
	)
	require.NoError(t, err)

	c, _ = ex.CM.Load()
	assert.NotNil(t, c.FindProfile("example.com"), "original profile should remain")
	assert.NotNil(t, c.FindProfile("alt-account"), "new profile should be created")
	assert.Contains(t, out.String(), "already used by profile")
}

func TestAdd_HostConflict_Decline(t *testing.T) {
	ex, _ := newTestExecuter(t)
	c := &Config{Profiles: map[string]*Profile{
		"example.com": {MatchHosts: []string{"example.com"}, Headers: []string{"Accept: old"}},
	}}
	require.NoError(t, ex.CM.Save(c))
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://example.com", "-H", "Authorization: Bearer new"},
		AddOptions{Name: "alt-account"},
		&out, strings.NewReader("n\n"), false,
	)
	require.NoError(t, err)

	c, _ = ex.CM.Load()
	assert.Nil(t, c.FindProfile("alt-account"), "new profile should not be created")
}

func TestAdd_WithCookies_Force(t *testing.T) {
	ex, kc := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"https://example.com", "-b", "session=abc123; theme=dark", "-H", "Accept: text/html"},
		AddOptions{Force: true, Raw: true},
		&out, strings.NewReader(""), false,
	)
	require.NoError(t, err)

	val, err := kc.Get("example.com/cookie")
	require.NoError(t, err)
	assert.Contains(t, val, "session=abc123")
}

func TestAdd_CleanBrowserHeaders(t *testing.T) {
	ex, _ := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{
			"https://example.com",
			"-H", "Accept: text/html",
			"-H", "sec-ch-ua: Chromium",
			"-H", "sec-fetch-mode: cors",
			"-H", "sentry-trace: abc123",
		},
		AddOptions{Force: true},
		&out, strings.NewReader(""), false,
	)
	require.NoError(t, err)

	c, _ := ex.CM.Load()
	p := c.FindProfile("example.com")
	assert.Len(t, p.Headers, 1, "only Accept should remain after clean")
	assert.Contains(t, out.String(), "Cleaned 3 browser headers")
}

func TestAdd_NoURL(t *testing.T) {
	ex, _ := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add(
		[]string{"-H", "Accept: text/html"},
		AddOptions{Force: true},
		&out, strings.NewReader(""), false,
	)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no URL")
}

func TestAdd_UnknownHeader(t *testing.T) {
	const token = "glpat-abcdefghij1234567890"
	args := []string{"https://gitlab.example.com/api/v4/user", "-H", "PRIVATE-TOKEN: " + token, "-H", "Accept: application/json"}

	t.Run("goes to keychain without a storage prompt", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		var out bytes.Buffer

		// a single answer: confirm the header picker
		require.NoError(t, ex.Add(args, AddOptions{Name: "gitlab"}, &out, strings.NewReader("\n"), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Equal(t, []string{"PRIVATE-TOKEN: keychain:gitlab/private-token", "Accept: application/json"}, c.FindProfile("gitlab").Headers)

		val, err := kc.Get("gitlab/private-token")
		require.NoError(t, err)
		assert.Equal(t, token, val)
		assert.NotContains(t, out.String(), token, "picker must mask the value")
		assert.Contains(t, out.String(), "Accept: application/json", "public header stays readable")
	})

	t.Run("deselected in picker is not stored", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		var out bytes.Buffer

		require.NoError(t, ex.Add(args, AddOptions{Name: "gitlab"}, &out, strings.NewReader("1\n"), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Equal(t, []string{"Accept: application/json"}, c.FindProfile("gitlab").Headers)
		_, err = kc.Get("gitlab/private-token")
		require.Error(t, err)
	})

	t.Run("repeated header keeps every value", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		var out bytes.Buffer

		repeated := []string{"https://example.com", "-H", "X-Scope: first", "-H", "x-scope: second", "-H", "X-Scope-2: third"}
		require.NoError(t, ex.Add(repeated, AddOptions{Name: "p", Force: true}, &out, strings.NewReader(""), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		resolved, err := resolveHeaders(c.FindProfile("p"), kc)
		require.NoError(t, err)
		require.Len(t, resolved, 3)
		assert.Equal(t, "first", resolved[0].Value)
		assert.Equal(t, "second", resolved[1].Value)
		assert.Equal(t, "third", resolved[2].Value)
	})

	t.Run("empty value stays in config", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		var out bytes.Buffer

		require.NoError(t, ex.Add([]string{"https://example.com", "-H", "X-Flag;"}, AddOptions{Force: true}, &out, strings.NewReader(""), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Equal(t, []string{"X-Flag: "}, c.FindProfile("example.com").Headers)
		_, err = kc.Get("example.com/x-flag")
		require.Error(t, err)
	})
}

// brokenKeyring fails every write, like a headless Linux box without a secret service.
type brokenKeyring struct{ *keyring.Mock }

func (brokenKeyring) Set(_, _ string) error { return errors.New("no secret service") }

func TestAdd_UnknownHeader_KeychainUnavailable(t *testing.T) {
	args := []string{"https://example.com", "-H", "X-Org-Id: 42"}

	t.Run("asks where to store", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		ex.Keyring = brokenKeyring{kc}
		var out bytes.Buffer

		require.NoError(t, ex.Add(args, AddOptions{}, &out, strings.NewReader("\nc\n"), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Equal(t, []string{"X-Org-Id: 42"}, c.FindProfile("example.com").Headers)
		assert.Contains(t, out.String(), "no secret service")
	})

	t.Run("asks again for a well-known secret", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		ex.Keyring = brokenKeyring{kc}
		var out bytes.Buffer

		secret := []string{"https://example.com", "-H", "Authorization: Bearer ci_token"}
		require.NoError(t, ex.Add(secret, AddOptions{}, &out, strings.NewReader("k\nc\n"), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Equal(t, []string{"Authorization: Bearer ci_token"}, c.FindProfile("example.com").Headers)
	})

	t.Run("no more answers is an error", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		ex.Keyring = brokenKeyring{kc}
		var out bytes.Buffer
		require.Error(t, ex.Add(args, AddOptions{}, &out, strings.NewReader("\nk\n"), false))
	})

	t.Run("force fails instead of falling back to plaintext", func(t *testing.T) {
		ex, kc := newTestExecuter(t)
		ex.Keyring = brokenKeyring{kc}
		var out bytes.Buffer

		require.Error(t, ex.Add(args, AddOptions{Force: true}, &out, strings.NewReader(""), false))

		c, err := ex.CM.Load()
		require.NoError(t, err)
		assert.Nil(t, c.FindProfile("example.com"))
	})
}

func TestAdd_InvalidHeader(t *testing.T) {
	ex, _ := newTestExecuter(t)
	var out bytes.Buffer

	err := ex.Add([]string{"https://example.com", "-H", "PRIVATE-TOKEN glpat-abcdefghij1234567890"}, AddOptions{Force: true}, &out, strings.NewReader(""), false)
	require.Error(t, err)
	assert.NotContains(t, err.Error()+out.String(), "abcdefghij", "typo must not print the token")

	c, err := ex.CM.Load()
	require.NoError(t, err)
	assert.Nil(t, c.FindProfile("example.com"))
}

func TestAdd_BasicAuth(t *testing.T) {
	ex, kc := newTestExecuter(t)
	var out bytes.Buffer

	require.NoError(t, ex.Add([]string{"https://example.com", "-u", "admin:secret"}, AddOptions{}, &out, strings.NewReader("k\n"), false))

	val, err := kc.Get("example.com/authorization")
	require.NoError(t, err)
	assert.Equal(t, "Basic YWRtaW46c2VjcmV0", val)
}
