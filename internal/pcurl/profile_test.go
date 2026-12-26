package pcurl

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShow_MasksEverythingButPublicHeaders(t *testing.T) {
	ex, kc := newTestExecuter(t)
	require.NoError(t, kc.Set("p/authorization", "Bearer keychain-secret-token-1234567890"))
	t.Setenv("TEST_SHOW_KEY", "env-secret-token")
	require.NoError(t, ex.CM.Save(&Config{Profiles: map[string]*Profile{
		"p": {
			MatchHosts: []string{"example.com"},
			Headers: []string{
				"Accept: application/json",
				"X-Flag: ",
				"PRIVATE-TOKEN: glpat-abcdefghij1234567890",
				"X-Vault-Token:hvs.no-space-after-colon",
				"X-Org-Id: 42",
				"X-Api-Key: plain-api-key",
				"Authorization: keychain:p/authorization",
				"X-Env: env:TEST_SHOW_KEY",
				"Authorization Bearer no-colon-at-all",
			},
		},
	}}))

	var out bytes.Buffer
	require.NoError(t, ex.Show("p", &out))

	assert.Equal(t, `Profile: p
Hosts: example.com
Headers:
  Accept: application/json
  X-Flag: 
  PRIVATE-TOKEN: gl...90 (⚠ plaintext)
  X-Vault-Token: hv...on (⚠ plaintext)
  X-Org-Id: **** (⚠ plaintext)
  X-Api-Key: **** (⚠ plaintext)
  Authorization: keychain:p/authorization (Bear...7890)
  X-Env: env:TEST_SHOW_KEY (en...en)
  Auth...-all (⚠ invalid header, want "Name: value")
`, out.String())
}
