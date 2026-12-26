package curlparse

import (
	"slices"
	"strings"
)

// SecretHeaderPrefixes are case-insensitive prefixes for well-known secret headers.
// The list only decides whether to ask where to store a value: headers missing
// both here and in PublicHeaders are treated as secrets too.
var SecretHeaderPrefixes = []string{
	"authorization",
	"proxy-authorization",
	"x-api-key", "api-key",
	"x-auth",
	"x-access-token",
	"cookie",
	"x-csrf-token", "x-xsrf-token",
}

// browserHintPrefixes match headers describing the browser and the request
// context. They are noise for API calls and hold nothing secret.
var browserHintPrefixes = []string{"sec-ch-", "sec-fetch-"}

// BrowserNoiseHeaders are headers added by browsers, not needed for API calls.
var BrowserNoiseHeaders = append([]string{"sentry-trace", "baggage", "priority"}, browserHintPrefixes...)

// PublicHeaders are the only headers whose values may be printed, stored in
// config without a warning and passed in curl arguments. Matching is exact, and
// anything not listed is assumed to be a secret. Referer is left out on purpose:
// URLs may carry tokens.
var PublicHeaders = []string{
	"accept", "accept-charset", "accept-encoding", "accept-language",
	"cache-control", "connection", "pragma",
	"content-encoding", "content-language", "content-length", "content-type",
	"dnt", "host", "origin", "priority", "range", "te",
	"upgrade-insecure-requests", "user-agent",
	"x-github-api-version", "x-requested-with",
}

// SecretCookiePatterns are substrings that indicate a secret cookie name.
var SecretCookiePatterns = []string{
	"session", "sess", "sid", "token",
	"auth", "csrf", "xsrf", "jwt",
	"login", "password", "key", "secret",
}

// IsSecretHeader returns true if name matches any SecretHeaderPrefixes (case-insensitive prefix).
func IsSecretHeader(name string) bool {
	return hasAnyPrefix(name, SecretHeaderPrefixes)
}

func hasAnyPrefix(name string, prefixes []string) bool {
	lower := strings.ToLower(name)
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(lower, p) })
}

// IsPublicHeader returns true if the header is listed in PublicHeaders
// (case-insensitive), describes the browser or has no value to protect.
func IsPublicHeader(name, value string) bool {
	return value == "" || slices.Contains(PublicHeaders, strings.ToLower(name)) || hasAnyPrefix(name, browserHintPrefixes)
}

// IsBrowserNoise returns true if name matches BrowserNoiseHeaders (case-insensitive prefix).
func IsBrowserNoise(name string) bool {
	return hasAnyPrefix(name, BrowserNoiseHeaders)
}

// IsSecretCookie returns true if cookie name matches SecretCookiePatterns or value looks like a token.
func IsSecretCookie(name, value string) bool {
	lower := strings.ToLower(name)
	for _, pat := range SecretCookiePatterns {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	if strings.HasPrefix(value, "eyJ") || len(value) > 32 {
		return true
	}
	return false
}

// OptionalHeaders are browser-specific headers that are usually not needed for API calls.
var OptionalHeaders = []string{
	"user-agent",
	"referer",
	"origin",
	"accept-language",
	"accept-encoding",
}

// IsOptionalHeader returns true if name matches OptionalHeaders (case-insensitive).
func IsOptionalHeader(name string) bool {
	lower := strings.ToLower(name)
	for _, opt := range OptionalHeaders {
		if lower == opt {
			return true
		}
	}
	return false
}

// maskedValue is the placeholder shown in place of a short secret value.
const maskedValue = "****"

// MaskValue returns a masked version of a secret value for display.
// At most a quarter of the value is revealed.
func MaskValue(v string) string {
	switch {
	case len(v) < 16:
		return maskedValue
	case len(v) < 32:
		return v[:2] + "..." + v[len(v)-2:]
	default:
		return v[:4] + "..." + v[len(v)-4:]
	}
}
