package ari

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/internal/tester"
	"github.com/go-acme/lego/v5/internal/tester/servermock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testLeafPEM = `-----BEGIN CERTIFICATE-----
MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
-----END CERTIFICATE-----`
	testLeafCertID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
)

func TestResolve_success(t *testing.T) {
	t.Parallel()

	server := tester.MockACMEServer().BuildHTTPS(t)

	result, err := Resolve(t.Context(), server.URL+"/dir", []byte(testLeafPEM), QueryOptions{
		HTTPClient: server.Client(),
		UserAgent:  "test",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, server.URL+"/renewalInfo/"+testLeafCertID, result.RenewalInfoURL)
	assert.Equal(t, testLeafCertID, result.CertID)
	assert.Nil(t, result.RenewalInfo)
}

func TestQuery_success(t *testing.T) {
	t.Parallel()

	server := mockRenewalInfoServer(t, testLeafCertID, renewalInfoHandler())

	result, err := Query(t.Context(), server.URL+"/dir", []byte(testLeafPEM), QueryOptions{
		HTTPClient: server.Client(),
		UserAgent:  "test",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, server.URL+"/dir", result.DirectoryURL)
	assert.Equal(t, server.URL+"/renewalInfo/"+testLeafCertID, result.RenewalInfoURL)
	assert.Equal(t, testLeafCertID, result.CertID)
	assert.Equal(t, "example.com", result.Certificate.Name)
	assert.Equal(t, []string{"example.com"}, result.Certificate.Domains)
	assert.Equal(t, "87654321", result.Certificate.Serial)
	assert.Contains(t, result.Certificate.Issuer, "Example CA")
	assert.NotEmpty(t, result.Certificate.NotAfter)
	require.NotNil(t, result.RenewalInfo)
	assert.Equal(t, "2020-03-17T17:51:09Z", result.RenewalInfo.SuggestedWindow.Start.Format(time.RFC3339))
	assert.Equal(t, "2020-03-17T18:21:09Z", result.RenewalInfo.SuggestedWindow.End.Format(time.RFC3339))
	assert.Equal(t, "https://example.com/docs/renewal-advice/", result.RenewalInfo.ExplanationURL)
	assert.Equal(t, 6*time.Hour, result.RenewalInfo.RetryAfter)
}

func TestQuery_invalidCertificate(t *testing.T) {
	t.Parallel()

	server := tester.MockACMEServer().BuildHTTPS(t)

	result, err := Query(t.Context(), server.URL+"/dir", []byte("not a certificate"), QueryOptions{
		HTTPClient: server.Client(),
	})
	require.Error(t, err)
	assert.Nil(t, result)
	assert.Contains(t, err.Error(), "parse certificate")
}

func TestQuery_noRenewalInfoEndpoint(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.Handle("GET /dir", servermock.JSONEncode(map[string]string{
		"newNonce":   "https://example.com/nonce",
		"newAccount": "https://example.com/account",
		"newOrder":   "https://example.com/order",
	}))

	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)

	result, err := Query(context.Background(), server.URL+"/dir", []byte(testLeafPEM), QueryOptions{
		HTTPClient: server.Client(),
	})
	require.Error(t, err)
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrNoRenewalInfo)
}

func TestQuery_renewalInfoError(t *testing.T) {
	t.Parallel()

	server := mockRenewalInfoServer(t, testLeafCertID, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
	}))

	result, err := Query(t.Context(), server.URL+"/dir", []byte(testLeafPEM), QueryOptions{
		HTTPClient: server.Client(),
	})
	require.Error(t, err)
	require.NotNil(t, result)
	assert.NotEmpty(t, result.RenewalInfoURL)
	assert.Contains(t, err.Error(), "get renewal info")
}

func TestFormatSerial(t *testing.T) {
	t.Parallel()

	leaf, err := certcrypto.ParsePEMCertificate([]byte(testLeafPEM))
	require.NoError(t, err)

	assert.Equal(t, "87654321", formatSerial(leaf.SerialNumber))
}

func mockRenewalInfoServer(t *testing.T, certID string, handler http.Handler) *httptest.Server {
	t.Helper()

	return tester.MockACMEServer().
		Route("GET /renewalInfo/"+certID, handler).
		BuildHTTPS(t)
}

func renewalInfoHandler() http.Handler {
	return servermock.RawStringResponse(`{
		"suggestedWindow": {
			"start": "2020-03-17T17:51:09Z",
			"end": "2020-03-17T18:21:09Z"
		},
		"explanationUrl": "https://example.com/docs/renewal-advice/"
	}`).
		WithHeader("Content-Type", "application/json").
		WithHeader("Retry-After", "21600")
}
