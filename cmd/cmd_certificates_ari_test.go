package cmd

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/cmd/internal/ari"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_formatCertificateARIText(t *testing.T) {
	t.Parallel()

	output := formatCertificateARIText(sampleARIResult(), "/tmp/example.com.crt")

	assert.Contains(t, output, "Renewal information:\n\nexample.com\n")
	assert.Contains(t, output, "├── Directory: https://acme.example.com/directory\n")
	assert.Contains(t, output, "├── Renewal Info: https://acme.example.com/renewal-info/test\n")
	assert.Contains(t, output, "├── Domains: example.com\n")
	assert.Contains(t, output, "├── Serial Number: 87654321\n")
	assert.Contains(t, output, "├── Expiration Date:")
	assert.Contains(t, output, "├── Issuer: CN=Example CA\n")
	assert.Contains(t, output, "├── Cert ID: test\n")
	assert.Contains(t, output, "├── Suggested Window Start: 2020-03-17T17:51:09Z\n")
	assert.Contains(t, output, "├── Suggested Window End: 2020-03-17T18:21:09Z\n")
	assert.Contains(t, output, "├── Retry-After: 6h0m0s\n")
	assert.Contains(t, output, "├── Explanation URL: https://example.com/docs/renewal-advice/\n")
	assert.Contains(t, output, "└── Certificate Path: /tmp/example.com.crt\n")
}

func Test_formatCertificateARIText_withoutRenewalInfo(t *testing.T) {
	t.Parallel()

	result := sampleARIResult()
	result.RenewalInfo = nil

	output := formatCertificateARIText(result, "/tmp/example.com.crt")

	assert.NotContains(t, output, "Suggested Window Start")
	assert.Contains(t, output, "└── Certificate Path: /tmp/example.com.crt\n")
}

func Test_formatCertificateARIText_fallbackName(t *testing.T) {
	t.Parallel()

	result := sampleARIResult()
	result.Certificate.Name = ""

	output := formatCertificateARIText(result, "/tmp/example.com.crt")

	assert.Contains(t, output, "Renewal information:\n\nexample.com\n")
}

func Test_toARIQueryResult(t *testing.T) {
	t.Parallel()

	payload := toARIQueryResult(sampleARIResult())
	require.NotNil(t, payload.RenewalInfo)
	assert.Equal(t, "https://acme.example.com/directory", payload.DirectoryURL)
	assert.Equal(t, "test", payload.CertID)
	assert.Equal(t, "example.com", payload.Certificate.Name)
	assert.Equal(t, "2020-03-17T17:51:09Z", payload.RenewalInfo.SuggestedWindowStart)
	assert.Equal(t, "6h0m0s", payload.RenewalInfo.RetryAfter)

	var buf bytes.Buffer

	err := json.NewEncoder(&buf).Encode(payload)
	require.NoError(t, err)

	var decoded ariQueryResult

	err = json.Unmarshal(buf.Bytes(), &decoded)
	require.NoError(t, err)
	assert.Equal(t, payload, decoded)
}

func sampleARIResult() *ari.Result {
	return &ari.Result{
		DirectoryURL:   "https://acme.example.com/directory",
		RenewalInfoURL: "https://acme.example.com/renewal-info/test",
		CertID:         "test",
		Certificate: ari.CertificateSummary{
			Name:     "example.com",
			Domains:  []string{"example.com"},
			Serial:   "87654321",
			Issuer:   "CN=Example CA",
			NotAfter: time.Date(2026, 8, 3, 8, 12, 37, 0, time.UTC).String(),
		},
		RenewalInfo: &acme.ExtendedRenewalInfo{
			RenewalInfo: acme.RenewalInfo{
				SuggestedWindow: acme.Window{
					Start: time.Date(2020, 3, 17, 17, 51, 9, 0, time.UTC),
					End:   time.Date(2020, 3, 17, 18, 21, 9, 0, time.UTC),
				},
				ExplanationURL: "https://example.com/docs/renewal-advice/",
			},
			RetryAfter: 6 * time.Hour,
		},
	}
}
