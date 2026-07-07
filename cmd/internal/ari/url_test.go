package ari

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGuessRenewalInfoBase(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		desc     string
		input    string
		expected string
	}{
		{
			desc:     "CFCA directory URL",
			input:    "https://cloudpki.cfca.com.cn/SSLCertApplyWeb/acme/directory",
			expected: "https://cloudpki.cfca.com.cn/SSLCertApplyWeb/acme/renewal-info",
		},
		{
			desc:     "internal directory URL",
			input:    "https://192.168.45.39:18083/SSLCertApplyWeb/acme/directory",
			expected: "https://192.168.45.39:18083/SSLCertApplyWeb/acme/renewal-info",
		},
		{
			desc:     "renewal info URL unchanged",
			input:    "https://acme.example.com/renewal-info",
			expected: "https://acme.example.com/renewal-info",
		},
		{
			desc:     "unknown layout",
			input:    "https://acme.example.com/acme/v2",
			expected: "",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, test.expected, GuessRenewalInfoBase(test.input))
		})
	}
}

func TestBuildCertIDLocally(t *testing.T) {
	t.Parallel()

	result, err := BuildCertIDLocally([]byte(testLeafPEM))
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, testLeafCertID, result.CertID)
	assert.Equal(t, "example.com", result.Certificate.Name)
	assert.Empty(t, result.RenewalInfoURL)
}

func TestBuildURLLocally(t *testing.T) {
	t.Parallel()

	result, err := BuildURLLocally([]byte(testLeafPEM),
		"https://acme.example.com/directory",
		"",
	)
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, testLeafCertID, result.CertID)
	assert.Equal(t, "https://acme.example.com/renewal-info/"+testLeafCertID, result.RenewalInfoURL)
	assert.Equal(t, "example.com", result.Certificate.Name)
}

func TestBuildURLLocally_explicitRenewalInfo(t *testing.T) {
	t.Parallel()

	result, err := BuildURLLocally([]byte(testLeafPEM),
		"https://acme.example.com/weird/path",
		"https://acme.example.com/custom/renewal-info/",
	)
	require.NoError(t, err)
	assert.Equal(t, "https://acme.example.com/custom/renewal-info/"+testLeafCertID, result.RenewalInfoURL)
}

func TestBuildURLLocally_unknownDirectoryLayout(t *testing.T) {
	t.Parallel()

	_, err := BuildURLLocally([]byte(testLeafPEM), "https://acme.example.com/weird/path", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "provide --renewal-info")
}
