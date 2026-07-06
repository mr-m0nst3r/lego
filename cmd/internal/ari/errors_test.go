package ari

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/go-acme/lego/v5/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatError_problemDetails(t *testing.T) {
	t.Parallel()

	err := FormatError(&acme.ProblemDetails{
		Type:       "urn:ietf:params:acme:error:serverInternal",
		Detail:     "Certificate not found",
		HTTPStatus: http.StatusInternalServerError,
		Method:     http.MethodGet,
		URL:        "https://example.com/renewal-info/test",
	}, "https://example.com/renewal-info/test")
	require.Error(t, err)
	assert.EqualError(t, err, "ARI query failed (HTTP 500): Certificate not found (url: https://example.com/renewal-info/test)")
}

func TestFormatError_noRenewalInfo(t *testing.T) {
	t.Parallel()

	err := FormatError(ErrNoRenewalInfo, "")
	require.Error(t, err)
	assert.EqualError(t, err, "the server does not advertise a renewal info endpoint")
}

func TestFormatError_wrapsProblemDetails(t *testing.T) {
	t.Parallel()

	inner := &acme.ProblemDetails{
		Detail:     "Certificate not found",
		HTTPStatus: http.StatusInternalServerError,
	}

	err := FormatError(fmt.Errorf("get renewal info: %w", inner), "https://example.com/renewal-info/test")
	require.Error(t, err)
	assert.EqualError(t, err, "ARI query failed (HTTP 500): Certificate not found (url: https://example.com/renewal-info/test)")
}

func TestFormatError_unknownError(t *testing.T) {
	t.Parallel()

	err := FormatError(errors.New("network timeout"), "")
	require.Error(t, err)
	assert.EqualError(t, err, "network timeout")
}
