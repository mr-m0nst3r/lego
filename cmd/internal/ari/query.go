package ari

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
)

// ErrNoRenewalInfo is returned when the ACME directory does not advertise a renewalInfo endpoint.
var ErrNoRenewalInfo = errors.New("server does not advertise a renewal info endpoint")

// CertificateSummary contains identifying information about the queried certificate.
type CertificateSummary struct {
	Name     string
	Domains  []string
	Serial   string
	Issuer   string
	NotAfter string
}

// Result contains the outcome of an ARI query.
type Result struct {
	DirectoryURL   string
	RenewalInfoURL string
	CertID         string
	Certificate    CertificateSummary
	RenewalInfo    *acme.ExtendedRenewalInfo
}

// QueryOptions configures an ARI query.
type QueryOptions struct {
	HTTPClient *http.Client
	UserAgent  string
}

// Resolve loads the ACME directory and builds the renewal info request URL for a certificate.
func Resolve(ctx context.Context, directoryURL string, certPEM []byte, opts QueryOptions) (*Result, error) {
	cert, err := certcrypto.ParsePEMCertificate(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	certID, err := api.MakeARICertID(cert)
	if err != nil {
		return nil, fmt.Errorf("make cert ID: %w", err)
	}

	client := opts.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	core, err := api.New(client, opts.UserAgent, directoryURL, "", key)
	if err != nil {
		return nil, fmt.Errorf("fetch directory: %w", err)
	}

	dir := core.GetDirectory()
	if dir.RenewalInfo == "" {
		return nil, ErrNoRenewalInfo
	}

	return &Result{
		DirectoryURL:   directoryURL,
		RenewalInfoURL: dir.RenewalInfo + "/" + certID,
		CertID:         certID,
		Certificate:    summarizeCertificate(cert),
	}, nil
}

// FetchRenewalInfo queries the renewalInfo endpoint for a resolved ARI request.
func FetchRenewalInfo(ctx context.Context, result *Result, opts QueryOptions) (*Result, error) {
	if result == nil {
		return nil, errors.New("result is nil")
	}

	client := opts.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	core, err := api.New(client, opts.UserAgent, result.DirectoryURL, "", key)
	if err != nil {
		return nil, fmt.Errorf("fetch directory: %w", err)
	}

	info, err := core.Certificates.GetRenewalInfo(ctx, result.CertID)
	if err != nil {
		return result, fmt.Errorf("get renewal info: %w", err)
	}

	result.RenewalInfo = info

	return result, nil
}

// Query loads the ACME directory, resolves the renewalInfo endpoint, and queries ARI for the given certificate.
func Query(ctx context.Context, directoryURL string, certPEM []byte, opts QueryOptions) (*Result, error) {
	result, err := Resolve(ctx, directoryURL, certPEM, opts)
	if err != nil {
		return nil, err
	}

	return FetchRenewalInfo(ctx, result, opts)
}

func summarizeCertificate(cert *x509.Certificate) CertificateSummary {
	name := cert.Subject.CommonName
	if name == "" && len(cert.DNSNames) > 0 {
		name = cert.DNSNames[0]
	}

	return CertificateSummary{
		Name:     name,
		Domains:  certcrypto.ExtractDomains(cert),
		Serial:   formatSerial(cert.SerialNumber),
		Issuer:   cert.Issuer.String(),
		NotAfter: cert.NotAfter.String(),
	}
}

func formatSerial(serial *big.Int) string {
	if serial == nil {
		return ""
	}

	return fmt.Sprintf("%X", serial)
}
