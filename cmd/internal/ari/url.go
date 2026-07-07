package ari

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
)

// BuildCertIDLocally computes the RFC 9773 CertID from a certificate without network access.
func BuildCertIDLocally(certData []byte) (*Result, error) {
	cert, err := ParseCertificate(certData)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}

	certID, err := api.MakeARICertID(cert)
	if err != nil {
		return nil, fmt.Errorf("make cert ID: %w", err)
	}

	return &Result{
		CertID:      certID,
		Certificate: summarizeCertificate(cert),
	}, nil
}

// BuildURLLocally constructs the renewal info request URL from a certificate without network access.
// The renewalInfoBase URL is taken from renewalInfoBase when set, otherwise inferred from directoryURL.
func BuildURLLocally(certData []byte, directoryURL, renewalInfoBase string) (*Result, error) {
	result, err := BuildCertIDLocally(certData)
	if err != nil {
		return nil, err
	}

	base, err := renewalInfoBaseURL(directoryURL, renewalInfoBase)
	if err != nil {
		return nil, err
	}

	result.DirectoryURL = directoryURL
	result.RenewalInfoURL = strings.TrimSuffix(base, "/") + "/" + result.CertID

	return result, nil
}

// ParseCertificate parses a certificate from PEM or DER encoding.
func ParseCertificate(data []byte) (*x509.Certificate, error) {
	cert, err := certcrypto.ParsePEMCertificate(data)
	if err == nil {
		return cert, nil
	}

	block, _ := pem.Decode(data)
	if block != nil && block.Type == "CERTIFICATE" {
		return x509.ParseCertificate(block.Bytes)
	}

	return x509.ParseCertificate(data)
}

func renewalInfoBaseURL(directoryURL, renewalInfoBase string) (string, error) {
	if renewalInfoBase != "" {
		return strings.TrimSuffix(renewalInfoBase, "/"), nil
	}

	base := GuessRenewalInfoBase(directoryURL)
	if base == "" {
		return "", fmt.Errorf("cannot infer renewal info URL from %q; provide --renewal-info", directoryURL)
	}

	return base, nil
}

// GuessRenewalInfoBase infers the renewalInfo endpoint from a common ACME directory URL layout.
func GuessRenewalInfoBase(directoryURL string) string {
	directoryURL = strings.TrimSuffix(directoryURL, "/")

	switch {
	case strings.HasSuffix(directoryURL, "/renewal-info"):
		return directoryURL
	case strings.HasSuffix(directoryURL, "/directory"):
		return strings.TrimSuffix(directoryURL, "/directory") + "/renewal-info"
	default:
		return ""
	}
}
