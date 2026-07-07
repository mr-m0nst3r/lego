package cmd

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/cmd/internal/ari"
	"github.com/go-acme/lego/v5/cmd/internal/flags"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/log"
	"github.com/urfave/cli/v3"
)

type ariCertificate struct {
	Name     string   `json:"name,omitempty"`
	Domains  []string `json:"domains,omitempty"`
	Serial   string   `json:"serial,omitempty"`
	Issuer   string   `json:"issuer,omitempty"`
	NotAfter string   `json:"expirationDate,omitempty"`
}

type ariRenewalInfo struct {
	SuggestedWindowStart string `json:"suggestedWindowStart,omitempty"`
	SuggestedWindowEnd   string `json:"suggestedWindowEnd,omitempty"`
	ExplanationURL       string `json:"explanationURL,omitempty"`
	RetryAfter           string `json:"retryAfter,omitempty"`
}

type ariCertIDResult struct {
	CertID      string         `json:"certID"`
	Certificate ariCertificate `json:"certificate,omitempty"`
}

type ariURLResult struct {
	CertID         string `json:"certID"`
	DirectoryURL   string `json:"directoryURL,omitempty"`
	RenewalInfoURL string `json:"renewalInfoURL"`
}

type ariQueryResult struct {
	DirectoryURL   string          `json:"directoryURL,omitempty"`
	RenewalInfoURL string          `json:"renewalInfoURL,omitempty"`
	CertID         string          `json:"certID,omitempty"`
	Certificate    ariCertificate  `json:"certificate,omitempty"`
	RenewalInfo    *ariRenewalInfo `json:"renewalInfo,omitempty"`
}

type directoryUser struct {
	privateKey crypto.Signer
}

func (u *directoryUser) GetEmail() string                       { return "" }
func (u *directoryUser) GetRegistration() *acme.ExtendedAccount { return nil }
func (u *directoryUser) GetPrivateKey() crypto.Signer           { return u.privateKey }

func createCertificatesARI() *cli.Command {
	return &cli.Command{
		Name:   "ari",
		Usage:  "Query ACME Renewal Information (ARI) for a certificate.",
		Action: queryCertificateARI,
		Flags:  flags.CreateCertificatesARIFlags(),
	}
}

func queryCertificateARI(ctx context.Context, cmd *cli.Command) error {
	certPath := cmd.String(flags.FlgCertFile)

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("error while reading the certificate %q: %w", certPath, err)
	}

	if cmd.Bool(flags.FlgPrintCertID) && cmd.Bool(flags.FlgPrintURL) {
		return errors.New("cannot use --print-cert-id and --print-url together")
	}

	if cmd.Bool(flags.FlgPrintCertID) {
		result, err := ari.BuildCertIDLocally(certPEM)
		if err != nil {
			return err
		}

		return writeCertificateCertID(cmd, result)
	}

	server := cmd.String(flags.FlgServer)

	if cmd.Bool(flags.FlgPrintURL) {
		result, err := ari.BuildURLLocally(certPEM, server, cmd.String(flags.FlgRenewalInfo))
		if err != nil {
			return err
		}

		return writeCertificateARIURL(cmd, result)
	}

	log.Debug("Querying renewal information.",
		slog.String("certificate", certPath),
		slog.String("server", server),
	)

	client, err := newDirectoryHTTPClient(cmd)
	if err != nil {
		return fmt.Errorf("set up HTTP client: %w", err)
	}

	queryOpts := ari.QueryOptions{
		HTTPClient: client,
		UserAgent:  getUserAgentFromFlag(cmd),
	}

	prepared, err := ari.Resolve(ctx, server, certPEM, queryOpts)
	if err != nil {
		return ari.FormatError(err, "")
	}

	fmt.Fprintf(os.Stderr, "Renewal Info URL: %s\n", prepared.RenewalInfoURL)

	log.Debug("Renewal information request URL.",
		log.CertNameAttr(prepared.Certificate.Name),
		slog.String("url", prepared.RenewalInfoURL),
	)

	result, err := ari.FetchRenewalInfo(ctx, prepared, queryOpts)
	if err != nil {
		return ari.FormatError(err, prepared.RenewalInfoURL)
	}

	log.Debug("Renewal information received.",
		log.CertNameAttr(result.Certificate.Name),
		slog.String("certID", result.CertID),
		slog.String("renewalInfo", result.RenewalInfoURL),
	)

	if result.RenewalInfo != nil && result.RenewalInfo.ExplanationURL != "" {
		log.Info("RenewalInfo endpoint provided an explanation.",
			log.CertNameAttr(result.Certificate.Name),
			slog.String("explanationURL", result.RenewalInfo.ExplanationURL),
		)
	}

	if cmd.Bool(flags.FlgFormatJSON) {
		return writeCertificateARIJSON(result)
	}

	writeCertificateARIText(result, certPath)

	return nil
}

func newDirectoryHTTPClient(cmd *cli.Command) (*http.Client, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}

	config := lego.NewConfig(&directoryUser{privateKey: key})
	config.UserAgent = getUserAgentFromFlag(cmd)

	if cmd.IsSet(flags.FlgHTTPTimeout) {
		config.HTTPClient.Timeout = time.Duration(cmd.Int(flags.FlgHTTPTimeout)) * time.Second
	}

	if cmd.Bool(flags.FlgTLSSkipVerify) {
		defaultTransport, ok := config.HTTPClient.Transport.(*http.Transport)
		if ok {
			tr := defaultTransport.Clone()
			tr.TLSClientConfig.InsecureSkipVerify = true
			config.HTTPClient.Transport = tr
		}
	}

	return config.HTTPClient, nil
}

func formatCertificateARIText(result *ari.Result, certPath string) string {
	var builder strings.Builder

	name := result.Certificate.Name
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(certPath), filepath.Ext(certPath))
	}

	builder.WriteString("Renewal information:\n\n")
	builder.WriteString(name + "\n")
	builder.WriteString("├── Directory: " + result.DirectoryURL + "\n")
	builder.WriteString("├── Renewal Info: " + result.RenewalInfoURL + "\n")

	if len(result.Certificate.Domains) > 0 {
		builder.WriteString("├── Domains: " + strings.Join(result.Certificate.Domains, ", ") + "\n")
	}

	builder.WriteString("├── Serial Number: " + result.Certificate.Serial + "\n")
	builder.WriteString("├── Expiration Date: " + result.Certificate.NotAfter + "\n")
	builder.WriteString("├── Issuer: " + result.Certificate.Issuer + "\n")
	builder.WriteString("├── Cert ID: " + result.CertID + "\n")

	if result.RenewalInfo == nil {
		builder.WriteString("└── Certificate Path: " + certPath + "\n\n")

		return builder.String()
	}

	builder.WriteString("├── Suggested Window Start: " + result.RenewalInfo.SuggestedWindow.Start.UTC().Format(time.RFC3339) + "\n")
	builder.WriteString("├── Suggested Window End: " + result.RenewalInfo.SuggestedWindow.End.UTC().Format(time.RFC3339) + "\n")

	if result.RenewalInfo.RetryAfter > 0 {
		builder.WriteString("├── Retry-After: " + result.RenewalInfo.RetryAfter.String() + "\n")
	}

	if result.RenewalInfo.ExplanationURL != "" {
		builder.WriteString("├── Explanation URL: " + result.RenewalInfo.ExplanationURL + "\n")
	}

	builder.WriteString("└── Certificate Path: " + certPath + "\n\n")

	return builder.String()
}

func writeCertificateARIText(result *ari.Result, certPath string) {
	fmt.Print(formatCertificateARIText(result, certPath))
}

func writeCertificateARIJSON(result *ari.Result) error {
	payload := toARIQueryResult(result)

	return json.NewEncoder(os.Stdout).Encode(payload)
}

func writeCertificateCertID(cmd *cli.Command, result *ari.Result) error {
	if cmd.Bool(flags.FlgFormatJSON) {
		return json.NewEncoder(os.Stdout).Encode(ariCertIDResult{
			CertID: result.CertID,
			Certificate: ariCertificate{
				Name:     result.Certificate.Name,
				Domains:  result.Certificate.Domains,
				Serial:   result.Certificate.Serial,
				Issuer:   result.Certificate.Issuer,
				NotAfter: result.Certificate.NotAfter,
			},
		})
	}

	fmt.Println(result.CertID)

	return nil
}

func writeCertificateARIURL(cmd *cli.Command, result *ari.Result) error {
	if cmd.Bool(flags.FlgFormatJSON) {
		return json.NewEncoder(os.Stdout).Encode(ariURLResult{
			CertID:         result.CertID,
			DirectoryURL:   result.DirectoryURL,
			RenewalInfoURL: result.RenewalInfoURL,
		})
	}

	fmt.Println(result.RenewalInfoURL)

	return nil
}

func toARIQueryResult(result *ari.Result) ariQueryResult {
	payload := ariQueryResult{
		DirectoryURL:   result.DirectoryURL,
		RenewalInfoURL: result.RenewalInfoURL,
		CertID:         result.CertID,
		Certificate: ariCertificate{
			Name:     result.Certificate.Name,
			Domains:  result.Certificate.Domains,
			Serial:   result.Certificate.Serial,
			Issuer:   result.Certificate.Issuer,
			NotAfter: result.Certificate.NotAfter,
		},
	}

	if result.RenewalInfo == nil {
		return payload
	}

	payload.RenewalInfo = &ariRenewalInfo{
		SuggestedWindowStart: result.RenewalInfo.SuggestedWindow.Start.UTC().Format(time.RFC3339),
		SuggestedWindowEnd:   result.RenewalInfo.SuggestedWindow.End.UTC().Format(time.RFC3339),
		ExplanationURL:       result.RenewalInfo.ExplanationURL,
	}

	if result.RenewalInfo.RetryAfter > 0 {
		payload.RenewalInfo.RetryAfter = result.RenewalInfo.RetryAfter.String()
	}

	return payload
}
