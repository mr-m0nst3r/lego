package ari

import (
	"errors"
	"fmt"

	"github.com/go-acme/lego/v5/acme"
)

// FormatError returns a user-friendly error message for ARI query failures.
func FormatError(err error, renewalInfoURL string) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, ErrNoRenewalInfo) {
		return fmt.Errorf("the server does not advertise a renewal info endpoint")
	}

	var problem *acme.ProblemDetails
	if errors.As(err, &problem) {
		if problem.Detail != "" {
			if problem.HTTPStatus != 0 {
				if renewalInfoURL != "" {
					return fmt.Errorf("ARI query failed (HTTP %d): %s (url: %s)", problem.HTTPStatus, problem.Detail, renewalInfoURL)
				}

				return fmt.Errorf("ARI query failed (HTTP %d): %s", problem.HTTPStatus, problem.Detail)
			}

			if renewalInfoURL != "" {
				return fmt.Errorf("ARI query failed: %s (url: %s)", problem.Detail, renewalInfoURL)
			}

			return fmt.Errorf("ARI query failed: %s", problem.Detail)
		}
	}

	return err
}
