package result

import (
	"context"
	"net"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	// NotVulnerable indicates the check completed and found no vulnerability.
	NotVulnerable = "no"
	// Vulnerable indicates the check detected the target vulnerability.
	Vulnerable = "yes"
	// Error indicates the check could not complete due to an error.
	Error = "error"
)

// DialFunc establishes a network connection using ctx.
type DialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// StartTLSFunc upgrades an established connection to TLS using STARTTLS.
type StartTLSFunc = func(ctx context.Context, conn net.Conn, port string) error

// Checker is implemented by every vulnerability check.
type Checker interface {
	Check(host, port string) error
	CheckContext(ctx context.Context, host, port string) error
	Status() string
}

// ProfileChecker is implemented by vulnerability checks that accept a pre-built TLS profile.
type ProfileChecker interface {
	Checker
	CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error
}
