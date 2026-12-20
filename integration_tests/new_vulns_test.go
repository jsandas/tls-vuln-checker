//go:build integration

package integrationtests

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/beast"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/clientreneg"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/crime"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/drown"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/freak"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/goldendoodle"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/logjam"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/opossum"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodlessl"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodletls"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/rc4"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/robot"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/sleepingpoodle"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/ticketbleed"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/zombiepoodle"
)

type endpointCase struct {
	name string
	host string
	port string
}

func TestSupportDrivenChecks(t *testing.T) {
	cases := []struct {
		name     string
		endpoint endpointCase
		run      func(host, port string) (string, error)
		expected string
	}{
		{
			name:     "rc4_patched_endpoint",
			endpoint: endpointCase{name: "patched_openssl_tls12_tls13", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check rc4.RC4
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "beast_vulnerable_tls10_plus",
			endpoint: endpointCase{name: "vulnerable_openssl_tls10_plus", host: "127.0.0.1", port: "4443"},
			run: func(host, port string) (string, error) {
				var check beast.BEAST
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "drown_sslv2_endpoint",
			endpoint: endpointCase{name: "vulnerable_openssl_sslv2_tls12", host: "127.0.0.1", port: "5443"},
			run: func(host, port string) (string, error) {
				var check drown.DROWN
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "freak_patched_endpoint",
			endpoint: endpointCase{name: "patched_openssl_tls12_tls13", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check freak.FREAK
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "logjam_patched_endpoint",
			endpoint: endpointCase{name: "patched_openssl_tls12_tls13", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check logjam.LOGJAM
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "poodle_ssl_sslv2_endpoint",
			endpoint: endpointCase{name: "vulnerable_openssl_sslv2_tls12", host: "127.0.0.1", port: "5443"},
			run: func(host, port string) (string, error) {
				var check poodlessl.POODLESSL
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "crime_patched_endpoint",
			endpoint: endpointCase{name: "patched_openssl_tls12_tls13", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check crime.CRIME
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			waitForTCP(t, tc.endpoint.host, tc.endpoint.port)

			got, err := tc.run(tc.endpoint.host, tc.endpoint.port)
			if err != nil {
				t.Fatalf("%s check failed: %v", tc.name, err)
			}

			assertVuln(t, tc.name, got, tc.expected)
		})
	}
}

func TestDROWNOutputSignal(t *testing.T) {
	host := "127.0.0.1"
	port := "5443"

	waitForTCP(t, host, port)

	var check drown.DROWN
	if err := check.Check(host, port); err != nil {
		t.Fatalf("drown check failed: %v", err)
	}

	assertVuln(t, "drown_signal_vulnerable", check.Vulnerable, "yes")

	if check.Signal != "sslv2_supported" {
		t.Fatalf("drown expected signal=sslv2_supported, got=%s", check.Signal)
	}
}

func TestActiveChecksCoverage(t *testing.T) {
	activeCases := []struct {
		name     string
		endpoint endpointCase
		run      func(host, port string) (string, error)
		expected string
	}{
		{
			name:     "poodletls_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check poodletls.POODLETLS
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "zombiepoodle_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check zombiepoodle.ZombiePOODLE
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "goldendoodle_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check goldendoodle.GOLDENDOODLE
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "sleepingpoodle_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check sleepingpoodle.SleepingPOODLE
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "yes",
		},
		{
			name:     "ticketbleed_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check ticketbleed.Ticketbleed
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "clientreneg_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check clientreneg.ClientInitiatedRenegotiation
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "robot_on_legacy_rsa_endpoint",
			endpoint: endpointCase{name: "legacy_rsa", host: "127.0.0.1", port: "3443"},
			run: func(host, port string) (string, error) {
				var check robot.ROBOT
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
		{
			name:     "opossum_on_patched_endpoint",
			endpoint: endpointCase{name: "patched", host: "127.0.0.1", port: "443"},
			run: func(host, port string) (string, error) {
				var check opossum.Opossum
				err := check.Check(host, port)

				return check.Vulnerable, err
			},
			expected: "no",
		},
	}

	for _, tc := range activeCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			waitForTCP(t, tc.endpoint.host, tc.endpoint.port)

			got, err := tc.run(tc.endpoint.host, tc.endpoint.port)
			if err != nil {
				t.Fatalf("%s check failed: %v", tc.name, err)
			}

			assertVuln(t, tc.name, got, tc.expected)
		})
	}
}

func assertVuln(t *testing.T, checkName, got, want string) {
	t.Helper()

	if got != want {
		t.Fatalf("%s expected vulnerable=%s, got=%s", checkName, want, got)
	}
}
