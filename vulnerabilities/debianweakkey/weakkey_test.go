package debianweakkey

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- matches Debian blacklist format in test helper.
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const weak1024 = `
-----BEGIN CERTIFICATE-----
MIICDzCCAXgCCQCusmyauLBA4jANBgkqhkiG9w0BAQUFADBMMQswCQYDVQQGEwJH
QjESMBAGA1UECBMJQmVya3NoaXJlMRAwDgYDVQQHEwdOZXdidXJ5MRcwFQYDVQQK
Ew5NeSBDb21wYW55IEx0ZDAeFw0wODA1MTYxODE0MDJaFw0wOTA1MTYxODE0MDJa
MEwxCzAJBgNVBAYTAkdCMRIwEAYDVQQIEwlCZXJrc2hpcmUxEDAOBgNVBAcTB05l
d2J1cnkxFzAVBgNVBAoTDk15IENvbXBhbnkgTHRkMIGfMA0GCSqGSIb3DQEBAQUA
A4GNADCBiQKBgQDl/LnqaBR7lirE3HDMt1GuJyN9XCBz2lEZthyxX65KBFGkZUiY
PwAPjlq9PDTB0gIYNMCIEDFJAJl+xl92njZhK47L8t4+PaxMpCRrM6kz1KY5/gTs
49Z33g70m/zT13sTNmHjK7720QNWCIM2GpmtodiXecDAEI7DaW0KTFSfBQIDAQAB
MA0GCSqGSIb3DQEBBQUAA4GBANNXoSJuOlQqT5JIBJs8ba+2TA9hrxXQrXUWvySy
2NyF9l4CEwPdwYf+xKde6Ga5yEY/fejLG2WEZJBa8aas7nkKqkiNBnjmqbph2gP6
7LldvthZqKkUl6BkkTr3bZEXPXa6JLHtcpRKT5ybTWIHfh0waSVmpD6o/7KictNA
Bq3R
-----END CERTIFICATE-----`

const weak2048 = `
-----BEGIN CERTIFICATE-----
MIIDzTCCArWgAwIBAgIJAJs7Mrs4MdflMA0GCSqGSIb3DQEBBQUAME0xCzAJBgNV
BAYTAlVTMRAwDgYDVQQIEwdBcml6b25hMRAwDgYDVQQKEwdUZXN0bGliMQ0wCwYD
VQQLEwRUZXN0MQswCQYDVQQDEwJDQTAeFw0wODA1MTIxNzM2NTZaFw0wODA2MTEx
NzM2NTZaME0xCzAJBgNVBAYTAlVTMRAwDgYDVQQIEwdBcml6b25hMRAwDgYDVQQK
EwdUZXN0bGliMQ0wCwYDVQQLEwRUZXN0MQswCQYDVQQDEwJDQTCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBANM8XW6YsOpOq3amDWoKe5xZg8WMCqHTw3lp
WBafJwJ7rIElP6V5xILohKLhzvDKgT7INZ6WENKUc8o21jwegaAQGkgaPP9YYQ6O
pyoqFYJn1m9NooZpKKI9RuAhxUQv355K3WvFNn0/dyJhCSlRExCDbnp31gi38ZH4
JBm+EYfsoYTwZlHESOqQR4gT623JvlP8ZmnTHKtjij8wY9E8ytpbSvojHc75VIbt
XS1xjDDgzkraL/3hgWAD8J0YOiXMsodKVwOVAOS2UAurfNQ13DAdGfLCVq5Pg33S
3mMOiKZSqHwfKkRCJFA9qX3D7rvHk+blvuxjHB7SeI/LHaEOCvcCAwEAAaOBrzCB
rDAdBgNVHQ4EFgQUC//QSRcOIUe7DnKguOpX+kBmqVcwfQYDVR0jBHYwdIAUC//Q
SRcOIUe7DnKguOpX+kBmqVehUaRPME0xCzAJBgNVBAYTAlVTMRAwDgYDVQQIEwdB
cml6b25hMRAwDgYDVQQKEwdUZXN0bGliMQ0wCwYDVQQLEwRUZXN0MQswCQYDVQQD
EwJDQYIJAJs7Mrs4MdflMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEFBQADggEB
ALRkK4uZ60YHeL6LYLJyhz1p/FJXNWb2TqO7kZQl3ZfkmFJF1524N/K8KrZLwIGJ
KJXUPcGTkBm/3tmvIuAMxn/MRvlEPW1nwQG81QXltObHRF5123Tl1px30Y8B00/V
VBqeKw7sMLF0b4PmnegPz77UhsGikffPJwLt6VUO0j52RW/XvpletgqcxWMHqVLK
z0V73UyaJT3wEm6zEjJINPfPwcw46IeOXcnEekon3JbDxtvm8Q706YOziPStGcel
hh+5myPwDwMgc/mH+jDBK8vyaYGb+xViHK9Fa70jkcSX/AOmYYRKfKZbaR8ba/Ee
xosT4eW/v04AyK9nfcPNbhg=
-----END CERTIFICATE-----`

const oddSize1784 = `
-----BEGIN CERTIFICATE-----
MIIC8DCCAfoCCQC/HRHmKuAz7jANBgkqhkiG9w0BAQsFADBeMQswCQYDVQQGEwJV
UzELMAkGA1UECAwCTlkxFjAUBgNVBAcMDU5ldyBZb3JrIENpdHkxEDAOBgNVBAoM
B0Zha2VPcmcxGDAWBgNVBAMMD29kZC5rZXlzaXplLmNvbTAeFw0yMjA4MjEwMjMw
NTlaFw0yMzA4MjEwMjMwNTlaMF4xCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJOWTEW
MBQGA1UEBwwNTmV3IFlvcmsgQ2l0eTEQMA4GA1UECgwHRmFrZU9yZzEYMBYGA1UE
AwwPb2RkLmtleXNpemUuY29tMIH9MA0GCSqGSIb3DQEBAQUAA4HrADCB5wKB3zfP
RDCqxw7BH7cXm1vMEmH4EAJuVpWYJGTGr8krhJUyRiW0RwYyA7uBVMQi5+zCl+/P
oCBwPNwe8LmDhjmT6O0OLhOTeEGITlggSZOskppfpxEOM450S9i9RhYHnGxim8uO
tUoHJfaUy8IeKYHA/RGS2OaE704F3HsQzvTplmYiXiD0cc9O55y/CMno/KPU0Fw0
/CdWsU2vbxQlmvnB4gS/7bou/XvFhsaa7fQZrh2RewA3FnJkJhKsIMOeOu7Svj6Z
w6zDW+CV2us16I+kmim2Qe4b+VXlTp1qSvVmd2UCAwEAATANBgkqhkiG9w0BAQsF
AAOB4AAUW8wOhOQRJGghghlM5e+zWMno15D2keoUBVvOyapJjgnrJkFpWLBt+Pr6
R9Oo1BFMpmSp4VNQcKQ84ddVNoSpgzKk6M4C4g8IEyzh8OWu7YEg81J2n90g8xMA
6iYZenPB9FDgylPGOfE4pz/G06aMW24BT64cX+p9+Skiw1lqkD3Copj3tSlNmkKS
rNJFWh3NMI1M1r+WiG4AhGPSwWyL6Z2eni9ggpLNeAF0hHtcK6lBF6NLxt3NjHi/
UrUNQTca4I10vp16gVCdU3AsMmaYXLn7vqoiexdgzQmQqsJW
-----END CERTIFICATE-----`

const good2048 = `
-----BEGIN CERTIFICATE-----
MIIDVDCCAjwCAQEwDQYJKoZIhvcNAQELBQAwbTEZMBcGA1UEAwwQU2VsZi1TaWdu
ZWQgUm9vdDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAlVUMQ0wCwYDVQQHDARMZWhp
MRkwFwYDVQQKDBBTZWxmLVNpZ25lZCBJbmMuMQwwCgYDVQQLDANTUkUwHhcNMjAw
MTEzMDU1MTE4WhcNMjAwMTIwMDU1MTE4WjBzMQswCQYDVQQGEwJVUzELMAkGA1UE
CAwCVVQxDTALBgNVBAcMBExlaGkxGTAXBgNVBAoMEFNlbGYtU2lnbmVkIEluYy4x
DDAKBgNVBAsMA1NSRTEfMB0GA1UEAwwWdmFsaWQuZGlnaWNlcnR0ZXN0LmNvbTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ/1VPx0IrEnQcPQZ6sElobO
CsO8C7oTqZFpJttujRMCWpvKAizlx+tEocZTBnUcTupC0NA2FCg7CakS+JZ9phHC
mnnC5Fq2Eeehgg4vhVtU/hi2BRUW+QUV8SnIBoid6KZckaHg1qBCxT0KPH5iGpAG
S3dRpmNAgQ9x3lrHrRj+qmQxTUQ8eeUzQZhifBm+y/NmZVZq+r4MXh8imK44d1SD
BoQTSS7+jLU3SnFKu+R/y4IUU53JakJBrD1Vst6+FMgDIXD1pj+cDVlCHlNw9ccB
XSJG3VpBXdNvlxodOO7gBVIbW8zzg2WLcNJRzSKHFR9WdFhKMJzpe3dXTf9b7MkC
AwEAATANBgkqhkiG9w0BAQsFAAOCAQEABdU8Bb8EqrRlErbeKbjQen2kN7UpFHL5
TpyxQL3tlvW4W2ougiTWy6j5FX4EMCjTPg4/tBcR97Kqe4uU01JSRoCBd6zKAmrD
VZaUBWc1ly8iskOO+vZjuFa1wxhX/ugjqWHnfREqm3QHX4nuQEwjvHgZLQmuq21/
Zx3gd64aD7xL5pXt+/DILPNUD3OYKBpQ8DGW3CxKXEQZvN/D4opk7FFMnSWPCiFo
6wAwChXZBzX+v8hoFHt83QsnpFOrVD1H/RBuNBp0VBuySRlVwPYVDcutTrqMEz3z
d7+0ksvbDUmlMMZRIppmHit25taSAGPxmprKhIs2U/39qbfsrXwp4Q==
-----END CERTIFICATE-----`

func mustParseCert(t *testing.T, pemStr string) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatal("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse X.509 certificate: %v", err)
	}

	return cert
}

func modulusHash(t *testing.T, cert *x509.Certificate) string {
	t.Helper()

	rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("expected RSA public key")
	}

	mod := strings.ToUpper(hex.EncodeToString(rsaPub.N.Bytes()))
	sum := sha1.Sum([]byte("Modulus=" + mod + "\n"))

	return hex.EncodeToString(sum[:])[20:]
}

func TestRealWeakkeyFiles(t *testing.T) {
	t.Parallel()

	t.Run("weak 1024", func(t *testing.T) {
		t.Parallel()

		r := DebianWeakKey{BlacklistDir: "../../resources/weakkeys"}
		if err := r.CheckCertificate(mustParseCert(t, weak1024)); err != nil {
			t.Fatalf("CheckCertificate failed: %v", err)
		}
		if r.Vulnerable != result.Vulnerable || r.Signal != signalWeakKeyMatch || r.KeyType != "RSA" || r.KeySize != 1024 {
			t.Fatalf("unexpected result: %+v", r)
		}
	})

	t.Run("weak 2048", func(t *testing.T) {
		t.Parallel()

		r := DebianWeakKey{BlacklistDir: "../../resources/weakkeys"}
		if err := r.CheckCertificate(mustParseCert(t, weak2048)); err != nil {
			t.Fatalf("CheckCertificate failed: %v", err)
		}
		if r.Vulnerable != result.Vulnerable || r.Signal != signalWeakKeyMatch || r.KeyType != "RSA" || r.KeySize != 2048 {
			t.Fatalf("unexpected result: %+v", r)
		}
	})

	t.Run("good 2048", func(t *testing.T) {
		t.Parallel()

		r := DebianWeakKey{BlacklistDir: "../../resources/weakkeys"}
		if err := r.CheckCertificate(mustParseCert(t, good2048)); err != nil {
			t.Fatalf("CheckCertificate failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable || r.Signal != signalNone || r.KeyType != "RSA" || r.KeySize != 2048 {
			t.Fatalf("unexpected result: %+v", r)
		}
	})

	t.Run("unsupported key size 1782", func(t *testing.T) {
		t.Parallel()

		r := DebianWeakKey{BlacklistDir: "../../resources/weakkeys"}
		if err := r.CheckCertificate(mustParseCert(t, oddSize1784)); err != nil {
			t.Fatalf("CheckCertificate failed: %v", err)
		}
		// Note: the cert modulus has exact BitLen() == 1782 (byte-aligned Size()*8 is 1784).
		if r.Vulnerable != result.NotVulnerable || r.Signal != signalUnsupportedKeySize || r.KeyType != "RSA" || r.KeySize != 1782 {
			t.Fatalf("unexpected result: %+v", r)
		}
	})
}

func TestBinarySearchAndMapFS(t *testing.T) {
	t.Parallel()

	cert := mustParseCert(t, weak2048)
	goodCert := mustParseCert(t, good2048)
	target := modulusHash(t, cert)

	lines := []string{
		"00000000000000000000",
		"11111111111111111111",
		target,
		"eeeeeeeeeeeeeeeeeeee",
		"ffffffffffffffffffff",
	}

	// Sort lines manually using simple selection for the small slice.
	for i := 0; i < len(lines); i++ {
		for j := i + 1; j < len(lines); j++ {
			if lines[j] < lines[i] {
				lines[i], lines[j] = lines[j], lines[i]
			}
		}
	}

	for _, ending := range []string{"\n", "\r\n"} {
		content := "# comment line 1" + ending + "# comment line 2" + ending + strings.Join(lines, ending) + ending
		// Verify binarySearchBlacklist directly via bytes.Reader (implements io.ReaderAt).
		br := bytes.NewReader([]byte(content))
		for _, want := range lines {
			found, done := binarySearchBlacklist(br, int64(len(content)), want)
			if !done || !found {
				t.Fatalf("ending=%q expected to find %s (found=%v done=%v)", ending, want, found, done)
			}
		}
		if found, done := binarySearchBlacklist(br, int64(len(content)), "22222222222222222222"); !done || found {
			t.Fatalf("ending=%q expected miss (found=%v done=%v)", ending, found, done)
		}

		// Also exercise via fstest.MapFS (non-ReaderAt fallback in Go's fstest).
		memFS := fstest.MapFS{
			"blacklist.RSA-2048": &fstest.MapFile{Data: []byte(content)},
		}

		r := DebianWeakKey{BlacklistFS: memFS}
		if err := r.CheckCertificate(cert); err != nil {
			t.Fatalf("CheckCertificate (MapFS) failed: %v", err)
		}
		if r.Vulnerable != result.Vulnerable || r.Signal != signalWeakKeyMatch {
			t.Fatalf("expected weak match, got %+v", r)
		}

		if err := r.CheckCertificate(goodCert); err != nil {
			t.Fatalf("CheckCertificate good (MapFS) failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable || r.Signal != signalNone {
			t.Fatalf("expected not vulnerable, got %+v", r)
		}
	}
}

type readerAtFS struct {
	data []byte
}

func (f readerAtFS) Open(name string) (fs.File, error) {
	if name != "blacklist.RSA-2048" {
		return nil, fs.ErrNotExist
	}

	return &readerAtFile{Reader: bytes.NewReader(f.data), size: int64(len(f.data))}, nil
}

type readerAtFile struct {
	*bytes.Reader
	size int64
}

func (f *readerAtFile) Stat() (fs.FileInfo, error) { return staticFileInfo{size: f.size}, nil }
func (f *readerAtFile) Close() error               { return nil }

type staticFileInfo struct{ size int64 }

func (s staticFileInfo) Name() string       { return "blacklist.RSA-2048" }
func (s staticFileInfo) Size() int64        { return s.size }
func (s staticFileInfo) Mode() fs.FileMode  { return 0o444 }
func (s staticFileInfo) ModTime() time.Time { return time.Time{} }
func (s staticFileInfo) IsDir() bool        { return false }
func (s staticFileInfo) Sys() any           { return nil }

func TestLookupUsesReaderAtBinarySearch(t *testing.T) {
	t.Parallel()

	cert := mustParseCert(t, weak2048)
	target := modulusHash(t, cert)
	content := "# header\n" + target + "\n"

	r := DebianWeakKey{BlacklistFS: readerAtFS{data: []byte(content)}}
	if err := r.CheckCertificate(cert); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if r.Vulnerable != result.Vulnerable || r.Signal != signalWeakKeyMatch {
		t.Fatalf("expected vulnerable, got %+v", r)
	}

	// Ensure ErrBlacklistNotFound wraps fs.ErrNotExist.
	missing := DebianWeakKey{BlacklistFS: fstest.MapFS{}}
	err := missing.CheckCertificate(cert)
	if !errors.Is(err, ErrBlacklistNotFound) {
		t.Fatalf("expected ErrBlacklistNotFound, got %v", err)
	}
	if missing.Vulnerable != result.Error || missing.Signal != signalNone {
		t.Fatalf("expected error/none, got %+v", missing)
	}
}

func TestNonRSAAndNilInputs(t *testing.T) {
	t.Parallel()

	var r DebianWeakKey

	// Nil public key
	if err := r.CheckPublicKey(nil); err == nil || r.Vulnerable != result.Error {
		t.Fatalf("expected error for nil key, got err=%v status=%s", err, r.Vulnerable)
	}

	// Nil *rsa.PublicKey
	var nilRSA *rsa.PublicKey
	if err := r.CheckPublicKey(nilRSA); err == nil || r.Vulnerable != result.Error {
		t.Fatalf("expected error for nil RSA key, got err=%v status=%s", err, r.Vulnerable)
	}

	// Nil cert
	if err := r.CheckCertificate(nil); err == nil || r.Vulnerable != result.Error {
		t.Fatalf("expected error for nil cert, got err=%v status=%s", err, r.Vulnerable)
	}

	// ECDSA P-256
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	if err = r.CheckPublicKey(&ecKey.PublicKey); err != nil {
		t.Fatalf("unexpected error for ECDSA: %v", err)
	}
	if r.Vulnerable != result.NotVulnerable || r.Signal != signalNonRSAKey || r.KeyType != "ECDSA" || r.KeySize != 256 {
		t.Fatalf("unexpected ECDSA result: %+v", r)
	}

	// Ed25519
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	if err = r.CheckPublicKey(edPub); err != nil {
		t.Fatalf("unexpected error for Ed25519: %v", err)
	}
	if r.Vulnerable != result.NotVulnerable || r.Signal != signalNonRSAKey || r.KeyType != "Ed25519" || r.KeySize != 256 {
		t.Fatalf("unexpected Ed25519 result: %+v", r)
	}
}

func TestCheckWithProfileAndEndpoints(t *testing.T) {
	t.Parallel()

	t.Run("CheckWithProfile valid and invalid", func(t *testing.T) {
		t.Parallel()

		r := DebianWeakKey{BlacklistFS: fstest.MapFS{}}
		if err := r.CheckWithProfile(nil); err == nil || r.Vulnerable != result.Error {
			t.Fatalf("expected error for nil profile, got err=%v status=%s", err, r.Vulnerable)
		}
		if err := r.CheckWithProfile(&tlsprofile.Profile{}); err == nil || r.Vulnerable != result.Error {
			t.Fatalf("expected error for empty profile, got err=%v status=%s", err, r.Vulnerable)
		}

		cert := mustParseCert(t, weak2048)
		target := modulusHash(t, cert)
		r.BlacklistFS = fstest.MapFS{
			"blacklist.RSA-2048": &fstest.MapFile{Data: []byte("# header\n" + target + "\n")},
		}
		if err := r.CheckWithProfile(&tlsprofile.Profile{LeafCertificate: cert}); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if r.Vulnerable != result.Vulnerable || r.Signal != signalWeakKeyMatch {
			t.Fatalf("unexpected result: %+v", r)
		}
	})

	t.Run("local httptest TLS server", func(t *testing.T) {
		t.Parallel()

		srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte("ok"))
		}))
		defer srv.Close()

		host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatalf("split host port: %v", err)
		}

		r := DebianWeakKey{
			BlacklistFS: fstest.MapFS{
				"blacklist.RSA-2048": &fstest.MapFile{Data: []byte("# empty\n")},
			},
		}
		if err = r.Check(host, port); err != nil {
			t.Fatalf("Check failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable, got %+v", r)
		}
	})

	t.Run("SSLv3 fallback extracts leaf certificate", func(t *testing.T) {
		t.Parallel()

		tlsCert := testutil.GenerateSelfSignedCert(t)
		der := tlsCert.Certificate[0]
		listLen := 3 + len(der)
		certBody := make([]byte, 6+len(der))
		certBody[0], certBody[1], certBody[2] = byte(listLen>>16), byte(listLen>>8), byte(listLen)
		certBody[3], certBody[4], certBody[5] = byte(len(der)>>16), byte(len(der)>>8), byte(len(der))
		copy(certBody[6:], der)
		certMsg := make([]byte, 4+len(certBody))
		certMsg[0] = ftls.TypeCertificate
		certMsg[1], certMsg[2], certMsg[3] = byte(len(certBody)>>16), byte(len(certBody)>>8), byte(len(certBody))
		copy(certMsg[4:], certBody)

		sh := &ftls.ServerHelloMsg{
			Vers:              ftls.VersionSSL30,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
			CompressionMethod: ftls.CompressionNone,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("marshal ServerHello: %v", err)
		}
		done := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
		ssl3Stream := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionSSL30, append(append(shBytes, certMsg...), done...))

		calls := 0
		r := DebianWeakKey{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				calls++
				if calls == 1 {
					// Force Go crypto/tls to fail so CheckContext falls back to raw SSLv3.
					return &testutil.StubConn{Data: testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS10, []byte{tlsutil.AlertLevelFatal, 70})}, nil
				}
				return &testutil.StubConn{Data: ssl3Stream}, nil
			},
		}

		if err = r.CheckContext(context.Background(), "example.com", "443"); err != nil {
			t.Fatalf("expected SSLv3 fallback to succeed, got %v", err)
		}
		if r.Vulnerable != result.NotVulnerable || r.Signal != signalNonRSAKey || r.KeyType != "ECDSA" {
			t.Fatalf("unexpected result: %+v", r)
		}
	})

	t.Run("ProfileBuilder injection and canceled context", func(t *testing.T) {
		t.Parallel()

		buildErr := errors.New("profile failed")
		r := DebianWeakKey{
			ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
				return nil, buildErr
			},
		}
		if err := r.CheckContext(context.Background(), "example.com", "443"); !errors.Is(err, buildErr) {
			t.Fatalf("expected %v, got %v", buildErr, err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rCanceled := DebianWeakKey{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return nil, ctx.Err()
			},
		}
		if err := rCanceled.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if rCanceled.Vulnerable != result.Error {
			t.Fatalf("expected error status, got %s", rCanceled.Vulnerable)
		}
	})
}
