package debianweakkey

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- SHA-1 is required by the Debian openssl-blacklist format.
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	defaultCheckTimeout  = 15 * time.Second
	defaultBlacklistPath = "resources/weakkeys"

	// SignalNone indicates no weak-key match was detected.
	SignalNone = "none"
	// SignalWeakKeyMatch indicates the RSA modulus matched a Debian weak-key blacklist.
	SignalWeakKeyMatch = "weak_key_match"
	// SignalUnsupportedKeySize indicates the RSA key size has no Debian blacklist.
	SignalUnsupportedKeySize = "unsupported_key_size"
	// SignalNonRSAKey indicates the certificate uses a non-RSA public key.
	SignalNonRSAKey = "non_rsa_key"

	hashHexLen   = 20
	lineLenLF    = hashHexLen + 1 // 20 hex chars + "\n"
	lineLenCRLF  = hashHexLen + 2 // 20 hex chars + "\r\n"
	headerBufLen = 1024
)

// ErrBlacklistNotFound is returned when the required blacklist.RSA-<size> file cannot be found.
var ErrBlacklistNotFound = errors.New("debian weak key blacklist file not found")

var supportedKeySizes = []int{1024, 2048, 3072, 4096}

var sslv3FallbackSuites = []uint16{
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_RSA_WITH_RC4_128_SHA,
	ftls.TLS_RSA_WITH_RC4_128_MD5,
	ftls.TLS_RSA_WITH_DES_CBC_SHA,
	ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5,
	ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,
}

var _ result.ProfileChecker = (*DebianWeakKey)(nil)

// DebianWeakKey checks whether an RSA public key was generated with the
// weak Debian OpenSSL PRNG (CVE-2008-0166).
type DebianWeakKey struct {
	Vulnerable string `json:"vulnerable"`
	Signal     string `json:"signal,omitempty"`
	KeyType    string `json:"keyType,omitempty"`
	KeySize    int    `json:"keySize,omitempty"`

	BlacklistFS    fs.FS                  `json:"-"`
	BlacklistDir   string                 `json:"-"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (w *DebianWeakKey) Status() string {
	return w.Vulnerable
}

func (w *DebianWeakKey) checkTimeout() time.Duration {
	if w != nil && w.Timeout > 0 {
		return w.Timeout
	}

	return defaultCheckTimeout
}

func (w *DebianWeakKey) reset() {
	w.Vulnerable = ""
	w.Signal = ""
	w.KeyType = ""
	w.KeySize = 0
}

// fail resets w and marks the result as an error.
func (w *DebianWeakKey) fail() {
	w.reset()
	w.Vulnerable = result.Error
	w.Signal = SignalNone
}

// CheckPublicKey checks pub against the Debian weak-key blacklists without
// requiring any network connection.
func (w *DebianWeakKey) CheckPublicKey(pub crypto.PublicKey) error {
	w.reset()

	if pub == nil {
		w.fail()

		return errors.New("public key is nil")
	}

	switch key := pub.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			w.fail()

			return errors.New("RSA public key modulus is nil")
		}

		w.KeyType = "RSA"
		w.KeySize = key.N.BitLen()

		if !slices.Contains(supportedKeySizes, w.KeySize) {
			w.Vulnerable = result.NotVulnerable
			w.Signal = SignalUnsupportedKeySize

			return nil
		}

		mod := strings.ToUpper(hex.EncodeToString(key.N.Bytes()))
		// #nosec G401 -- SHA-1 matches the Debian openssl-blacklist fingerprint format.
		hsum := sha1.Sum([]byte("Modulus=" + mod + "\n"))
		target := hex.EncodeToString(hsum[:])[hashHexLen:]

		matched, err := w.lookupBlacklist(w.KeySize, target)
		if err != nil {
			w.fail()

			return err
		}

		if matched {
			w.Vulnerable = result.Vulnerable
			w.Signal = SignalWeakKeyMatch

			return nil
		}

		w.Vulnerable = result.NotVulnerable
		w.Signal = SignalNone

		return nil

	case *ecdsa.PublicKey:
		w.KeyType = "ECDSA"
		if key != nil && key.Curve != nil {
			w.KeySize = key.Curve.Params().BitSize
		}
		w.Vulnerable = result.NotVulnerable
		w.Signal = SignalNonRSAKey

		return nil

	case ed25519.PublicKey:
		w.KeyType = "Ed25519"
		w.KeySize = len(key) * 8
		w.Vulnerable = result.NotVulnerable
		w.Signal = SignalNonRSAKey

		return nil

	case *ecdh.PublicKey:
		w.KeyType = "ECDH"
		w.Vulnerable = result.NotVulnerable
		w.Signal = SignalNonRSAKey

		return nil

	default:
		w.KeyType = fmt.Sprintf("%T", pub)
		w.Vulnerable = result.NotVulnerable
		w.Signal = SignalNonRSAKey

		return nil
	}
}

// CheckCertificate checks cert's public key against the Debian weak-key blacklists.
func (w *DebianWeakKey) CheckCertificate(cert *x509.Certificate) error {
	if cert == nil {
		w.fail()

		return errors.New("certificate is nil")
	}

	return w.CheckPublicKey(cert.PublicKey)
}

// CheckWithProfile evaluates the leaf certificate captured in profile with zero
// extra network round-trips.
func (w *DebianWeakKey) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	w.reset()

	if err := ctx.Err(); err != nil {
		w.fail()

		return err
	}

	if profile == nil {
		w.fail()

		return errors.New("TLS profile is nil")
	}

	pub := profile.PublicKey()
	if pub == nil {
		w.fail()

		return errors.New("TLS profile does not contain a leaf certificate")
	}

	return w.CheckPublicKey(pub)
}

// Check fetches the server's leaf certificate and checks it for CVE-2008-0166.
func (w *DebianWeakKey) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), w.checkTimeout())
	defer cancel()

	return w.CheckContext(ctx, host, port)
}

// CheckContext fetches the server's leaf certificate using ctx (or reuses
// ProfileBuilder if configured) and checks it for CVE-2008-0166.
func (w *DebianWeakKey) CheckContext(ctx context.Context, host, port string) error {
	w.reset()

	if host == "" || port == "" {
		w.fail()

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		w.fail()

		return err
	}

	if w.ProfileBuilder != nil {
		profile, err := w.ProfileBuilder(ctx, host, port)
		if err != nil {
			w.fail()

			return err
		}

		return w.CheckWithProfile(ctx, profile)
	}

	cert, err := w.fetchLeafCertificate(ctx, host, port)
	if err != nil {
		w.fail()

		return err
	}

	return w.CheckCertificate(cert)
}

func (w *DebianWeakKey) fetchLeafCertificate(ctx context.Context, host, port string) (*x509.Certificate, error) {
	conn, err := tlsutil.DialAndStartTLS(ctx, w.DialContext, w.StartTLS, host, port)
	if err != nil {
		return nil, err
	}

	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used in this project
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         tlsutil.ServerNameFromHost(host),
		CipherSuites:       allGoCipherSuites(),
	}

	tlsConn := tls.Client(conn, cfg)
	hsErr := tlsConn.HandshakeContext(ctx)
	if hsErr == nil {
		state := tlsConn.ConnectionState()
		_ = tlsConn.Close()
		if len(state.PeerCertificates) > 0 && state.PeerCertificates[0] != nil {
			return state.PeerCertificates[0], nil
		}

		return nil, errors.New("server presented no peer certificates")
	}
	_ = tlsConn.Close()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}

	// Fall back to a 1-RTT raw SSLv3 handshake for SSLv3-only legacy servers.
	cert, ssl3Err := w.fetchLeafCertificateSSLv3(ctx, host, port)
	if ssl3Err == nil && cert != nil {
		return cert, nil
	}

	if ssl3Err == nil {
		ssl3Err = errors.New("no certificate returned")
	}

	return nil, fmt.Errorf("tls handshake failed: %w; sslv3 fallback failed: %w", hsErr, ssl3Err)
}

func (w *DebianWeakKey) fetchLeafCertificateSSLv3(ctx context.Context, host, port string) (*x509.Certificate, error) {
	conn, err := tlsutil.DialAndStartTLS(ctx, w.DialContext, w.StartTLS, host, port)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		return nil, err
	}

	ch := &ftls.ClientHelloMsg{
		Vers:               ftls.VersionSSL30,
		Random:             random,
		SessionId:          []byte{},
		CipherSuites:       sslv3FallbackSuites,
		CompressionMethods: []uint8{ftls.CompressionNone},
	}

	helloBytes, err := ch.MarshalMsg(false)
	if err != nil {
		return nil, err
	}

	rec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, ftls.VersionSSL30, helloBytes)
	if err != nil {
		return nil, err
	}

	if _, err = conn.Write(rec); err != nil {
		return nil, err
	}

	hr := tlsutil.NewHandshakeReader(conn)
	for {
		msg, readErr := hr.Next()
		if readErr != nil {
			return nil, readErr
		}

		if msg.Type == ftls.TypeCertificate {
			return tlsutil.ExtractLeafCertificate(msg.Body)
		}

		if msg.Type == ftls.TypeServerHelloDone {
			return nil, errors.New("server did not send a Certificate message")
		}
	}
}

func allGoCipherSuites() []uint16 {
	all := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	ids := make([]uint16, 0, len(all))
	for _, s := range all {
		ids = append(ids, s.ID)
	}

	return ids
}

func (w *DebianWeakKey) blacklistFS() fs.FS {
	if w.BlacklistFS != nil {
		return w.BlacklistFS
	}

	if w.BlacklistDir != "" {
		return os.DirFS(w.BlacklistDir)
	}

	if v := os.Getenv("WEAKKEY_PATH"); v != "" {
		return os.DirFS(v)
	}

	return os.DirFS(defaultBlacklistPath)
}

// lookupBlacklist searches the blacklist.RSA-<size> file for target. The files
// shipped by openssl-blacklist are sorted with fixed-width lines, which enables
// a binary search; unsorted or irregular files fall back to a linear scan.
func (w *DebianWeakKey) lookupBlacklist(keySize int, target string) (bool, error) {
	filename := "blacklist.RSA-" + strconv.Itoa(keySize)
	f, err := w.blacklistFS().Open(filename)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("%w: %s: %w", ErrBlacklistNotFound, filename, err)
		}

		return false, err
	}
	defer f.Close()

	return searchBlacklistFile(f, target)
}

func searchBlacklistFile(f fs.File, target string) (bool, error) {
	if ra, ok := f.(io.ReaderAt); ok {
		if stat, err := f.Stat(); err == nil && stat.Size() > 0 {
			if found, done := binarySearchBlacklist(ra, stat.Size(), target); done {
				return found, nil
			}
		}
	}

	// Fallback linear scan. Because binarySearchBlacklist uses ReadAt exclusively,
	// f's sequential read offset remains at 0.
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == target {
			return true, nil
		}
	}

	if err := scanner.Err(); err != nil {
		return false, err
	}

	return false, nil
}

func binarySearchBlacklist(ra io.ReaderAt, fileSize int64, target string) (bool, bool) {
	dataStart, lineLen, ok := findBlacklistHeader(ra, fileSize)
	if !ok || (lineLen != lineLenLF && lineLen != lineLenCRLF) {
		return false, false
	}

	dataBytes := fileSize - dataStart
	if dataBytes <= 0 || dataBytes%lineLen != 0 {
		return false, false
	}

	numLines := dataBytes / lineLen
	buf := make([]byte, lineLen)
	lo, hi := int64(0), numLines-1

	for lo <= hi {
		mid := lo + (hi-lo)/2
		if _, err := ra.ReadAt(buf, dataStart+mid*lineLen); err != nil {
			return false, false
		}

		if buf[lineLen-1] != '\n' || (lineLen == lineLenCRLF && buf[hashHexLen] != '\r') {
			return false, false
		}

		entry := string(buf[:hashHexLen])
		if entry == target {
			return true, true
		}

		if entry < target {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	return false, true
}

func findBlacklistHeader(ra io.ReaderAt, fileSize int64) (int64, int64, bool) {
	var (
		chunk       [headerBufLen]byte
		offset      int64
		inComment   bool
		atLineStart = true
		inDataLine  bool
		dataStart   int64
	)

	for offset < fileSize {
		n, err := ra.ReadAt(chunk[:], offset)
		for i := 0; i < n; i++ {
			b := chunk[i]
			pos := offset + int64(i)

			if inDataLine {
				if b == '\n' {
					return dataStart, (pos + 1) - dataStart, true
				}

				continue
			}

			if atLineStart {
				if b == '#' {
					inComment = true
					atLineStart = false
				} else if b != '\r' && b != '\n' {
					dataStart = pos
					inDataLine = true
					atLineStart = false
				}
			} else if inComment && b == '\n' {
				inComment = false
				atLineStart = true
			}
		}

		offset += int64(n)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}

			return 0, 0, false
		}

		if n == 0 {
			break
		}
	}

	return 0, 0, false
}
