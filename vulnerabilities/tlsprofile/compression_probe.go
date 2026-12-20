package tlsprofile

import (
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

var compressionProbeMethods = []uint8{
	ftls.CompressionDeflate,
	ftls.CompressionLZS,
	ftls.CompressionNone,
}

func (p *Profiler) probeCompressionSupport(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
) (bool, error) {
	if version == ftls.VersionSSL20 || version > tls.VersionTLS12 {
		return false, nil
	}

	suites := compressionProbeCipherSuites(version)
	result, err := p.rawTLSHandshakeFunc()(ctx, timeout, host, port, version, suites, compressionProbeMethods)
	if err != nil {
		return false, err
	}

	if result == nil {
		return false, errors.New("compression probe returned nil result")
	}

	return result.CompressionMethod != ftls.CompressionNone, nil
}

func compressionProbeCipherSuites(version uint16) []uint16 {
	goSuites := cipherSuitesForVersion(version)
	legacySuites := simulatorCipherSuitesForVersion(version)
	seen := make(map[uint16]struct{}, len(goSuites)+len(legacySuites))
	merged := make([]uint16, 0, len(goSuites)+len(legacySuites))

	for _, suite := range goSuites {
		if _, ok := seen[suite]; ok {
			continue
		}

		seen[suite] = struct{}{}
		merged = append(merged, suite)
	}

	for _, suite := range legacySuites {
		if _, ok := seen[suite]; ok {
			continue
		}

		seen[suite] = struct{}{}
		merged = append(merged, suite)
	}

	slices.Sort(merged)

	return merged
}

func buildCompressionClientHello(version uint16, host string) ([]byte, error) {
	return buildRawClientHelloRecord(version, host, compressionProbeCipherSuites(version), compressionProbeMethods)
}
