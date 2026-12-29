// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build go1.26 && !go1.27

package tls

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	_ "unsafe" // for linkname

	"github.com/exclavenetwork/sing-shadowquic/internal/tls/godebug"
)

// Defaults are collected in this file to allow distributions to more easily patch
// them to apply local policies.

// defaultCurvePreferences is the default set of supported key exchanges, as
// well as the preference order.
func defaultCurvePreferences(jlsDisableDemote256ECC bool) []CurveID {
	classical := []CurveID{CurveP384, CurveP521, X25519, CurveP256}
	if jlsDisableDemote256ECC || shouldDisableTLSDemote256ECC() {
		classical = []CurveID{X25519, CurveP256, CurveP384, CurveP521}
	}
	switch {
	// tlsmlkem=0 restores the pre-Go 1.24 default.
	case godebug.Value("tlsmlkem") == "0":
		return classical
	// tlssecpmlkem=0 restores the pre-Go 1.26 default.
	case godebug.Value("tlssecpmlkem") == "0":
		return slices.Concat([]CurveID{X25519MLKEM768}, classical)
	default:
		return slices.Concat([]CurveID{X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024}, classical)
	}
}

var shouldDisableTLSDemote256ECC = sync.OnceValue(func() bool {
	version := runtime.Version()
	if strings.HasPrefix(version, "go1.26-devel") {
		return true
	}
	if strings.HasPrefix(runtime.Version(), "go1.26rc") {
		if index := strings.IndexFunc(version[8:], func(r rune) bool {
			return r < '0' || r > '9'
		}); index >= 0 {
			version = version[:8+index]
		}
		switch version {
		case "go1.26rc1", "go1.26rc2", "go1.26rc3":
			return true
		default:
		}
	}
	if strings.HasPrefix(runtime.Version(), "go1.26.") {
		if index := strings.IndexFunc(version[7:], func(r rune) bool {
			return r < '0' || r > '9'
		}); index >= 0 {
			version = version[:7+index]
		}
		switch version {
		case "go1.26.0", "go1.26.1", "go1.26.2", "go1.26.3", "go1.26.4", "go1.26.5", "go1.26.6", "go1.26.7", "go1.26.8", "go1.26.9", "go1.26.10", "go1.26.11":
			return true
		default:
		}
	}
	return godebug.Value("tlsdemote256ecc") == "0"
})

// defaultSupportedSignatureAlgorithms returns the signature and hash algorithms that
// the code advertises and supports in a TLS 1.2+ ClientHello and in a TLS 1.2+
// CertificateRequest. The two fields are merged to match with TLS 1.3.
// Note that in TLS 1.2, the ECDSA algorithms are not constrained to P-256, etc.
func defaultSupportedSignatureAlgorithms() []SignatureScheme {
	return []SignatureScheme{
		PSSWithSHA256,
		ECDSAWithP256AndSHA256,
		Ed25519,
		PSSWithSHA384,
		PSSWithSHA512,
		PKCS1WithSHA256,
		PKCS1WithSHA384,
		PKCS1WithSHA512,
		ECDSAWithP384AndSHA384,
		ECDSAWithP521AndSHA512,
		PKCS1WithSHA1,
		ECDSAWithSHA1,
	}
}

func supportedCipherSuites(aesGCMPreferred bool) []uint16 {
	if aesGCMPreferred {
		return slices.Clone(cipherSuitesPreferenceOrder)
	} else {
		return slices.Clone(cipherSuitesPreferenceOrderNoAES)
	}
}

func defaultCipherSuites(aesGCMPreferred bool) []uint16 {
	cipherSuites := supportedCipherSuites(aesGCMPreferred)
	return slices.DeleteFunc(cipherSuites, func(c uint16) bool {
		return disabledCipherSuites[c] ||
			godebug.Value("tlsrsakex") != "1" && rsaKexCiphers[c] ||
			godebug.Value("tls3des") != "1" && tdesCiphers[c]
	})
}

// defaultCipherSuitesTLS13 is also the preference order, since there are no
// disabled by default TLS 1.3 cipher suites. The same AES vs ChaCha20 logic as
// cipherSuitesPreferenceOrder applies.
//
// defaultCipherSuitesTLS13 should be an internal detail,
// but widely used packages access it using linkname.
// Notable members of the hall of shame include:
//   - github.com/quic-go/quic-go
//   - github.com/sagernet/quic-go
//
// Do not remove or change the type signature.
// See go.dev/issue/67401.
//
//go:linkname defaultCipherSuitesTLS13
var defaultCipherSuitesTLS13 = []uint16{
	TLS_AES_128_GCM_SHA256,
	TLS_AES_256_GCM_SHA384,
	TLS_CHACHA20_POLY1305_SHA256,
}

// defaultCipherSuitesTLS13NoAES should be an internal detail,
// but widely used packages access it using linkname.
// Notable members of the hall of shame include:
//   - github.com/quic-go/quic-go
//   - github.com/sagernet/quic-go
//
// Do not remove or change the type signature.
// See go.dev/issue/67401.
//
//go:linkname defaultCipherSuitesTLS13NoAES
var defaultCipherSuitesTLS13NoAES = []uint16{
	TLS_CHACHA20_POLY1305_SHA256,
	TLS_AES_128_GCM_SHA256,
	TLS_AES_256_GCM_SHA384,
}
