// SPDX-License-Identifier: MIT
//
// from https://github.com/metacubex/jls-tls

package tls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"io"
)

const (
	jlsHandshakeHeaderLen    = 4
	jlsHelloLegacyVersionLen = 2
	jlsHelloRandomLen        = 32
	jlsHelloRandomOffset     = jlsHandshakeHeaderLen + jlsHelloLegacyVersionLen
	jlsRandomSeedLen         = jlsHelloRandomLen / 2
)

func jlsBuildFakeRandom(username, password string, random16, authData []byte, random io.Reader) ([]byte, error) {
	if len(random16) != jlsRandomSeedLen {
		return nil, errors.New("tls: jls random seed must be 16 bytes")
	}
	nonceHash := sha256.New()
	nonceHash.Write([]byte(username))
	nonceHash.Write(authData)
	nonce := nonceHash.Sum(nil)

	keyHash := sha256.New()
	keyHash.Write([]byte(password))
	keyHash.Write(authData)
	key := keyHash.Sum(nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithNonceSize(block, sha256.Size)
	if err != nil {
		return nil, err
	}
	seed := bytes.Clone(random16)
	for {
		fakeRandom := aead.Seal(nil, nonce, seed, nil)
		if !jlsHasForbiddenRandomSuffix(fakeRandom) {
			return fakeRandom, nil
		}
		if _, err := io.ReadFull(random, seed); err != nil {
			return nil, err
		}
	}
}

func jlsHasForbiddenRandomSuffix(random []byte) bool {
	const suffixLen = len(downgradeCanaryTLS12)
	if len(random) < suffixLen {
		return false
	}
	suffix := random[len(random)-suffixLen:]
	return string(suffix) == downgradeCanaryTLS12 ||
		string(suffix) == downgradeCanaryTLS11 ||
		bytes.Equal(suffix, helloRetryRequestRandom[len(helloRetryRequestRandom)-suffixLen:])
}

func jlsCheckFakeRandom(username, password string, fakeRandom, authData []byte) bool {
	if len(fakeRandom) != jlsHelloRandomLen {
		return false
	}
	nonceHash := sha256.New()
	nonceHash.Write([]byte(username))
	nonceHash.Write(authData)
	nonce := nonceHash.Sum(nil)

	keyHash := sha256.New()
	keyHash.Write([]byte(password))
	keyHash.Write(authData)
	key := keyHash.Sum(nil)

	block, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	aead, err := cipher.NewGCMWithNonceSize(block, sha256.Size)
	if err != nil {
		return false
	}
	plain, err := aead.Open(nil, nonce, fakeRandom, nil)
	return err == nil && len(plain) == jlsRandomSeedLen
}

func (c *Conn) applyJLSClientHello(hello *clientHelloMsg, session *SessionState, binderKey []byte) error {
	if err := c.applyJLSClientHelloRandom(hello); err != nil {
		return err
	}
	if session != nil && binderKey != nil {
		suite := cipherSuiteTLS13ByID(session.cipherSuite)
		if suite == nil {
			return errors.New("tls: jls failed to find tls13 cipher suite for psk binder")
		}
		transcript := suite.hash.New()
		if err := computeAndUpdatePSK(hello, binderKey, transcript, suite.finishedHash); err != nil {
			return err
		}
	}
	return nil
}

func (c *Conn) applyJLSClientHelloRandom(hello *clientHelloMsg) error {
	if c.config.EncryptedClientHelloConfigList != nil {
		return errors.New("tls: jls cannot be used with encrypted client hello")
	}
	if len(hello.random) != jlsHelloRandomLen {
		return errors.New("tls: jls client hello random is invalid")
	}

	authData, err := jlsClientHelloAuthData(hello)
	if err != nil {
		return err
	}
	fakeRandom, err := jlsBuildFakeRandom(c.config.JLSUsername, c.config.JLSPassword, hello.random[:jlsRandomSeedLen], authData, c.config.rand())
	if err != nil {
		return err
	}
	hello.random = fakeRandom
	return nil
}

func jlsClientHelloAuthData(hello *clientHelloMsg) ([]byte, error) {
	clone := hello.clone()
	clone.original = nil
	clone.random = make([]byte, jlsHelloRandomLen)
	for i := range clone.pskBinders {
		clone.pskBinders[i] = make([]byte, len(clone.pskBinders[i]))
	}
	return clone.marshal()
}

func (c *Conn) authenticateJLSServerHello(serverHello *serverHelloMsg) error {
	authData, err := jlsServerHelloAuthData(serverHello)
	if err != nil {
		return err
	}
	if !jlsCheckFakeRandom(c.config.JLSUsername, c.config.JLSPassword, serverHello.random, authData) {
		return nil
	}
	c.jlsAuthSuccess = true
	return nil
}

func jlsServerHelloAuthData(hello *serverHelloMsg) ([]byte, error) {
	var wire []byte
	if hello.original != nil {
		wire = hello.original
	} else {
		var err error
		wire, err = hello.marshal()
		if err != nil {
			return nil, err
		}
	}
	msg := bytes.Clone(wire)
	if len(msg) < jlsHelloRandomOffset+jlsHelloRandomLen {
		return nil, errors.New("tls: jls server hello too short")
	}
	jlsZero(msg[jlsHelloRandomOffset : jlsHelloRandomOffset+jlsHelloRandomLen])
	return msg, nil
}

func jlsZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
