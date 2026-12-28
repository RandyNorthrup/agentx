package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
)

const (
	TokenPrefixAdmin = "agx_adm_"
	TokenPrefixAgent = "agx_agt_"
	tokenEntropyLen  = 32
	uuidByteLen      = 16
	handleEntropyLen = 12
)

// GenerateToken creates a cryptographically random bearer token and its SHA-256 hex digest.
func GenerateToken(prefix string) (plaintext, hashHex string, err error) {
	buf := make([]byte, tokenEntropyLen)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate token entropy: %w", err)
	}
	plaintext = prefix + base64.RawURLEncoding.EncodeToString(buf)
	ZeroBytes(buf)
	return plaintext, HashToken(plaintext), nil
}

// HashToken returns the lowercase SHA-256 hex digest of a bearer token.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// VerifyTokenHash compares a candidate token against a stored SHA-256 digest in constant time.
func VerifyTokenHash(plaintext, expectedHashHex string) bool {
	if plaintext == "" || !IsValidSHA256Hex(expectedHashHex) {
		return false
	}
	actual := HashToken(plaintext)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(expectedHashHex))) == 1
}

// GenerateUUID returns a random RFC 4122 version 4 UUID.
func GenerateUUID() (string, error) {
	buf := make([]byte, uuidByteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate uuid: %w", err)
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16]), nil
}

// GenerateShortID returns an opaque lowercase hex identifier for clipboard handles.
func GenerateShortID() (string, error) {
	buf := make([]byte, handleEntropyLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate short id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// ZeroBytes overwrites every byte of buf with zero to scrub sensitive material from memory.
func ZeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
	runtime.KeepAlive(buf)
}
