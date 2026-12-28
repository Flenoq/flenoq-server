package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// Issue returns the secret once and a verifier suitable for storage.
func Issue() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	secret := "flq_" + base64.RawURLEncoding.EncodeToString(raw[:])
	return secret, sha256.Sum256([]byte(secret)), nil
}

// Verify requires callers to check the stored key's scope and revocation separately.
func Verify(secret string, hash [32]byte) bool {
	if !strings.HasPrefix(secret, "flq_") || len(secret) != 47 {
		return false
	}
	candidate := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(candidate[:], hash[:]) == 1
}
