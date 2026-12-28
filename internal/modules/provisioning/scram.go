package provisioning

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

// PostgreSQL accepts a SCRAM verifier in CREATE/ALTER ROLE, avoiding plaintext
// passwords in SQL statements. The verifier is still sensitive.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iterations = 100000
	salted := pbkdf2.Key([]byte(password), salt, iterations, 32, sha256.New)
	mac := func(label string) []byte {
		h := hmac.New(sha256.New, salted)
		_, _ = h.Write([]byte(label))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, enc(salt), enc(stored[:]), enc(mac("Server Key"))), nil
}
