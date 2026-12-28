package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

type Vault struct {
	active string
	keys   map[string][]byte
}
type envelope struct {
	Key  string `json:"key"`
	Data string `json:"data"`
}

// New copies key material. Keys must be 32 bytes and supplied outside the database.
func New(active string, keys map[string][]byte) (*Vault, error) {
	copied := make(map[string][]byte, len(keys))
	for id, key := range keys {
		if id == "" || len(key) != 32 {
			return nil, errors.New("invalid encryption key")
		}
		copied[id] = append([]byte(nil), key...)
	}
	if _, ok := copied[active]; !ok {
		return nil, errors.New("active key missing")
	}
	return &Vault{active: active, keys: copied}, nil
}

func (v *Vault) aead(id string) (cipher.AEAD, error) {
	key, ok := v.keys[id]
	if !ok {
		return nil, errors.New("unknown encryption key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal binds ciphertext to a caller-provided resource identifier.
func (v *Vault) Seal(plain []byte, scope string) ([]byte, error) {
	if scope == "" {
		return nil, errors.New("missing secret scope")
	}
	a, err := v.aead(v.active)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	data := a.Seal(nonce, nonce, plain, []byte(scope))
	return json.Marshal(envelope{v.active, base64.RawStdEncoding.EncodeToString(data)})
}

func (v *Vault) Open(blob []byte, scope string) ([]byte, error) {
	if scope == "" {
		return nil, errors.New("missing secret scope")
	}
	var e envelope
	if err := json.Unmarshal(blob, &e); err != nil {
		return nil, errors.New("invalid secret envelope")
	}
	a, err := v.aead(e.Key)
	if err != nil {
		return nil, err
	}
	data, err := base64.RawStdEncoding.DecodeString(e.Data)
	if err != nil || len(data) < a.NonceSize() {
		return nil, errors.New("invalid secret envelope")
	}
	plain, err := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], []byte(scope))
	if err != nil {
		return nil, fmt.Errorf("secret authentication failed")
	}
	return plain, nil
}
