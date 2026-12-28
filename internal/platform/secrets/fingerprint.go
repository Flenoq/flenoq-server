package secrets

import (
	"crypto/hmac"
	"crypto/sha256"
	"sort"
)

// Fingerprints returns the active keyed digest first, followed by retained keys.
// Retain old keys while records created with them must remain matchable.
func (v *Vault) Fingerprints(scope, value string) [][]byte {
	ids := make([]string, 0, len(v.keys))
	for id := range v.keys {
		if id != v.active {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	ids = append([]string{v.active}, ids...)
	out := make([][]byte, 0, len(ids))
	for _, id := range ids {
		h := hmac.New(sha256.New, v.keys[id])
		h.Write([]byte("flenoq-fingerprint-v1\x00" + scope + "\x00" + value))
		out = append(out, h.Sum(nil))
	}
	return out
}
