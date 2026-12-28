package messaging

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"time"
)

type SESReputation struct {
	ConfigurationSet         string `json:"configuration_set"`
	SendingEnabled           bool   `json:"sending_enabled"`
	SendingPoolName          string `json:"sending_pool_name"`
	ReputationMetricsEnabled bool   `json:"reputation_metrics_enabled"`
}

// checkSESReputation reads only the configured set. It never creates or
// modifies AWS resources and does not send an email.
func checkSESReputation(ctx context.Context, c SMTPConfig, secret string, client *http.Client) (SESReputation, error) {
	var out SESReputation
	if c.providerType() != "ses" || !c.validProvider() || c.ConfigurationSet == "" || secret == "" {
		return out, ErrProviderInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://email."+c.Region+".amazonaws.com/v2/email/configuration-sets/"+c.ConfigurationSet, nil)
	if err != nil {
		return out, ErrProviderConnection
	}
	sum := sha256.Sum256(nil)
	err = v4.NewSigner().SignHTTP(ctx, aws.Credentials{AccessKeyID: c.Username, SecretAccessKey: secret}, req, hex.EncodeToString(sum[:]), "ses", c.Region, time.Now().UTC())
	if err != nil {
		return out, ErrProviderConnection
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, ErrProviderConnection
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, ErrProviderConnection
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return out, ErrProviderConnection
	}
	var data struct {
		Name              string
		DeliveryOptions   struct{ SendingPoolName string }
		SendingOptions    struct{ SendingEnabled *bool }
		ReputationOptions struct{ ReputationMetricsEnabled *bool }
	}
	if json.Unmarshal(raw, &data) != nil || data.Name != c.ConfigurationSet || data.SendingOptions.SendingEnabled == nil || data.ReputationOptions.ReputationMetricsEnabled == nil {
		return out, ErrProviderConnection
	}
	return SESReputation{data.Name, *data.SendingOptions.SendingEnabled, data.DeliveryOptions.SendingPoolName, *data.ReputationOptions.ReputationMetricsEnabled}, nil
}

func (s *Service) sesReputation(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	id := r.PathValue("provider")
	if !validProviderID(id) {
		http.NotFound(w, r)
		return
	}
	var raw, sealed []byte
	err := db.QueryRow(r.Context(), "SELECT config,secret FROM smtp_providers WHERE id=$1", id).Scan(&raw, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	var c SMTPConfig
	if json.Unmarshal(raw, &c) != nil {
		failed(w)
		return
	}
	secret, err := s.Vault.Open(sealed, "smtp:"+ws)
	if err != nil {
		providerError(w, ErrProviderConnection)
		return
	}
	out, err := checkSESReputation(r.Context(), c, string(secret), nativeHTTP)
	if err != nil {
		providerError(w, err)
		return
	}
	response(w, 200, out)
}
