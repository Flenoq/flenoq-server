package messaging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"

	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrSMTPSubmission = errors.New("SMTP submission rejected")

// EnqueueSMTP uses the same validation, idempotency, test-mode and durable
// queue as the HTTP API. The caller must first authorize messages:send for
// this exact workspace and must not expose this method as an unauthenticated API.
func (s *Service) EnqueueSMTP(ctx context.Context, db *pgxpool.Pool, key, to, subject, body string, envelope Envelope) error {
	input := sendRequest{To: to, Subject: subject, HTML: body, Envelope: envelope}
	raw, err := json.Marshal(input)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "/messages", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Idempotency-Key", key)
	recorder := httptest.NewRecorder()
	s.send(recorder, req, db, "")
	if recorder.Code != http.StatusAccepted {
		return ErrSMTPSubmission
	}
	return nil
}
