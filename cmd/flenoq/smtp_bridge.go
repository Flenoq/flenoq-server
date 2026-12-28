package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/smtpbridge"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
)

// startSMTPBridge is opt-in. Credentials are workspace API keys, not OAuth tokens.
func startSMTPBridge(ctx context.Context, access *workspaceaccess.Service, messages *messaging.Service, cancel context.CancelFunc) (func() error, error) {
	addr, cert, key := os.Getenv("FLENOQ_SMTP_BRIDGE_ADDR"), os.Getenv("FLENOQ_SMTP_BRIDGE_CERT"), os.Getenv("FLENOQ_SMTP_BRIDGE_KEY")
	if addr == "" && cert == "" && key == "" {
		return func() error { return nil }, nil
	}
	if addr == "" || cert == "" || key == "" {
		return nil, errors.New("incomplete SMTP bridge configuration")
	}
	pair, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		return nil, errors.New("invalid SMTP bridge certificate")
	}
	authorize := func(ctx context.Context, tenant, ws, token string) bool {
		hash := sha256.Sum256([]byte(token))
		var ok bool
		e := access.System.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workspace_api_keys k JOIN workspaces w
   ON w.id=k.workspace_id AND w.tenant_id=k.tenant_id WHERE k.tenant_id=$1 AND k.workspace_id=$2
   AND k.secret_hash=$3 AND k.revoked_at IS NULL AND w.state='active' AND 'messages:send'=ANY(k.permissions))`, tenant, ws, hash[:]).Scan(&ok)
		return e == nil && ok
	}
	deliver := func(ctx context.Context, tenant, ws, token string, msg smtpbridge.Message) error {
		if !authorize(ctx, tenant, ws, token) {
			return errors.New("forbidden")
		}
		db, release, e := access.AcquireVerified(ctx, tenant, ws)
		if e != nil {
			return e
		}
		defer release()
		return messages.EnqueueSMTP(ctx, db, msg.IdempotencyKey, msg.To, msg.Subject, msg.HTML, msg.Envelope)
	}
	server, e := smtpbridge.New(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}, authorize, deliver)
	if e != nil {
		return nil, e
	}
	listener, e := net.Listen("tcp", addr)
	if e != nil {
		return nil, errors.New("cannot listen for SMTP bridge")
	}
	done := make(chan error, 1)
	go func() {
		err := server.Serve(listener)
		done <- err
		if err != nil {
			cancel()
		}
	}()
	return func() error {
		deadline, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if e := server.Shutdown(deadline); e != nil {
			_ = server.Close()
		}
		return <-done
	}, nil
}
