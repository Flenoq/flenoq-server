package run

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	healthhttp "github.com/Flenoq/flenoq-server/internal/modules/health/transport/http"
	"github.com/Flenoq/flenoq-server/internal/platform/config"
)

func Serve(ctx context.Context, c config.Config, log *slog.Logger, register ...func(*http.ServeMux)) error {
	return ServeWithMiddleware(ctx, c, log, nil, register...)
}

// ServeWithMiddleware wraps the completed mux without changing route registration.
func ServeWithMiddleware(ctx context.Context, c config.Config, log *slog.Logger, wrap func(http.Handler) http.Handler, register ...func(*http.ServeMux)) error {
	mux := http.NewServeMux()
	healthhttp.Register(mux)
	if len(register) == 0 {
		mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "not configured", 503) })
	}
	for _, fn := range register {
		fn(mux)
	}
	var handler http.Handler = mux
	if wrap != nil {
		handler = wrap(handler)
	}
	server := &http.Server{Addr: c.HTTPAddr, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second}
	listener, err := net.Listen("tcp", c.HTTPAddr)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	log.Info("api listening", "address", listener.Addr().String())
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), c.ShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}

// Worker waits for shutdown until durable job processing is implemented.
func Worker(ctx context.Context, log *slog.Logger) error {
	log.Info("worker started; no job handlers registered")
	<-ctx.Done()
	return nil
}
