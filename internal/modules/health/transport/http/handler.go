package healthhttp

import (
	"encoding/json"
	"net/http"
)

// Register exposes process liveness only; it does not assert database readiness.
func Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Status string `json:"status"`
		}{Status: "ok"})
	})
}
