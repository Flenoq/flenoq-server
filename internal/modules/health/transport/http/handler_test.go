package healthhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLiveness(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux)
	for _, tc := range []struct {
		method string
		code   int
	}{{"GET", 200}, {"POST", 405}} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(tc.method, "/health/live", nil))
		if w.Code != tc.code {
			t.Fatalf("%s: got %d", tc.method, w.Code)
		}
		if tc.code == 200 && (w.Body.String() != "{\"status\":\"ok\"}\n" || w.Header().Get("Content-Type") != "application/json") {
			t.Fatal("invalid response")
		}
	}
}
