package config

import "testing"

func TestLoad(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		bad  bool
	}{
		{"defaults", nil, false},
		{"worker", map[string]string{"FLENOQ_MODE": "worker"}, false},
		{"invalid mode", map[string]string{"FLENOQ_MODE": "other"}, true},
		{"invalid port", map[string]string{"FLENOQ_HTTP_ADDR": ":70000"}, true},
		{"invalid timeout", map[string]string{"FLENOQ_SHUTDOWN_TIMEOUT": "0s"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(func(k string) string { return tc.env[k] })
			if (err != nil) != tc.bad {
				t.Fatalf("config=%+v err=%v", c, err)
			}
			if err == nil && (c.Mode == "" || c.HTTPAddr == "" || c.ShutdownTimeout <= 0) {
				t.Fatal("missing defaults")
			}
		})
	}
}
