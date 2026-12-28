package config

import (
	"fmt"
	"net"
	"strconv"
	"time"
)

type Config struct {
	Mode            string
	HTTPAddr        string
	ShutdownTimeout time.Duration
}

func Load(getenv func(string) string) (Config, error) {
	c := Config{Mode: getenv("FLENOQ_MODE"), HTTPAddr: getenv("FLENOQ_HTTP_ADDR"), ShutdownTimeout: 10 * time.Second}
	if c.Mode == "" {
		c.Mode = "api"
	}
	if c.Mode != "api" && c.Mode != "worker" {
		return Config{}, fmt.Errorf("FLENOQ_MODE must be api or worker")
	}
	if c.HTTPAddr == "" {
		c.HTTPAddr = ":8080"
	}
	_, port, err := net.SplitHostPort(c.HTTPAddr)
	if err != nil {
		return Config{}, fmt.Errorf("FLENOQ_HTTP_ADDR must be a host:port address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return Config{}, fmt.Errorf("FLENOQ_HTTP_ADDR must contain a valid port")
	}
	if v := getenv("FLENOQ_SHUTDOWN_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("FLENOQ_SHUTDOWN_TIMEOUT must be a positive duration")
		}
		c.ShutdownTimeout = d
	}
	return c, nil
}
