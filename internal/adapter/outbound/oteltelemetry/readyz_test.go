// SPDX-License-Identifier: GPL-3.0-or-later

package oteltelemetry_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/esachser/omnimeshdp/internal/adapter/outbound/oteltelemetry"
	"github.com/esachser/omnimeshdp/internal/domain/model"
)

func TestReadinessEndpoint(t *testing.T) {
	cfg := model.DefaultObservabilityConfig()
	cfg.Metrics.Enabled = true
	cfg.Metrics.Endpoint = "127.0.0.1:0"
	cfg.Metrics.Path = "/metrics"

	var ready atomic.Bool
	check := func() error {
		if !ready.Load() {
			return errors.New("not ready: traffic capture has not started")
		}
		return nil
	}
	prov, err := oteltelemetry.NewProvider(context.Background(), cfg, "node-1", oteltelemetry.WithReadinessCheck(check))
	if err != nil {
		t.Fatalf("NewProvider() error = %v", err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get("http://" + prov.MetricsAddr() + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	if code, body := get("/readyz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "traffic capture") {
		t.Errorf("GET /readyz while not ready = %d %q, want 503 with the reason", code, body)
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("GET /healthz while not ready = %d, want 200: the process is alive", code)
	}
	ready.Store(true)
	if code, _ := get("/readyz"); code != http.StatusOK {
		t.Errorf("GET /readyz when ready = %d, want 200", code)
	}
}
