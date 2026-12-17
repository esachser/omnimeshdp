// SPDX-License-Identifier: GPL-3.0-or-later

package proxy

import (
	"testing"

	omnimeshv1 "github.com/esachser/omnimeshcontrol/api/gen/omnimesh/v1"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// TestRetryConditions_Contract checks that the agent acts on every retry condition
// of the protocol. The control plane repository has the matching test, which checks
// that policies can produce every value.
func TestRetryConditions_Contract(t *testing.T) {
	for value, name := range omnimeshv1.RetryCondition_name {
		if value == 0 {
			continue
		}
		cfg := resolveRetryConfig(model.RetryConfig{}, &omnimeshv1.TrafficPolicyInfo{
			Retry: &omnimeshv1.RetryPolicyInfo{
				MaxRetries:      1,
				RetryConditions: []omnimeshv1.RetryCondition{omnimeshv1.RetryCondition(value)},
			},
		})
		if !cfg.RetryOnConnectFail && !cfg.RetryOn5xx {
			t.Errorf("%s has no effect", name)
		}
	}
}

func TestResolveRetryConfig_Conditions(t *testing.T) {
	const (
		connection = omnimeshv1.RetryCondition_RETRY_CONDITION_CONNECTION_FAILURE
		http5xx    = omnimeshv1.RetryCondition_RETRY_CONDITION_HTTP_5XX
	)
	defaults := model.RetryConfig{RetryOnConnectFail: true}
	tests := []struct {
		name           string
		conditions     []omnimeshv1.RetryCondition
		retryOn        []string
		wantConnection bool
		want5xx        bool
	}{
		{"nothing set keeps the defaults", nil, nil, true, false},
		{"enum: connection", []omnimeshv1.RetryCondition{connection}, nil, true, false},
		{"enum: 5xx", []omnimeshv1.RetryCondition{http5xx}, nil, false, true},
		{"enum wins over names", []omnimeshv1.RetryCondition{http5xx}, []string{"connect-failure"}, false, true},
		{"documented name from an older control plane", nil, []string{"connection-failure"}, true, false},
		{"old agent name", nil, []string{"connect-failure"}, true, false},
		{"all", nil, []string{"all"}, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := resolveRetryConfig(defaults, &omnimeshv1.TrafficPolicyInfo{
				Retry: &omnimeshv1.RetryPolicyInfo{MaxRetries: 1, RetryOn: tt.retryOn, RetryConditions: tt.conditions},
			})
			if cfg.RetryOnConnectFail != tt.wantConnection || cfg.RetryOn5xx != tt.want5xx {
				t.Errorf("connection = %v, 5xx = %v, want %v, %v",
					cfg.RetryOnConnectFail, cfg.RetryOn5xx, tt.wantConnection, tt.want5xx)
			}
		})
	}
}
