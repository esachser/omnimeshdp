// SPDX-License-Identifier: GPL-3.0-or-later

package inbound

import (
	"context"

	"github.com/esachser/omnimeshdp/internal/domain/model"
)

// ServiceProver proves to the control plane that this node runs a service.
type ServiceProver interface {
	// ProveService returns a token issued to the process that listens on svc's port,
	// with the identity of svc. It fails while that process is not running.
	ProveService(ctx context.Context, svc model.NodeServiceInfo) (string, error)
}
