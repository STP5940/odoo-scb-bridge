package inbound

import (
	"testing"

	"odoo-scb-bridge/internal/models"
)

func TestPullConnectionValidation(t *testing.T) {
	// Missing required fields
	err := TestPullConnection(nil)
	if err == nil {
		t.Errorf("expected error for nil job, got nil")
	}

	job := &models.InboundPullJob{}
	err = TestPullConnection(job)
	if err == nil {
		t.Errorf("expected error for empty job, got nil")
	}

	job.RemoteHost = "127.0.0.1"
	job.RemotePort = 22
	job.RemoteUser = "test"
	job.RemotePassword = "secret"
	job.Protocol = "invalid_proto"
	err = TestPullConnection(job)
	if err == nil || err.Error() != "unsupported protocol: invalid_proto" {
		t.Errorf("expected unsupported protocol error, got %v", err)
	}
}
