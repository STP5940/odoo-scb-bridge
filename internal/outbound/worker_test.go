package outbound

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
)

func TestOutboundPairingValidation(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	worker := NewWorker(db)
	tmpDir := t.TempDir()

	job := &models.OutboundJob{
		ID:                   999,
		Name:                 "Test SCB Outbound Pair",
		SourceDir:            tmpDir,
		FilePattern:          "*.*",
		Protocol:             "sftp",
		RemoteHost:           "127.0.0.1",
		RemotePort:           22,
		RemoteUser:           "testuser",
		RemotePassword:       "testpass",
		RemoteDir:            "/upload",
		RequireControlFile:   true,
		ControlFileExtension: ".ctrl",
		StrictOrdering:       true,
		PostAction:           "none",
	}

	// Case 1: Only Data file exists (no companion .ctrl)
	dataFilePath := filepath.Join(tmpDir, "BulkERP_ASCENDCOM_001.txt")
	if err := os.WriteFile(dataFilePath, []byte("DATA ROW 1"), 0644); err != nil {
		t.Fatalf("write data file: %v", err)
	}
	markOutboundFileStable(t, dataFilePath)
	temporaryPath := filepath.Join(tmpDir, "partial.tmp")
	if err := os.WriteFile(temporaryPath, []byte("partial"), 0644); err != nil {
		t.Fatalf("write temporary file: %v", err)
	}

	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob returned unexpected error: %v", err)
	}

	// Verify that the file was NOT dispatched (because .ctrl is missing)
	// It should log WAITING_CONTROL
	logs, err := db.GetRecentLogs(10, "")
	if err != nil {
		t.Fatalf("GetRecentLogs: %v", err)
	}
	foundWaiting := false
	for _, l := range logs {
		if l.Status == "WAITING_CONTROL" && l.FileName == "BulkERP_ASCENDCOM_001.txt" {
			foundWaiting = true
			break
		}
	}
	if !foundWaiting {
		t.Errorf("expected WAITING_CONTROL audit log for unpaired data file")
	}

	// Case 2: Only Orphan Control File exists
	_ = os.Remove(dataFilePath)
	orphanCtrlPath := filepath.Join(tmpDir, "BulkERP_ORPHAN.txt.ctrl")
	if err := os.WriteFile(orphanCtrlPath, []byte(""), 0644); err != nil {
		t.Fatalf("write orphan ctrl file: %v", err)
	}
	markOutboundFileStable(t, orphanCtrlPath)

	if err := worker.ExecuteJob(job); err != nil {
		t.Fatalf("ExecuteJob on orphan ctrl returned error: %v", err)
	}

	logs, _ = db.GetRecentLogs(10, "")
	foundOrphan := false
	for _, l := range logs {
		if l.Status == "ORPHAN_CONTROL" && l.FileName == "BulkERP_ORPHAN.txt.ctrl" {
			foundOrphan = true
			break
		}
	}
	if !foundOrphan {
		t.Errorf("expected ORPHAN_CONTROL audit log for orphan control file")
	}
	for _, l := range logs {
		if l.FileName == "partial.tmp" {
			t.Errorf("temporary file should be excluded from transfer logs")
		}
	}
}

func markOutboundFileStable(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-fileguard.StableFor - time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("mark %s as stable: %v", path, err)
	}
}
