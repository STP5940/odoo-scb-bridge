package fileguard

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIsTemporary(t *testing.T) {
	for _, name := range []string{"report.csv.tmp", ".tmp_123_report.csv"} {
		if !IsTemporary(name) {
			t.Errorf("IsTemporary(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"report.csv", "attempt.tmp.csv"} {
		if IsTemporary(name) {
			t.Errorf("IsTemporary(%q) = true, want false", name)
		}
	}
}

func TestTrackerWaitsForFreshFileToBecomeStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upload.dat")
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	tracker := NewTracker()

	if stable, err := tracker.IsStable(path, StableFor); err != nil || stable {
		t.Fatalf("first observation = (%v, %v), want (false, nil)", stable, err)
	}

	old := time.Now().Add(-StableFor - time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if stable, err := tracker.IsStable(path, StableFor); err != nil || !stable {
		t.Fatalf("unchanged old file = (%v, %v), want (true, nil)", stable, err)
	}

	if err := os.WriteFile(path, []byte("changed size"), 0600); err != nil {
		t.Fatal(err)
	}
	if stable, err := tracker.IsStable(path, StableFor); err != nil || stable {
		t.Fatalf("changed file = (%v, %v), want (false, nil)", stable, err)
	}
}

func TestTrackerBlocksTemporaryAndActiveUploadFiles(t *testing.T) {
	dir := t.TempDir()
	tracker := NewTracker()
	tmpPath := filepath.Join(dir, "report.csv.tmp")
	if err := os.WriteFile(tmpPath, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if stable, err := tracker.IsStable(tmpPath, StableFor); err != nil || stable {
		t.Fatalf("temporary file = (%v, %v), want (false, nil)", stable, err)
	}

	activePath := filepath.Join(dir, "active.dat")
	if err := os.WriteFile(activePath, []byte("complete"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-StableFor - time.Second)
	if err := os.Chtimes(activePath, old, old); err != nil {
		t.Fatal(err)
	}
	BeginWrite(activePath)
	if stable, err := tracker.IsStable(activePath, StableFor); err != nil || stable {
		t.Fatalf("active upload = (%v, %v), want (false, nil)", stable, err)
	}
	EndWrite(activePath)
	if stable, err := tracker.IsStable(activePath, StableFor); err != nil || !stable {
		t.Fatalf("closed upload = (%v, %v), want (true, nil)", stable, err)
	}
}
