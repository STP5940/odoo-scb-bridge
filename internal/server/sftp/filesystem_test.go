package sftp

import (
	"os"
	"path/filepath"
	"testing"

	"odoo-scb-bridge/internal/fileguard"
)

func TestTrackedWriterMarksUploadActiveUntilClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incoming.dat")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	fileguard.BeginWrite(path)
	writer := &trackedWriter{WriterAt: file, file: file, path: path}

	if !fileguard.IsWriting(path) {
		t.Fatal("upload should be marked active before closing the writer")
	}
	if _, err := writer.WriteAt([]byte("payload"), 0); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if fileguard.IsWriting(path) {
		t.Fatal("upload should no longer be active after closing the writer")
	}
}
