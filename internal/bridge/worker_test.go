package bridge

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"
)

func TestAccountBridgePlaintext(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "bridge_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := database.Init(dbPath)
	if err != nil {
		t.Fatalf("Failed to init db: %v", err)
	}

	// Create 2 users
	u1 := &models.User{Username: "odoo_user", Password: "pwd", RootDir: "odoo_inbound", Enabled: true}
	u2 := &models.User{Username: "ptvn_user", Password: "pwd", RootDir: "ptvn_inbound", Enabled: true}
	if err := db.SaveUser(u1); err != nil {
		t.Fatalf("Failed to save u1: %v", err)
	}
	if err := db.SaveUser(u2); err != nil {
		t.Fatalf("Failed to save u2: %v", err)
	}

	users, _ := db.ListUsers()
	var odooID, ptvnID int64
	for _, u := range users {
		if u.Username == "odoo_user" {
			odooID = u.ID
		}
		if u.Username == "ptvn_user" {
			ptvnID = u.ID
		}
	}

	worker := NewWorker(db, tmpDir)

	// Create test file in odoo's folder
	odooUser, _ := db.GetUserByID(odooID)
	ptvnUser, _ := db.GetUserByID(ptvnID)
	odooFolder := filepath.Join(tmpDir, filepath.FromSlash(odooUser.RootDir))
	if err := os.MkdirAll(odooFolder, 0755); err != nil {
		t.Fatalf("Failed to create odoo folder: %v", err)
	}
	testFilePath := filepath.Join(odooFolder, "invoice_001.txt")
	testData := "INVOICE_DATA_1234567890"
	if err := os.WriteFile(testFilePath, []byte(testData), 0644); err != nil {
		t.Fatalf("Failed to write test file: %v", err)
	}
	markFileStable(t, testFilePath)

	// Configure Bridge Job (Plaintext, delete post-action)
	job := &models.AccountBridgeJob{
		Name:         "Odoo to PTVN Relay",
		SourceUserID: odooID,
		TargetUserID: ptvnID,
		FilePattern:  "*.txt",
		PGPEnabled:   false,
		PostAction:   "delete",
		Enabled:      true,
	}
	if err := db.SaveAccountBridge(job); err != nil {
		t.Fatalf("Failed to save account bridge: %v", err)
	}

	// Execute bridge
	savedBridge, err := db.GetAccountBridge(job.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve bridge: %v", err)
	}
	if err := worker.ExecuteBridge(savedBridge); err != nil {
		t.Fatalf("ExecuteBridge failed: %v", err)
	}

	// Verify target file exists in PTVN's folder
	ptvnFolder := filepath.Join(tmpDir, filepath.FromSlash(ptvnUser.RootDir))
	targetFilePath := filepath.Join(ptvnFolder, "invoice_001.txt")
	gotContent, err := os.ReadFile(targetFilePath)
	if err != nil {
		t.Fatalf("Target file not found in PTVN folder: %v", err)
	}
	if string(gotContent) != testData {
		t.Fatalf("Target content mismatch. Expected %q, got %q", testData, string(gotContent))
	}

	// Verify source file was deleted by PostAction
	if _, err := os.Stat(testFilePath); !os.IsNotExist(err) {
		t.Fatalf("Source file should have been deleted after transfer")
	}
}

func TestAccountBridgePGPEncryption(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "bridge_pgp_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := database.Init(dbPath)
	if err != nil {
		t.Fatalf("Failed to init db: %v", err)
	}

	// Generate PGP key pair for PTVN recipient
	pubKey, privKey, err := utils.GeneratePGPKeyPair("PTVN Partner", "partner@ptvn.com", "")
	if err != nil {
		t.Fatalf("Failed to generate PGP keys: %v", err)
	}

	u1 := &models.User{Username: "odoo_user", Password: "pwd", RootDir: "odoo_inbound", Enabled: true}
	u2 := &models.User{Username: "ptvn_user", Password: "pwd", RootDir: "ptvn_inbound", Enabled: true}
	_ = db.SaveUser(u1)
	_ = db.SaveUser(u2)

	users, _ := db.ListUsers()
	var odooID, ptvnID int64
	for _, u := range users {
		if u.Username == "odoo_user" {
			odooID = u.ID
		}
		if u.Username == "ptvn_user" {
			ptvnID = u.ID
		}
	}

	worker := NewWorker(db, tmpDir)

	odooUser, _ := db.GetUserByID(odooID)
	ptvnUser, _ := db.GetUserByID(ptvnID)
	odooFolder := filepath.Join(tmpDir, filepath.FromSlash(odooUser.RootDir))
	_ = os.MkdirAll(odooFolder, 0755)
	testFilePath := filepath.Join(odooFolder, "order_999.txt")
	testData := "CONFIDENTIAL_PAYMENT_PAYLOAD_999"
	_ = os.WriteFile(testFilePath, []byte(testData), 0644)
	markFileStable(t, testFilePath)

	job := &models.AccountBridgeJob{
		Name:                  "Odoo to PTVN PGP Bridge",
		SourceUserID:          odooID,
		TargetUserID:          ptvnID,
		FilePattern:           "*.txt",
		PGPEnabled:            true,
		PGPRecipientPublicKey: pubKey,
		PGPFileExtension:      ".gpg",
		PostAction:            "archive",
		Enabled:               true,
	}
	_ = db.SaveAccountBridge(job)

	savedBridge, err := db.GetAccountBridge(job.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve saved bridge: %v", err)
	}
	t.Logf("Running bridge ID=%d Name=%s PGPEnabled=%v RecipientPubKeyLen=%d", savedBridge.ID, savedBridge.Name, savedBridge.PGPEnabled, len(savedBridge.PGPRecipientPublicKey))
	if err := worker.ExecuteBridge(savedBridge); err != nil {
		t.Fatalf("ExecuteBridge failed: %v", err)
	}
	latestBridge, _ := db.GetAccountBridge(savedBridge.ID)
	t.Logf("Bridge status=%s error=%s", latestBridge.LastStatus, latestBridge.LastError)

	// Target file should be encrypted as order_999.txt.gpg
	_ = filepath.Walk(tmpDir, func(path string, info os.FileInfo, err error) error {
		if !info.IsDir() {
			t.Logf("Found file in tmpDir: %s", path)
		}
		return nil
	})
	ptvnFolder := filepath.Join(tmpDir, filepath.FromSlash(ptvnUser.RootDir))
	targetFilePath := filepath.Join(ptvnFolder, "order_999.txt.gpg")
	encData, err := os.ReadFile(targetFilePath)
	if err != nil {
		t.Fatalf("Encrypted target file not found: %v", err)
	}
	if len(encData) == 0 {
		t.Fatalf("Encrypted target file is empty")
	}

	// Verify decryption
	decryptedPath := filepath.Join(tmpDir, "decrypted.txt")
	if err := utils.DecryptFilePGP(targetFilePath, decryptedPath, privKey, ""); err != nil {
		t.Fatalf("Failed to decrypt transferred file: %v", err)
	}
	decBytes, _ := os.ReadFile(decryptedPath)
	if string(decBytes) != testData {
		t.Fatalf("Decrypted data mismatch: expected %q, got %q", testData, string(decBytes))
	}

	// Verify source file was moved to archive/
	archivePath := filepath.Join(odooFolder, "archive", "order_999.txt")
	if _, err := os.Stat(archivePath); err != nil {
		t.Fatalf("Source file was not archived properly: %v", err)
	}
}

func TestAccountBridgeSkipsReadmeAndArchive(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "bridge_skip_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "test.db")
	db, err := database.Init(dbPath)
	if err != nil {
		t.Fatalf("Failed to init db: %v", err)
	}

	u1 := &models.User{Username: "odoo_dev", Password: "pwd", RootDir: "users/1", Enabled: true}
	u2 := &models.User{Username: "ptvn_dev", Password: "pwd", RootDir: "users/2", Enabled: true}
	_ = db.SaveUser(u1)
	_ = db.SaveUser(u2)

	users, _ := db.ListUsers()
	var odooID, ptvnID int64
	for _, u := range users {
		if u.Username == "odoo_dev" {
			odooID = u.ID
		} else if u.Username == "ptvn_dev" {
			ptvnID = u.ID
		}
	}

	worker := NewWorker(db, tmpDir)

	odooUser, _ := db.GetUserByID(odooID)
	ptvnUser, _ := db.GetUserByID(ptvnID)
	sourceDir := filepath.Join(tmpDir, filepath.FromSlash(odooUser.RootDir), "to_ptvn")
	targetDir := filepath.Join(tmpDir, filepath.FromSlash(ptvnUser.RootDir))
	_ = os.MkdirAll(sourceDir, 0755)
	_ = os.MkdirAll(targetDir, 0755)

	// Create README guide file and archive folder with old file
	readmePath := filepath.Join(sourceDir, "README_odoo_dev_TO_PTVN.txt")
	_ = os.WriteFile(readmePath, []byte("Guide manual text"), 0644)

	archiveDir := filepath.Join(sourceDir, "archive")
	_ = os.MkdirAll(archiveDir, 0755)
	_ = os.WriteFile(filepath.Join(archiveDir, "old_archived.txt"), []byte("Archived data"), 0644)

	// Create real file to be transferred
	demoPath := filepath.Join(sourceDir, "Demo.txt")
	_ = os.WriteFile(demoPath, []byte("Demo content"), 0644)
	markFileStable(t, demoPath)
	temporaryPath := filepath.Join(sourceDir, "upload.tmp")
	_ = os.WriteFile(temporaryPath, []byte("partial"), 0644)
	pendingPath := filepath.Join(sourceDir, "still_uploading.txt")
	_ = os.WriteFile(pendingPath, []byte("partial"), 0644)

	job := &models.AccountBridgeJob{
		Name:            "Odoo DEV to PTVN DEV",
		SourceUserID:    odooID,
		SourceSubfolder: "to_ptvn",
		TargetUserID:    ptvnID,
		TargetSubfolder: "",
		FilePattern:     "*.*",
		PGPEnabled:      false,
		PostAction:      "archive",
		Enabled:         true,
	}
	_ = db.SaveAccountBridge(job)

	savedBridge, err := db.GetAccountBridge(job.ID)
	if err != nil {
		t.Fatalf("Failed to retrieve bridge: %v", err)
	}
	if err := worker.ExecuteBridge(savedBridge); err != nil {
		t.Fatalf("ExecuteBridge failed: %v", err)
	}
	refreshed, _ := db.GetAccountBridge(job.ID)
	t.Logf("Bridge result: status=%s, error=%s", refreshed.LastStatus, refreshed.LastError)

	// 1. README should NOT be transferred to target, and still present at source
	if _, err := os.Stat(filepath.Join(targetDir, "README_odoo_dev_TO_PTVN.txt")); !os.IsNotExist(err) {
		t.Fatalf("README file should NOT have been transferred to target")
	}
	if _, err := os.Stat(readmePath); err != nil {
		t.Fatalf("README file should still remain intact in source folder: %v", err)
	}

	// 2. Demo.txt SHOULD be transferred to target
	targetDemo := filepath.Join(targetDir, "Demo.txt")
	if _, err := os.Stat(targetDemo); err != nil {
		t.Fatalf("Demo.txt should have been transferred to target: %v", err)
	}

	// 3. Demo.txt should be moved to source archive
	if _, err := os.Stat(filepath.Join(archiveDir, "Demo.txt")); err != nil {
		t.Fatalf("Demo.txt should have been moved to archive folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(targetDir, "upload.tmp")); !os.IsNotExist(err) {
		t.Fatalf("temporary file should not have been transferred")
	}
	if _, err := os.Stat(filepath.Join(targetDir, "still_uploading.txt")); !os.IsNotExist(err) {
		t.Fatalf("recent file should wait until stable before transfer")
	}
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("recent source file should remain in place while waiting: %v", err)
	}
	markFileStable(t, pendingPath)
	if err := worker.ExecuteBridge(savedBridge); err != nil {
		t.Fatalf("ExecuteBridge retry failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(targetDir, "still_uploading.txt")); err != nil {
		t.Fatalf("file should transfer after it becomes stable: %v", err)
	}
}

func markFileStable(t *testing.T, path string) {
	t.Helper()
	old := time.Now().Add(-fileguard.StableFor - time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatalf("mark %s as stable: %v", path, err)
	}
}
