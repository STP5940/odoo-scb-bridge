package bridge

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"
)

type Worker struct {
	db            *database.DB
	baseTargetDir string
	ticker        *time.Ticker
	stopChan      chan struct{}
	runningMu     sync.Mutex
	isWatching    bool
	activeJobsMu  sync.Mutex
	activeJobs    map[int64]bool
	readiness     *fileguard.Tracker
}

func NewWorker(db *database.DB, baseTargetDir string) *Worker {
	return &Worker{
		db:            db,
		baseTargetDir: baseTargetDir,
		activeJobs:    make(map[int64]bool),
		readiness:     fileguard.NewTracker(),
	}
}

// SetBaseTargetDir updates the root folder where SFTP users' home folders reside
func (w *Worker) SetBaseTargetDir(dir string) {
	w.baseTargetDir = dir
}

func (w *Worker) getBaseTargetDir() string {
	if w.baseTargetDir != "" {
		return w.baseTargetDir
	}
	cfg, err := w.db.GetInboundConfig()
	if err == nil && cfg.TargetDir != "" {
		return cfg.TargetDir
	}
	return "./inbound"
}

// isFileReady checks if the file can be opened, ensuring it is not currently locked exclusively by another process
func isFileReady(path string) bool {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		rf, rErr := os.Open(path)
		if rErr != nil {
			return false
		}
		_ = rf.Close()
		return true
	}
	_ = f.Close()
	return true
}

// ExecuteBridge executes a single account-to-account relay bridge
func (w *Worker) ExecuteBridge(bridge *models.AccountBridgeJob) error {
	if bridge == nil {
		return fmt.Errorf("bridge job is nil")
	}

	w.activeJobsMu.Lock()
	if w.activeJobs[bridge.ID] {
		w.activeJobsMu.Unlock()
		return nil // Already running, skip concurrent execution
	}
	w.activeJobs[bridge.ID] = true
	w.activeJobsMu.Unlock()

	defer func() {
		w.activeJobsMu.Lock()
		delete(w.activeJobs, bridge.ID)
		w.activeJobsMu.Unlock()
	}()

	sourceUser, err := w.db.GetUserByID(bridge.SourceUserID)
	if err != nil || !sourceUser.Enabled {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", fmt.Sprintf("Source user %d not found or disabled", bridge.SourceUserID))
		return fmt.Errorf("source user not found or disabled")
	}

	targetUser, err := w.db.GetUserByID(bridge.TargetUserID)
	if err != nil || !targetUser.Enabled {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", fmt.Sprintf("Target user %d not found or disabled", bridge.TargetUserID))
		return fmt.Errorf("target user not found or disabled")
	}

	baseDir := w.getBaseTargetDir()
	sourceDir := filepath.Join(baseDir, filepath.FromSlash(sourceUser.RootDir))
	if strings.TrimSpace(bridge.SourceSubfolder) != "" {
		sourceDir = filepath.Join(sourceDir, filepath.FromSlash(strings.TrimSpace(bridge.SourceSubfolder)))
	}
	targetDir := filepath.Join(baseDir, filepath.FromSlash(targetUser.RootDir))
	if strings.TrimSpace(bridge.TargetSubfolder) != "" {
		targetDir = filepath.Join(targetDir, filepath.FromSlash(strings.TrimSpace(bridge.TargetSubfolder)))
	}

	if err := os.MkdirAll(sourceDir, 0750); err != nil {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", fmt.Sprintf("Cannot create source dir: %v", err))
		return err
	}
	if err := os.MkdirAll(targetDir, 0750); err != nil {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", fmt.Sprintf("Cannot create target dir: %v", err))
		return err
	}

	pattern := strings.TrimSpace(bridge.FilePattern)
	if pattern == "" || pattern == "*.*" {
		pattern = "*"
	}
	// If the pattern contains subfolder that was already prepended, trim it to avoid duplicate matching
	if strings.TrimSpace(bridge.SourceSubfolder) != "" {
		subPrefix := strings.Trim(filepath.ToSlash(strings.TrimSpace(bridge.SourceSubfolder)), "/") + "/"
		if strings.HasPrefix(filepath.ToSlash(pattern), subPrefix) {
			pattern = strings.TrimPrefix(filepath.ToSlash(pattern), subPrefix)
		}
	}

	files, err := filepath.Glob(filepath.Join(sourceDir, pattern))
	if err != nil {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", fmt.Sprintf("Glob error: %v", err))
		return err
	}

	if len(files) == 0 {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "SUCCESS", "No files to transfer")
		return nil
	}

	var lastErr error
	transferredCount := 0

	for _, filePath := range files {
		info, err := os.Stat(filePath)
		if err != nil || info.IsDir() {
			continue
		}

		fileName := info.Name()
		if fileguard.IsTemporary(fileName) {
			continue
		}
		// Don't process files inside archive folder if glob matched it
		if strings.EqualFold(fileName, "archive") {
			continue
		}
		// Skip documentation / guide files (e.g. README_...)
		if strings.HasPrefix(strings.ToUpper(fileName), "README") {
			continue
		}
		// If file is still being written/copied by Windows Explorer, skip this cycle
		if !isFileReady(filePath) {
			continue
		}
		stable, stableErr := w.readiness.IsStable(filePath, fileguard.StableFor)
		if stableErr != nil || !stable {
			continue
		}

		hash, size, err := utils.CalculateFileSHA256(filePath)
		if err != nil {
			lastErr = err
			continue
		}

		dispatchName := fileName
		destPath := filepath.Join(targetDir, fileName)

		if bridge.PGPEnabled {
			ext := strings.TrimSpace(bridge.PGPFileExtension)
			if ext == "" {
				ext = ".gpg"
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			dispatchName = fileName + ext
			destPath = filepath.Join(targetDir, dispatchName)

			tempEncryptedFile := filepath.Join(os.TempDir(), fmt.Sprintf("bridge_pgp_%d_%s", time.Now().UnixNano(), dispatchName))

			if err := utils.EncryptFilePGP(filePath, tempEncryptedFile, bridge.PGPRecipientPublicKey, bridge.PGPSignerPrivateKey, bridge.PGPSignerPassphrase); err != nil {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "ACCOUNT_BRIDGE",
					JobID:     bridge.ID,
					Protocol:  "SFTP",
					Username:  sourceUser.Username,
					FileName:  dispatchName,
					FileSize:  size,
					FileHash:  hash,
					Status:    "FAILED",
					Details:   fmt.Sprintf("PGP encryption error transferring to @%s: %v", targetUser.Username, err),
					Timestamp: time.Now(),
				})
				lastErr = err
				continue
			}

			if err := utils.MoveFile(tempEncryptedFile, destPath); err != nil {
				_ = os.Remove(tempEncryptedFile)
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "ACCOUNT_BRIDGE",
					JobID:     bridge.ID,
					Protocol:  "SFTP",
					Username:  sourceUser.Username,
					FileName:  dispatchName,
					Status:    "FAILED",
					Details:   fmt.Sprintf("Failed moving encrypted file to @%s folder: %v", targetUser.Username, err),
					Timestamp: time.Now(),
				})
				lastErr = err
				continue
			}
		} else {
			// Plaintext transfer (Option to NOT encrypt)
			if err := utils.CopyFile(filePath, destPath); err != nil {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "ACCOUNT_BRIDGE",
					JobID:     bridge.ID,
					Protocol:  "SFTP",
					Username:  sourceUser.Username,
					FileName:  fileName,
					Status:    "FAILED",
					Details:   fmt.Sprintf("Copy file to @%s failed: %v", targetUser.Username, err),
					Timestamp: time.Now(),
				})
				lastErr = err
				continue
			}
		}

		// Perform Post-Action on original source file
		w.handlePostAction(bridge, sourceDir, filePath, fileName)
		w.readiness.Forget(filePath)
		transferredCount++

		details := fmt.Sprintf("Transferred from @%s to @%s (Plaintext)", sourceUser.Username, targetUser.Username)
		if bridge.PGPEnabled {
			details = fmt.Sprintf("Transferred from @%s to @%s (PGP Encrypted as %s)", sourceUser.Username, targetUser.Username, dispatchName)
		}

		_ = w.db.LogAudit(models.AuditLog{
			EventType: "ACCOUNT_BRIDGE",
			JobID:     bridge.ID,
			Protocol:  "SFTP",
			Username:  sourceUser.Username,
			FileName:  dispatchName,
			FileSize:  size,
			FileHash:  hash,
			Status:    "SUCCESS",
			Details:   details,
			Timestamp: time.Now(),
		})
	}

	if lastErr != nil {
		w.db.UpdateAccountBridgeStatus(bridge.ID, "FAILED", lastErr.Error())
		return lastErr
	}

	w.db.UpdateAccountBridgeStatus(bridge.ID, "SUCCESS", fmt.Sprintf("Transferred %d file(s)", transferredCount))
	return nil
}

// TriggerBridgesForUsername triggers all active bridges for a given source username
func (w *Worker) TriggerBridgesForUsername(username string) {
	user, err := w.db.GetUserByUsername(username)
	if err != nil || user == nil {
		return
	}
	w.TriggerBridgesForUser(user.ID)
}

// TriggerBridgesForUser triggers all active bridges where source_user_id == sourceUserID
func (w *Worker) TriggerBridgesForUser(sourceUserID int64) {
	bridges, err := w.db.GetAccountBridgesBySourceUser(sourceUserID)
	if err != nil {
		log.Printf("[Bridge] Error loading bridges for user %d: %v", sourceUserID, err)
		return
	}
	for _, b := range bridges {
		bridgeCopy := b
		go func() {
			if err := w.ExecuteBridge(&bridgeCopy); err != nil {
				log.Printf("[Bridge] Bridge %d (%s) failed: %v", bridgeCopy.ID, bridgeCopy.Name, err)
			}
		}()
	}
}

func (w *Worker) handlePostAction(bridge *models.AccountBridgeJob, sourceDir, filePath, fileName string) {
	switch strings.ToLower(bridge.PostAction) {
	case "delete":
		_ = os.Remove(filePath)
	case "archive":
		archiveDir := filepath.Join(sourceDir, "archive")
		_ = os.MkdirAll(archiveDir, 0750)
		target := filepath.Join(archiveDir, fileName)
		_ = utils.MoveFile(filePath, target)
	}
}

// StartWatcher starts background periodic polling for local files in active account bridge folders
func (w *Worker) StartWatcher(interval time.Duration) {
	w.runningMu.Lock()
	defer w.runningMu.Unlock()

	if w.isWatching {
		return
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}

	w.ticker = time.NewTicker(interval)
	w.stopChan = make(chan struct{})
	w.isWatching = true

	go func() {
		log.Printf("[Bridge] Background folder watcher started (interval: %v)", interval)
		// Run initial check immediately
		w.ScanAllActiveBridges()

		for {
			select {
			case <-w.ticker.C:
				w.ScanAllActiveBridges()
			case <-w.stopChan:
				log.Println("[Bridge] Background folder watcher stopped")
				return
			}
		}
	}()
}

// StopWatcher cleanly stops background folder watching
func (w *Worker) StopWatcher() {
	w.runningMu.Lock()
	defer w.runningMu.Unlock()

	if !w.isWatching {
		return
	}
	if w.ticker != nil {
		w.ticker.Stop()
	}
	if w.stopChan != nil {
		close(w.stopChan)
	}
	w.isWatching = false
}

// ScanAllActiveBridges scans and triggers all enabled account bridges
func (w *Worker) ScanAllActiveBridges() {
	bridges, err := w.db.ListAccountBridges()
	if err != nil {
		return
	}
	for _, b := range bridges {
		if !b.Enabled {
			continue
		}
		bridgeCopy := b
		go func() {
			if err := w.ExecuteBridge(&bridgeCopy); err != nil {
				log.Printf("[Bridge] Auto-scan bridge %d (%s) failed: %v", bridgeCopy.ID, bridgeCopy.Name, err)
			}
		}()
	}
}
