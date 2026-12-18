package outbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/scbhash"
	"odoo-scb-bridge/internal/utils"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type Worker struct {
	db           *database.DB
	readiness    *fileguard.Tracker
	activeJobsMu sync.Mutex
	activeJobs   map[int64]bool
}

func NewWorker(db *database.DB) *Worker {
	return &Worker{
		db:         db,
		readiness:  fileguard.NewTracker(),
		activeJobs: make(map[int64]bool),
	}
}

// ExecuteJob runs a single outbound job scan and push
func (w *Worker) ExecuteJob(job *models.OutboundJob) error {
	if job == nil {
		return fmt.Errorf("outbound job is nil")
	}
	w.activeJobsMu.Lock()
	if w.activeJobs[job.ID] {
		w.activeJobsMu.Unlock()
		return nil // Already running; skip overlapping execution to prevent duplicate dispatch
	}
	w.activeJobs[job.ID] = true
	w.activeJobsMu.Unlock()
	defer func() {
		w.activeJobsMu.Lock()
		delete(w.activeJobs, job.ID)
		w.activeJobsMu.Unlock()
	}()

	// 1. Scan source directory
	files, err := filepath.Glob(filepath.Join(job.SourceDir, job.FilePattern))
	if err != nil {
		w.db.UpdateJobStatus(job.ID, "FAILED", fmt.Sprintf("Glob error: %v", err))
		return err
	}

	if len(files) == 0 {
		w.db.UpdateJobStatus(job.ID, "SUCCESS", "No files to dispatch")
		return nil
	}

	ctrlExt := strings.TrimSpace(job.ControlFileExtension)
	if ctrlExt == "" {
		ctrlExt = ".ctrl"
	}
	if !strings.HasPrefix(ctrlExt, ".") {
		ctrlExt = "." + ctrlExt
	}

	pairedCtrlFiles := make(map[string]bool)
	var lastErr error
	dispatchedCount := 0
	var lastRenameTime time.Time

	for _, filePath := range files {
		info, err := os.Stat(filePath)
		if err != nil || info.IsDir() {
			continue
		}

		fileName := info.Name()
		if fileguard.IsTemporary(fileName) {
			continue
		}

		// Don't process files inside archive/reports folders if glob matched it
		if strings.EqualFold(fileName, "archive") || strings.EqualFold(fileName, "reports") {
			continue
		}
		// Skip documentation / guide files (e.g. README_...)
		if strings.HasPrefix(strings.ToUpper(fileName), "README") {
			continue
		}
		stable, stableErr := w.readiness.IsStable(filePath, fileguard.StableFor)
		if stableErr != nil || !stable {
			continue
		}

		// If this is a control file, do not treat it as a standalone data file
		if (job.RequireControlFile || job.AutoGenerateControlFile) && strings.HasSuffix(strings.ToLower(fileName), strings.ToLower(ctrlExt)) {
			continue
		}

		hash, size, err := utils.CalculateFileSHA256(filePath)
		if err != nil {
			lastErr = err
			continue
		}

		// 2. Control File Pairing Inspection (only when waiting for an externally provided control file)
		var companionCtrlPath, companionCtrlName string
		if job.RequireControlFile && !job.AutoGenerateControlFile {
			candidates := []string{
				ControlFileNameFor(fileName, ctrlExt),
				fileName + ctrlExt,
				fileName + ".gpg" + ctrlExt,
				fileName + ".pgp" + ctrlExt,
			}
			if ext := filepath.Ext(fileName); ext != "" {
				candidates = append(candidates, strings.TrimSuffix(fileName, ext)+ctrlExt)
			}

			for _, cand := range candidates {
				p := filepath.Join(job.SourceDir, cand)
				if cInfo, err := os.Stat(p); err == nil && !cInfo.IsDir() {
					ctrlStable, ctrlErr := w.readiness.IsStable(p, fileguard.StableFor)
					if ctrlErr != nil || !ctrlStable {
						continue
					}
					companionCtrlPath = p
					companionCtrlName = cand
					pairedCtrlFiles[cand] = true
					break
				}
			}

			if companionCtrlPath == "" {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					FileName:  fileName,
					FileSize:  size,
					FileHash:  hash,
					Status:    "WAITING_CONTROL",
					Details:   fmt.Sprintf("Data file found, waiting for companion %s file before dispatching", ctrlExt),
					Timestamp: time.Now(),
				})
				continue
			}
		}

		dispatchPath := filePath
		effectiveName := fileName
		if job.SCBAutoRename {
			ts := time.Now()
			if !lastRenameTime.IsZero() && ts.Format("20060102150405") == lastRenameTime.Format("20060102150405") {
				ts = lastRenameTime.Add(time.Second)
			}
			lastRenameTime = ts
			effectiveName = FormatSCBPaymentFileName(fileName, job.SCBCorpGroup, job.SCBCorpID, ts)
		}
		dispatchName := effectiveName
		var tempHashedFile string
		var tempEncryptedFile string
		var tempGeneratedCtrlFile string
		scbHashValue := ""

		// 2.5 SCB Hash & Format Validation (SCBBCMHash.jar) before PGP encryption
		if job.SCBHashEnabled {
			tempHashedFile = filepath.Join(os.TempDir(), fmt.Sprintf("odoo_scbhash_%d_%s", time.Now().UnixNano(), effectiveName))
			reportDir := strings.TrimSpace(job.SCBHashReportDir)
			if reportDir == "" {
				reportDir = filepath.Join(job.SourceDir, "reports")
			}
			hashRes, hashErr := scbhash.Run(context.Background(), dispatchPath, tempHashedFile, scbhash.Options{
				Mode:       job.SCBHashMode,
				FullReport: job.SCBHashFullReport,
				ReportDir:  reportDir,
			})
			if hashErr != nil {
				_ = os.Remove(tempHashedFile)
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					FileName:  fileName,
					FileSize:  size,
					FileHash:  hash,
					Status:    "FAILED",
					Details:   hashErr.Error(),
					Timestamp: time.Now(),
				})
				lastErr = hashErr
				continue
			}
			dispatchPath = hashRes.OutputPath
			scbHashValue = hashRes.HashValue
			if hashedSum, hashedSize, err := utils.CalculateFileSHA256(dispatchPath); err == nil {
				hash = hashedSum
				size = hashedSize
			}
		}

		if job.PGPEnabled {
			ext := strings.TrimSpace(job.PGPFileExtension)
			if ext == "" {
				ext = ".gpg"
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			dispatchName = effectiveName + ext
			tempEncryptedFile = filepath.Join(os.TempDir(), fmt.Sprintf("odoo_pgp_%d_%s", time.Now().UnixNano(), dispatchName))

			if err := utils.EncryptFilePGPWithOptions(dispatchPath, tempEncryptedFile, job.PGPRecipientPublicKey, job.PGPSignerPrivateKey, job.PGPSignerPassphrase, utils.PGPEncryptOptions{
				FileName: effectiveName,
				Binary:   strings.EqualFold(ext, ".gpg"),
			}); err != nil {
				if tempHashedFile != "" {
					_ = os.Remove(tempHashedFile)
				}
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					FileName:  dispatchName,
					FileSize:  size,
					FileHash:  hash,
					Status:    "FAILED",
					Details:   fmt.Sprintf("PGP encryption error: %v", err),
					Timestamp: time.Now(),
				})
				lastErr = err
				continue
			}

			dispatchPath = tempEncryptedFile
			if encHash, encSize, err := utils.CalculateFileSHA256(dispatchPath); err == nil {
				hash = encHash
				size = encSize
			}
		}

		// Dispatch Data File via configured protocol
		destinationIP := ""
		switch job.Protocol {
		case "sftp":
			destinationIP, err = w.sendViaSFTP(job, dispatchPath, dispatchName)
		case "ftp", "ftps":
			destinationIP, err = w.sendViaFTP(job, dispatchPath, dispatchName)
		default:
			err = fmt.Errorf("unsupported protocol: %s", job.Protocol)
		}

		if tempHashedFile != "" {
			_ = os.Remove(tempHashedFile)
		}
		if tempEncryptedFile != "" {
			_ = os.Remove(tempEncryptedFile)
		}

		if err != nil {
			_ = w.db.LogAudit(models.AuditLog{
				EventType: "OUTBOUND_FILE",
				JobID:     job.ID,
				Protocol:  job.Protocol,
				Username:  job.RemoteUser,
				ClientIP:  destinationIP,
				FileName:  dispatchName,
				FileSize:  size,
				FileHash:  hash,
				Status:    "FAILED",
				Details:   fmt.Sprintf("Data file push error: %v (Companion control file was NOT sent)", err),
				Timestamp: time.Now(),
			})
			lastErr = err
			continue
		}

		// Dispatch control file AFTER the data file upload succeeds (per SCB BRD v1.5 Section 1.2)
		remoteCtrlName := ""
		ctrlSourcePath := ""
		if job.AutoGenerateControlFile {
			remoteCtrlName = ControlFileNameFor(dispatchName, ctrlExt)
			tempGeneratedCtrlFile = filepath.Join(os.TempDir(), fmt.Sprintf("odoo_ctrl_%d_%s", time.Now().UnixNano(), remoteCtrlName))
			// SCB BRD v1.5 Page 6: Control file content specifies the exact Payment File Name (from 1.1)
			if writeErr := os.WriteFile(tempGeneratedCtrlFile, []byte(dispatchName+"\r\n"), 0644); writeErr != nil {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					ClientIP:  destinationIP,
					FileName:  remoteCtrlName,
					Status:    "FAILED",
					Details:   fmt.Sprintf("Control file generation error: %v", writeErr),
					Timestamp: time.Now(),
				})
				lastErr = writeErr
				continue
			}
			ctrlSourcePath = tempGeneratedCtrlFile
		} else if job.RequireControlFile && companionCtrlPath != "" {
			remoteCtrlName = ControlFileNameFor(dispatchName, ctrlExt)
			ctrlSourcePath = companionCtrlPath
		}

		if ctrlSourcePath != "" {
			var ctrlErr error
			switch job.Protocol {
			case "sftp":
				_, ctrlErr = w.sendViaSFTP(job, ctrlSourcePath, remoteCtrlName)
			case "ftp", "ftps":
				_, ctrlErr = w.sendViaFTP(job, ctrlSourcePath, remoteCtrlName)
			}
			if tempGeneratedCtrlFile != "" {
				_ = os.Remove(tempGeneratedCtrlFile)
			}

			if ctrlErr != nil {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					ClientIP:  destinationIP,
					FileName:  remoteCtrlName,
					Status:    "FAILED",
					Details:   fmt.Sprintf("Control file push error: %v", ctrlErr),
					Timestamp: time.Now(),
				})
				lastErr = ctrlErr
				continue
			}

			if companionCtrlPath != "" {
				w.handlePostAction(job, companionCtrlPath, companionCtrlName)
				w.readiness.Forget(companionCtrlPath)
			}
		}

		// Perform Post-Action on original data file
		w.handlePostAction(job, filePath, fileName)
		w.readiness.Forget(filePath)
		dispatchedCount++

		var tags []string
		if job.SCBHashEnabled {
			if scbHashValue != "" {
				tags = append(tags, fmt.Sprintf("SCB Hash %s", scbHashValue[:8]))
			} else {
				tags = append(tags, "SCB Hashed")
			}
		}
		if job.PGPEnabled {
			tags = append(tags, "PGP Encrypted")
		}
		details := fmt.Sprintf("Pushed to %s:%d/%s", job.RemoteHost, job.RemotePort, job.RemoteDir)
		if remoteCtrlName != "" {
			details = fmt.Sprintf("Dispatched pair (%s + %s) to %s:%d/%s", dispatchName, remoteCtrlName, job.RemoteHost, job.RemotePort, job.RemoteDir)
		}
		if len(tags) > 0 {
			details = fmt.Sprintf("%s [%s]", details, strings.Join(tags, ", "))
		}

		_ = w.db.LogAudit(models.AuditLog{
			EventType: "OUTBOUND_FILE",
			JobID:     job.ID,
			Protocol:  job.Protocol,
			Username:  job.RemoteUser,
			ClientIP:  destinationIP,
			FileName:  dispatchName,
			FileSize:  size,
			FileHash:  hash,
			Status:    "SUCCESS",
			Details:   details,
			Timestamp: time.Now(),
		})
	}

	// 3. Check for orphan control files (only when expecting externally supplied control files)
	if job.RequireControlFile && !job.AutoGenerateControlFile {
		for _, filePath := range files {
			name := filepath.Base(filePath)
			if fileguard.IsTemporary(name) {
				continue
			}
			if strings.HasSuffix(strings.ToLower(name), strings.ToLower(ctrlExt)) && !pairedCtrlFiles[name] {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "OUTBOUND_FILE",
					JobID:     job.ID,
					Protocol:  job.Protocol,
					Username:  job.RemoteUser,
					FileName:  name,
					Status:    "ORPHAN_CONTROL",
					Details:   fmt.Sprintf("Orphan control file found without matching data file in %s", job.SourceDir),
					Timestamp: time.Now(),
				})
			}
		}
	}

	if lastErr != nil {
		w.db.UpdateJobStatus(job.ID, "FAILED", lastErr.Error())
		return lastErr
	}

	w.db.UpdateJobStatus(job.ID, "SUCCESS", fmt.Sprintf("Dispatched %d file(s)", dispatchedCount))
	return nil
}

// FormatSCBPaymentFileName formats a filename into the SCB BRD v1.5 Payment File Name:
// BulkERP_[Corp Group]_[SCB Corp ID]014PAY[YYYYMMDD][HHMMSS].txt
// If origFileName already starts with "BulkERP_" or corpGroup/corpID are empty, origFileName is returned unchanged.
func FormatSCBPaymentFileName(origFileName, corpGroup, corpID string, now time.Time) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(origFileName)), "bulkerp_") {
		return origFileName
	}
	cg := strings.TrimSpace(corpGroup)
	cid := strings.TrimSpace(corpID)
	if cg == "" || cid == "" {
		return origFileName
	}
	return fmt.Sprintf("BulkERP_%s_%s014PAY%s.txt", cg, cid, now.Format("20060102150405"))
}

// ControlFileNameFor builds the SCB BRD v1.5 control file name from a payment file name.
// Example: "BulkERP_SampleGroup_Demo001014PAY20260110151534.txt.gpg" -> "BulkERP_SampleGroup_Demo001014PAY20260110151534.ctrl"
func ControlFileNameFor(paymentFileName, ctrlExt string) string {
	ext := strings.TrimSpace(ctrlExt)
	if ext == "" {
		ext = ".ctrl"
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	base := paymentFileName
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".gpg") || strings.HasSuffix(lower, ".pgp") {
		base = base[:len(base)-4]
		lower = strings.ToLower(base)
	}
	if strings.HasSuffix(lower, ".txt") {
		base = base[:len(base)-4]
	}
	return base + ext
}

func (w *Worker) sendViaSFTP(job *models.OutboundJob, localPath, fileName string) (string, error) {
	authMethods, err := utils.BuildSSHAuthMethods(job.RemotePassword, job.RemoteSSHPrivateKey, job.RemoteSSHPassphrase)
	if err != nil {
		return "", err
	}
	config := &ssh.ClientConfig{
		User:            job.RemoteUser,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	sshClient, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return "", fmt.Errorf("ssh dial error: %w", err)
	}
	defer sshClient.Close()
	destinationIP := hostFromAddr(sshClient.RemoteAddr())

	client, err := sftp.NewClient(sshClient)
	if err != nil {
		return destinationIP, fmt.Errorf("sftp client error: %w", err)
	}
	defer client.Close()

	localFile, err := os.Open(localPath)
	if err != nil {
		return destinationIP, err
	}
	defer localFile.Close()

	remotePath := filepath.ToSlash(filepath.Join(job.RemoteDir, fileName))
	remoteFile, err := client.Create(remotePath)
	if err != nil {
		return destinationIP, fmt.Errorf("remote create error: %w", err)
	}
	defer remoteFile.Close()

	_, err = io.Copy(remoteFile, localFile)
	return destinationIP, err
}

func (w *Worker) sendViaFTP(job *models.OutboundJob, localPath, fileName string) (string, error) {
	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	opts := ftpDialOptions(job)
	destinationIP := ""
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	opts = append(opts, ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
		conn, err := dialer.Dial(network, address)
		if err == nil && destinationIP == "" {
			destinationIP = hostFromAddr(conn.RemoteAddr())
		}
		return conn, err
	}))
	c, err := ftp.Dial(addr, opts...)
	if err != nil {
		return destinationIP, fmt.Errorf("ftp dial error: %w", err)
	}
	defer c.Quit()

	err = c.Login(job.RemoteUser, job.RemotePassword)
	if err != nil {
		return destinationIP, fmt.Errorf("ftp login error: %w", err)
	}

	localFile, err := os.Open(localPath)
	if err != nil {
		return destinationIP, err
	}
	defer localFile.Close()

	remotePath := filepath.ToSlash(filepath.Join(job.RemoteDir, fileName))
	return destinationIP, c.Stor(remotePath, localFile)
}

func hostFromAddr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

// TestConnection checks network reachability, authentication, and remote folder access without transferring files.
func TestConnection(job *models.OutboundJob) error {
	if job == nil || job.RemoteHost == "" || job.RemotePort < 1 || job.RemotePort > 65535 || job.RemoteUser == "" {
		return fmt.Errorf("host, valid port, and username are required")
	}
	if job.Protocol == "sftp" {
		if job.RemotePassword == "" && strings.TrimSpace(job.RemoteSSHPrivateKey) == "" {
			return fmt.Errorf("SFTP requires either a password or an SSH private key")
		}
	} else if job.RemotePassword == "" {
		return fmt.Errorf("password is required for %s", job.Protocol)
	}
	if job.RemoteDir == "" {
		job.RemoteDir = "/"
	}
	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	switch job.Protocol {
	case "sftp":
		authMethods, err := utils.BuildSSHAuthMethods(job.RemotePassword, job.RemoteSSHPrivateKey, job.RemoteSSHPassphrase)
		if err != nil {
			return err
		}
		config := &ssh.ClientConfig{
			User:            job.RemoteUser,
			Auth:            authMethods,
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         15 * time.Second,
		}
		sshClient, err := ssh.Dial("tcp", addr, config)
		if err != nil {
			return fmt.Errorf("SFTP connection or authentication failed: %w", err)
		}
		defer sshClient.Close()
		client, err := sftp.NewClient(sshClient)
		if err != nil {
			return fmt.Errorf("SFTP session failed: %w", err)
		}
		defer client.Close()
		targetDir := job.RemoteDir
		if targetDir == "" {
			targetDir = "."
		}
		info, err := client.Stat(targetDir)
		if err != nil {
			if targetDir == "/" || targetDir == "." {
				if _, getwdErr := client.Getwd(); getwdErr == nil {
					return nil
				}
			}
			return fmt.Errorf("cannot access remote folder %q: %w", job.RemoteDir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("remote path %q is not a directory", job.RemoteDir)
		}
		return nil
	case "ftp", "ftps":
		c, err := ftp.Dial(addr, ftpDialOptions(job)...)
		if err != nil {
			return fmt.Errorf("FTP connection failed: %w", err)
		}
		defer c.Quit()
		if err := c.Login(job.RemoteUser, job.RemotePassword); err != nil {
			return fmt.Errorf("FTP authentication failed: %w", err)
		}
		if err := c.ChangeDir(job.RemoteDir); err != nil {
			return fmt.Errorf("cannot access remote folder %q: %w", job.RemoteDir, err)
		}
		if err := c.NoOp(); err != nil {
			return fmt.Errorf("FTP session check failed: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported protocol: %s", job.Protocol)
	}
}

func ftpDialOptions(job *models.OutboundJob) []ftp.DialOption {
	opts := []ftp.DialOption{ftp.DialWithTimeout(10 * time.Second)}
	if job.Protocol == "ftps" {
		opts = append(opts, ftp.DialWithExplicitTLS(&tls.Config{
			ServerName: job.RemoteHost,
			MinVersion: tls.VersionTLS12,
		}))
	}
	return opts
}

func (w *Worker) handlePostAction(job *models.OutboundJob, localPath, fileName string) {
	switch job.PostAction {
	case "delete":
		_ = os.Remove(localPath)
	case "archive":
		archiveDir := strings.TrimSpace(job.ArchiveDir)
		if archiveDir == "" && strings.TrimSpace(job.SourceDir) != "" {
			archiveDir = filepath.Join(job.SourceDir, "archive")
		}
		if archiveDir != "" {
			_ = os.MkdirAll(archiveDir, 0755)
			dest := filepath.Join(archiveDir, fileName)
			_ = utils.MoveFile(localPath, dest)
		}
	}
}
