package outbound

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/fileguard"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type Worker struct {
	db        *database.DB
	readiness *fileguard.Tracker
}

func NewWorker(db *database.DB) *Worker {
	return &Worker{db: db, readiness: fileguard.NewTracker()}
}

// ExecuteJob runs a single outbound job scan and push
func (w *Worker) ExecuteJob(job *models.OutboundJob) error {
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
		stable, stableErr := w.readiness.IsStable(filePath, fileguard.StableFor)
		if stableErr != nil || !stable {
			continue
		}

		// If this is a control file, do not treat it as a standalone data file
		if job.RequireControlFile && strings.HasSuffix(strings.ToLower(fileName), strings.ToLower(ctrlExt)) {
			continue
		}

		hash, size, err := utils.CalculateFileSHA256(filePath)
		if err != nil {
			lastErr = err
			continue
		}

		// 2. Control File Pairing Inspection
		var companionCtrlPath, companionCtrlName string
		if job.RequireControlFile {
			candidates := []string{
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
		dispatchName := fileName
		var tempEncryptedFile string

		if job.PGPEnabled {
			ext := strings.TrimSpace(job.PGPFileExtension)
			if ext == "" {
				ext = ".pgp"
			}
			if !strings.HasPrefix(ext, ".") {
				ext = "." + ext
			}
			dispatchName = fileName + ext
			tempEncryptedFile = filepath.Join(os.TempDir(), fmt.Sprintf("odoo_pgp_%d_%s", time.Now().UnixNano(), dispatchName))

			if err := utils.EncryptFilePGP(filePath, tempEncryptedFile, job.PGPRecipientPublicKey, job.PGPSignerPrivateKey, job.PGPSignerPassphrase); err != nil {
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

		// If pair mode is enabled, dispatch the companion control file AFTER the data file succeeds
		remoteCtrlName := ""
		if job.RequireControlFile && companionCtrlPath != "" {
			remoteCtrlName = dispatchName + ctrlExt
			var ctrlErr error
			switch job.Protocol {
			case "sftp":
				_, ctrlErr = w.sendViaSFTP(job, companionCtrlPath, remoteCtrlName)
			case "ftp", "ftps":
				_, ctrlErr = w.sendViaFTP(job, companionCtrlPath, remoteCtrlName)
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

			// Post-action on companion control file
			w.handlePostAction(job, companionCtrlPath, companionCtrlName)
			w.readiness.Forget(companionCtrlPath)
		}

		// Perform Post-Action on original data file
		w.handlePostAction(job, filePath, fileName)
		w.readiness.Forget(filePath)
		dispatchedCount++

		details := fmt.Sprintf("Pushed to %s:%d/%s", job.RemoteHost, job.RemotePort, job.RemoteDir)
		if job.RequireControlFile && remoteCtrlName != "" {
			details = fmt.Sprintf("Dispatched pair (%s + %s) to %s:%d/%s", dispatchName, remoteCtrlName, job.RemoteHost, job.RemotePort, job.RemoteDir)
		} else if job.PGPEnabled {
			details = fmt.Sprintf("Pushed (PGP Encrypted) to %s:%d/%s", job.RemoteHost, job.RemotePort, job.RemoteDir)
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

	// 3. Check for orphan control files
	if job.RequireControlFile {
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

func (w *Worker) sendViaSFTP(job *models.OutboundJob, localPath, fileName string) (string, error) {
	config := &ssh.ClientConfig{
		User: job.RemoteUser,
		Auth: []ssh.AuthMethod{
			ssh.Password(job.RemotePassword),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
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
	if job == nil || job.RemoteHost == "" || job.RemotePort < 1 || job.RemotePort > 65535 || job.RemoteUser == "" || job.RemotePassword == "" {
		return fmt.Errorf("host, valid port, username, and password are required")
	}
	if job.RemoteDir == "" {
		job.RemoteDir = "/"
	}
	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	switch job.Protocol {
	case "sftp":
		config := &ssh.ClientConfig{
			User:            job.RemoteUser,
			Auth:            []ssh.AuthMethod{ssh.Password(job.RemotePassword)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         10 * time.Second,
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
		if job.ArchiveDir != "" {
			_ = os.MkdirAll(job.ArchiveDir, 0755)
			dest := filepath.Join(job.ArchiveDir, fileName)
			_ = utils.MoveFile(localPath, dest)
		}
	}
}
