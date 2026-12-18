package inbound

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/utils"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type PullWorker struct {
	db *database.DB
}

func NewPullWorker(db *database.DB) *PullWorker {
	return &PullWorker{db: db}
}

// ExecuteJob scans remote server and pulls matching files to local directory
func (w *PullWorker) ExecuteJob(job *models.InboundPullJob) error {
	if job == nil {
		return fmt.Errorf("job is nil")
	}

	if err := os.MkdirAll(job.LocalDir, 0755); err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("Create local dir error: %v", err))
		return err
	}

	switch strings.ToLower(job.Protocol) {
	case "sftp":
		return w.pullViaSFTP(job)
	case "ftp", "ftps":
		return w.pullViaFTP(job)
	default:
		err := fmt.Errorf("unsupported protocol: %s", job.Protocol)
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", err.Error())
		return err
	}
}

func (w *PullWorker) pullViaSFTP(job *models.InboundPullJob) error {
	authMethods, err := utils.BuildSSHAuthMethods(job.RemotePassword, job.RemoteSSHPrivateKey, job.RemoteSSHPassphrase)
	if err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("SSH auth config error: %v", err))
		return err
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
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("SSH dial error: %v", err))
		return err
	}
	defer sshClient.Close()
	remoteIP := hostFromAddr(sshClient.RemoteAddr())

	client, err := sftp.NewClient(sshClient)
	if err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("SFTP client error: %v", err))
		return err
	}
	defer client.Close()

	remoteDir := job.RemoteDir
	if remoteDir == "" {
		remoteDir = "/"
	}

	fileEntries, err := client.ReadDir(remoteDir)
	if err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("Read remote dir error: %v", err))
		return err
	}

	ctrlExt := strings.TrimSpace(job.ControlFileExtension)
	if ctrlExt == "" {
		ctrlExt = ".ctrl"
	}
	if !strings.HasPrefix(ctrlExt, ".") {
		ctrlExt = "." + ctrlExt
	}

	// Map remote files for fast lookup
	remoteFileMap := make(map[string]os.FileInfo)
	for _, entry := range fileEntries {
		if !entry.IsDir() {
			remoteFileMap[entry.Name()] = entry
		}
	}

	pattern := strings.TrimSpace(job.FilePattern)
	if pattern == "" {
		pattern = "*.*"
	}

	var lastErr error
	pulledCount := 0

	for _, entry := range fileEntries {
		if entry.IsDir() {
			continue
		}
		fileName := entry.Name()

		// Skip companion control files from being treated as data files
		if job.RequireControlFile && strings.HasSuffix(strings.ToLower(fileName), strings.ToLower(ctrlExt)) {
			continue
		}

		matched, matchErr := path.Match(pattern, fileName)
		if matchErr != nil || !matched {
			continue
		}

		// Check companion control file on remote (supports SCB BRD v1.5: <base>.txt.gpg + <base>.ctrl)
		var companionCtrlName string
		if job.RequireControlFile {
			for _, cand := range ControlFileCandidates(fileName, ctrlExt) {
				if _, ok := remoteFileMap[cand]; ok {
					companionCtrlName = cand
					break
				}
			}

			if companionCtrlName == "" {
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "INBOUND_FILE",
					JobID:     job.ID,
					Protocol:  "SFTP",
					Username:  job.RemoteUser,
					ClientIP:  remoteIP,
					FileName:  fileName,
					FileSize:  entry.Size(),
					Status:    "WAITING_CONTROL",
					Details:   fmt.Sprintf("Remote file found, waiting for companion %s file before pulling", ctrlExt),
					Timestamp: time.Now(),
				})
				continue
			}
		}

		// Download data file
		remotePath := path.Join(remoteDir, fileName)
		tempDownloadPath := filepath.Join(job.LocalDir, fmt.Sprintf(".tmp_%d_%s", time.Now().UnixNano(), fileName))

		err = func() error {
			rf, err := client.Open(remotePath)
			if err != nil {
				return fmt.Errorf("remote open error: %w", err)
			}
			defer rf.Close()

			lf, err := os.Create(tempDownloadPath)
			if err != nil {
				return fmt.Errorf("local create error: %w", err)
			}
			defer lf.Close()

			_, err = io.Copy(lf, rf)
			return err
		}()

		if err != nil {
			_ = os.Remove(tempDownloadPath)
			_ = w.db.LogAudit(models.AuditLog{
				EventType: "INBOUND_FILE",
				JobID:     job.ID,
				Protocol:  "SFTP",
				Username:  job.RemoteUser,
				ClientIP:  remoteIP,
				FileName:  fileName,
				Status:    "FAILED",
				Details:   fmt.Sprintf("Download failed: %v", err),
				Timestamp: time.Now(),
			})
			lastErr = err
			continue
		}

		// Calculate hash & inspect file content
		hash, size, _ := utils.CalculateFileSHA256(tempDownloadPath)
		finalLocalPath := filepath.Join(job.LocalDir, fileName)
		details := fmt.Sprintf("Pulled from %s:%d/%s", job.RemoteHost, job.RemotePort, remotePath)

		// Check for zero-byte or 'No data found' condition
		isZeroByte := size == 0
		isNoDataFound := false
		if !isZeroByte && size < 256 {
			content, readErr := os.ReadFile(tempDownloadPath)
			if readErr == nil && strings.Contains(string(content), "No data found") {
				isNoDataFound = true
			}
		}

		if isZeroByte {
			details = "Pulled successfully: Zero-byte file received (SCB indicated no transactions for this cycle)"
			_ = utils.MoveFile(tempDownloadPath, finalLocalPath)
		} else if isNoDataFound {
			details = "Pulled successfully: File contains 'No data found' (SCB indicated no cheque updates for this cycle)"
			_ = utils.MoveFile(tempDownloadPath, finalLocalPath)
		} else if job.PGPDecryptEnabled {
			// Decrypt PGP
			decryptedName := fileName
			lower := strings.ToLower(fileName)
			if strings.HasSuffix(lower, ".gpg") {
				decryptedName = fileName[:len(fileName)-4]
			} else if strings.HasSuffix(lower, ".pgp") {
				decryptedName = fileName[:len(fileName)-4]
			}
			decryptedPath := filepath.Join(job.LocalDir, decryptedName)

			if decErr := utils.DecryptFilePGP(tempDownloadPath, decryptedPath, job.PGPPrivateKey, job.PGPPassphrase); decErr != nil {
				_ = os.Remove(tempDownloadPath)
				_ = w.db.LogAudit(models.AuditLog{
					EventType: "INBOUND_FILE",
					JobID:     job.ID,
					Protocol:  "SFTP",
					Username:  job.RemoteUser,
					ClientIP:  remoteIP,
					FileName:  fileName,
					FileSize:  size,
					FileHash:  hash,
					Status:    "FAILED",
					Details:   fmt.Sprintf("PGP decryption error: %v", decErr),
					Timestamp: time.Now(),
				})
				lastErr = decErr
				continue
			}

			_ = os.Remove(tempDownloadPath)
			finalLocalPath = decryptedPath
			if decHash, decSize, err := utils.CalculateFileSHA256(finalLocalPath); err == nil {
				hash = decHash
				size = decSize
			}
			details = fmt.Sprintf("Pulled and decrypted to %s", decryptedName)
		} else {
			_ = utils.MoveFile(tempDownloadPath, finalLocalPath)
		}

		// Download companion control file if present
		if companionCtrlName != "" {
			remoteCtrlPath := path.Join(remoteDir, companionCtrlName)
			localCtrlPath := filepath.Join(job.LocalDir, companionCtrlName)
			if rc, err := client.Open(remoteCtrlPath); err == nil {
				if lc, err := os.Create(localCtrlPath); err == nil {
					_, _ = io.Copy(lc, rc)
					lc.Close()
				}
				rc.Close()
			}
			// Remote post-action on companion control file
			w.handleRemotePostActionSFTP(client, job, remoteCtrlPath, companionCtrlName)
		}

		// Remote post-action on data file
		w.handleRemotePostActionSFTP(client, job, remotePath, fileName)
		pulledCount++

		_ = w.db.LogAudit(models.AuditLog{
			EventType: "INBOUND_FILE",
			JobID:     job.ID,
			Protocol:  "SFTP",
			Username:  job.RemoteUser,
			ClientIP:  remoteIP,
			FileName:  filepath.Base(finalLocalPath),
			FileSize:  size,
			FileHash:  hash,
			Status:    "SUCCESS",
			Details:   details,
			Timestamp: time.Now(),
		})
	}

	if lastErr != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", lastErr.Error())
		return lastErr
	}

	w.db.UpdateInboundPullJobStatus(job.ID, "SUCCESS", fmt.Sprintf("Pulled %d file(s)", pulledCount))
	return nil
}

func (w *PullWorker) pullViaFTP(job *models.InboundPullJob) error {
	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	opts := []ftp.DialOption{ftp.DialWithTimeout(15 * time.Second)}
	if strings.ToLower(job.Protocol) == "ftps" {
		opts = append(opts, ftp.DialWithExplicitTLS(&tls.Config{
			ServerName: job.RemoteHost,
			MinVersion: tls.VersionTLS12,
		}))
	}

	c, err := ftp.Dial(addr, opts...)
	if err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("FTP dial error: %v", err))
		return err
	}
	defer c.Quit()

	if err := c.Login(job.RemoteUser, job.RemotePassword); err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("FTP login error: %v", err))
		return err
	}

	remoteDir := job.RemoteDir
	if remoteDir != "" {
		if err := c.ChangeDir(remoteDir); err != nil {
			w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("FTP change dir error: %v", err))
			return err
		}
	}

	entries, err := c.List("")
	if err != nil {
		w.db.UpdateInboundPullJobStatus(job.ID, "FAILED", fmt.Sprintf("FTP list error: %v", err))
		return err
	}

	pulledCount := 0
	for _, entry := range entries {
		if entry.Type != ftp.EntryTypeFile {
			continue
		}
		// Basic download logic similar to SFTP
		tempPath := filepath.Join(job.LocalDir, fmt.Sprintf(".tmp_%d_%s", time.Now().UnixNano(), entry.Name))
		resp, err := c.Retr(entry.Name)
		if err != nil {
			continue
		}
		lf, err := os.Create(tempPath)
		if err == nil {
			_, _ = io.Copy(lf, resp)
			lf.Close()
		}
		resp.Close()

		finalPath := filepath.Join(job.LocalDir, entry.Name)
		_ = utils.MoveFile(tempPath, finalPath)
		if job.RemotePostAction == "delete" {
			_ = c.Delete(entry.Name)
		}
		pulledCount++
	}

	w.db.UpdateInboundPullJobStatus(job.ID, "SUCCESS", fmt.Sprintf("Pulled %d file(s)", pulledCount))
	return nil
}

func (w *PullWorker) handleRemotePostActionSFTP(client *sftp.Client, job *models.InboundPullJob, remoteFilePath, fileName string) {
	switch strings.ToLower(job.RemotePostAction) {
	case "delete":
		_ = client.Remove(remoteFilePath)
	case "archive":
		if job.RemoteArchiveDir != "" {
			_ = client.MkdirAll(job.RemoteArchiveDir)
			target := path.Join(job.RemoteArchiveDir, fileName)
			_ = client.Rename(remoteFilePath, target)
		}
	}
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

// ControlFileCandidates returns possible companion control file names for a remote data file,
// prioritizing SCB BRD v1.5 Page 9 format (e.g. Demo001_20260110_DCP_1700.txt.gpg -> Demo001_20260110_DCP_1700.ctrl).
func ControlFileCandidates(fileName, ctrlExt string) []string {
	ext := strings.TrimSpace(ctrlExt)
	if ext == "" {
		ext = ".ctrl"
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	seen := make(map[string]struct{})
	var result []string
	add := func(cand string) {
		if cand == "" {
			return
		}
		if _, ok := seen[cand]; !ok {
			seen[cand] = struct{}{}
			result = append(result, cand)
		}
	}

	// 1. BRD v1.5: strip .gpg/.pgp and .txt (Demo001_20260110_DCP_1700.txt.gpg -> Demo001_20260110_DCP_1700.ctrl)
	base := fileName
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".gpg") || strings.HasSuffix(lower, ".pgp") {
		base = base[:len(base)-4]
		lower = strings.ToLower(base)
	}
	if strings.HasSuffix(lower, ".txt") {
		add(base[:len(base)-4] + ext)
	}
	// 2. Single-extension strip (e.g. .txt.ctrl)
	if base != fileName {
		add(base + ext)
	}
	// 3. Direct suffix & legacy patterns
	add(fileName + ext)
	add(fileName + ".gpg" + ext)
	add(fileName + ".pgp" + ext)
	if fileExt := path.Ext(fileName); fileExt != "" {
		add(strings.TrimSuffix(fileName, fileExt) + ext)
	}
	return result
}

// TestPullConnection checks network reachability, authentication, and remote directory access
func TestPullConnection(job *models.InboundPullJob) error {
	if job == nil || job.RemoteHost == "" || job.RemotePort < 1 || job.RemoteUser == "" {
		return fmt.Errorf("host, valid port, and username are required")
	}
	proto := strings.ToLower(job.Protocol)
	if proto == "sftp" {
		if job.RemotePassword == "" && strings.TrimSpace(job.RemoteSSHPrivateKey) == "" {
			return fmt.Errorf("SFTP requires either a password or an SSH private key")
		}
	} else if proto == "ftp" || proto == "ftps" {
		if job.RemotePassword == "" {
			return fmt.Errorf("password is required for %s", job.Protocol)
		}
	}
	addr := net.JoinHostPort(job.RemoteHost, fmt.Sprintf("%d", job.RemotePort))
	switch proto {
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
			return fmt.Errorf("SFTP connection failed: %w", err)
		}
		defer sshClient.Close()
		client, err := sftp.NewClient(sshClient)
		if err != nil {
			return fmt.Errorf("SFTP session failed: %w", err)
		}
		defer client.Close()
		targetDir := job.RemoteDir
		if targetDir == "" {
			targetDir = "/"
		}
		if _, err := client.Stat(targetDir); err != nil {
			return fmt.Errorf("cannot access remote directory %q: %w", targetDir, err)
		}
		return nil
	case "ftp", "ftps":
		opts := []ftp.DialOption{ftp.DialWithTimeout(10 * time.Second)}
		if strings.ToLower(job.Protocol) == "ftps" {
			opts = append(opts, ftp.DialWithExplicitTLS(&tls.Config{
				ServerName: job.RemoteHost,
				MinVersion: tls.VersionTLS12,
			}))
		}
		c, err := ftp.Dial(addr, opts...)
		if err != nil {
			return fmt.Errorf("FTP connection failed: %w", err)
		}
		defer c.Quit()
		if err := c.Login(job.RemoteUser, job.RemotePassword); err != nil {
			return fmt.Errorf("FTP authentication failed: %w", err)
		}
		if job.RemoteDir != "" {
			if err := c.ChangeDir(job.RemoteDir); err != nil {
				return fmt.Errorf("cannot access remote directory %q: %w", job.RemoteDir, err)
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported protocol: %s", job.Protocol)
	}
}
