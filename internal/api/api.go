package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"odoo-scb-bridge/internal/appversion"
	"odoo-scb-bridge/internal/bridge"
	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/inbound"
	"odoo-scb-bridge/internal/license"
	"odoo-scb-bridge/internal/mcpserver"
	"odoo-scb-bridge/internal/models"
	"odoo-scb-bridge/internal/outbound"
	"odoo-scb-bridge/internal/scbhash"
	"odoo-scb-bridge/internal/scheduler"
	"odoo-scb-bridge/internal/server/sftp"
	"odoo-scb-bridge/internal/ui"
	"odoo-scb-bridge/internal/utils"
)

type Server struct {
	port         int
	db           *database.DB
	scheduler    *scheduler.Manager
	sftpServer   *sftp.Server
	license      *license.Manager
	bridgeWorker *bridge.Worker
	mcpManager   *mcpserver.Manager
	onActivate   func()
	onDeactivate func()
	srv          *http.Server
	mu           sync.Mutex
	running      bool
}

func NewServer(port int, db *database.DB, sch *scheduler.Manager, sftpSrv *sftp.Server, licenseManager *license.Manager, onActivate, onDeactivate func()) *Server {
	return &Server{
		port:         port,
		db:           db,
		scheduler:    sch,
		sftpServer:   sftpSrv,
		license:      licenseManager,
		bridgeWorker: bridge.NewWorker(db, ""),
		onActivate:   onActivate,
		onDeactivate: onDeactivate,
		running:      licenseManager != nil && licenseManager.Activated(),
	}
}

// SetMCPManager attaches the embedded MCP server lifecycle manager.
func (s *Server) SetMCPManager(mgr *mcpserver.Manager) {
	s.mcpManager = mgr
}

func (s *Server) Start() error {
	mux := http.NewServeMux()

	// CORS wrapper
	cors := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Expose-Headers", "X-Total-Count, X-Page, X-Page-Size, X-Total-Pages")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("/api/status", cors(s.handleStatus))
	mux.HandleFunc("/api/activation/request", cors(s.handleActivationRequest))
	mux.HandleFunc("/api/activation/activate", cors(s.handleActivation))
	mux.HandleFunc("/api/activation/deactivate", cors(s.handleLicenseDeactivation))
	mux.HandleFunc("/api/service/start", cors(s.requireLicense(s.handleServiceStart)))
	mux.HandleFunc("/api/service/stop", cors(s.requireLicense(s.handleServiceStop)))
	mux.HandleFunc("/api/logs", cors(s.requireLicense(s.handleLogs)))
	mux.HandleFunc("/api/security/pin-lockout", cors(s.handlePinLockout))
	mux.HandleFunc("/api/security/sftp", cors(s.requireLicense(s.handleSFTPSecurity)))
	mux.HandleFunc("/api/security/sftp/rules", cors(s.requireLicense(s.handleSFTPIPRules)))
	mux.HandleFunc("/api/security/sftp/blocked", cors(s.requireLicense(s.handleSFTPBlockedIPs)))
	mux.HandleFunc("/api/inbound", cors(s.requireLicense(s.handleInboundConfig)))
	mux.HandleFunc("/api/users", cors(s.requireLicense(s.handleUsers)))
	mux.HandleFunc("/api/users/folders", cors(s.requireLicense(s.handleUserFolders)))
	mux.HandleFunc("/api/outbound/jobs", cors(s.requireLicense(s.handleOutboundJobs)))
	mux.HandleFunc("/api/outbound/jobs/run", cors(s.requireLicense(s.handleOutboundJobRun)))
	mux.HandleFunc("/api/outbound/jobs/", cors(s.requireLicense(s.handleOutboundJobLogs)))
	mux.HandleFunc("/api/outbound/test-connection", cors(s.requireLicense(s.handleOutboundTestConnection)))
	mux.HandleFunc("/api/inbound/pull-jobs", cors(s.requireLicense(s.handleInboundPullJobs)))
	mux.HandleFunc("/api/inbound/pull-jobs/run", cors(s.requireLicense(s.handleInboundPullJobRun)))
	mux.HandleFunc("/api/inbound/pull-jobs/", cors(s.requireLicense(s.handleInboundPullJobLogs)))
	mux.HandleFunc("/api/inbound/pull-test-connection", cors(s.requireLicense(s.handleInboundPullTestConnection)))
	mux.HandleFunc("/api/account-bridges", cors(s.requireLicense(s.handleAccountBridges)))
	mux.HandleFunc("/api/account-bridges/run", cors(s.requireLicense(s.handleAccountBridgeRun)))
	mux.HandleFunc("/api/account-bridges/", cors(s.requireLicense(s.handleAccountBridgeLogs)))
	mux.HandleFunc("/api/pgp/generate", cors(s.requireLicense(s.handlePGPGenerate)))
	mux.HandleFunc("/api/pgp/validate", cors(s.requireLicense(s.handlePGPValidate)))
	mux.HandleFunc("/api/system/seed", cors(s.requireLicense(s.handleSystemSeed)))
	mux.HandleFunc("/api/system/scb-hash/status", cors(s.requireLicense(s.handleSCBHashStatus)))
	mux.HandleFunc("/api/system/scb-hash/test", cors(s.requireLicense(s.handleSCBHashTest)))
	mux.HandleFunc("/api/mcp/settings", cors(s.requireLicense(s.handleMCPSettings)))
	mux.HandleFunc("/api/mcp/tokens", cors(s.requireLicense(s.handleMCPTokens)))
	mux.HandleFunc("/api/mcp/logs", cors(s.requireLicense(s.handleMCPLogs)))
	mux.HandleFunc("/locales.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(ui.LocalesContent))
	})

	// Serve Frontend Web Console directly from the microservice
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(ui.HTMLContent))
	})

	s.srv = &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", s.port),
		Handler: mux,
	}

	return s.srv.ListenAndServe()
}

func (s *Server) Stop() error {
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()

	statusStr := "RUNNING"
	if !running {
		statusStr = "STOPPED"
	}

	sftpRunning := false
	if s.sftpServer != nil {
		sftpRunning = s.sftpServer.IsRunning()
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"status":       statusStr,
		"running":      running,
		"sftp_running": sftpRunning,
		"activated":    s.license != nil && s.license.Activated(),
		"machine_id":   s.machineID(),
		"version":      appversion.Current,
	})
}

func (s *Server) machineID() string {
	if s.license == nil {
		return ""
	}
	return s.license.MachineID()
}

func (s *Server) requireLicense(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.license == nil || !s.license.Activated() {
			jsonResponse(w, http.StatusForbidden, map[string]interface{}{"error": "product activation required", "activated": false})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleActivationRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.license == nil {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "activation unavailable"})
		return
	}
	requestCode, err := s.license.RequestCode(r.URL.Query().Get("computer_name"), r.URL.Query().Get("profile_name"))
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"activated":    s.license.Activated(),
		"machine_id":   s.license.MachineID(),
		"request_code": requestCode,
	})
}

func (s *Server) handleActivation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.license == nil {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "activation unavailable"})
		return
	}
	var request struct {
		Code string `json:"license_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid activation payload"})
		return
	}
	if err := s.license.Activate(request.Code); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if s.onActivate != nil {
		s.onActivate()
	}
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	jsonResponse(w, http.StatusOK, map[string]interface{}{"activated": true})
}

func (s *Server) handleLicenseDeactivation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.license == nil {
		jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"error": "activation unavailable"})
		return
	}
	if err := s.license.Deactivate(); err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if s.db != nil {
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "LICENSE",
			Protocol:  "SYSTEM",
			Username:  "admin",
			Status:    "WARNING",
			Details:   "Product license deactivated locally via Desktop UI",
		})
	}
	if s.onDeactivate != nil {
		s.onDeactivate()
	}
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()
	jsonResponse(w, http.StatusOK, map[string]interface{}{"activated": false})
}

func (s *Server) handleServiceStart(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()

	if s.sftpServer != nil {
		_ = s.sftpServer.Start()
	}
	if s.scheduler != nil {
		s.scheduler.Start()
	}

	_ = s.db.LogAudit(models.AuditLog{
		EventType: "SERVICE",
		Protocol:  "SYSTEM",
		Username:  "admin",
		Status:    "SUCCESS",
		Details:   "Bridge Service started via Desktop UI",
	})

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"status":  "started",
		"running": true,
	})
}

func (s *Server) handleServiceStop(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.running = false
	s.mu.Unlock()

	if s.sftpServer != nil {
		s.sftpServer.Stop()
	}
	if s.scheduler != nil {
		s.scheduler.Stop()
	}

	_ = s.db.LogAudit(models.AuditLog{
		EventType: "SERVICE",
		Protocol:  "SYSTEM",
		Username:  "admin",
		Status:    "WARNING",
		Details:   "Bridge Service stopped via Desktop UI",
	})

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"status":  "stopped",
		"running": false,
	})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	pageSize := 10
	pageSizeStr := query.Get("page_size")
	if pageSizeStr == "" {
		pageSizeStr = query.Get("limit")
	}
	if size, err := strconv.Atoi(pageSizeStr); err == nil && size > 0 {
		pageSize = size
	}
	if pageSize > 100 {
		pageSize = 100
	}
	page := 1
	if requestedPage, err := strconv.Atoi(query.Get("page")); err == nil && requestedPage > 0 {
		page = requestedPage
	}
	eventType := query.Get("event_type")
	username := strings.TrimSpace(query.Get("username"))
	search := strings.TrimSpace(query.Get("search"))
	if search == "" {
		search = strings.TrimSpace(query.Get("q"))
	}
	searchColumn := strings.TrimSpace(query.Get("search_column"))
	total, err := s.db.CountLogsFiltered(eventType, username, search, searchColumn)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * pageSize
	logs, err := s.db.GetRecentLogsFiltered(pageSize, eventType, username, search, searchColumn, offset)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Page", strconv.Itoa(page))
	w.Header().Set("X-Page-Size", strconv.Itoa(pageSize))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	jsonResponse(w, http.StatusOK, logs)
}

// handleOutboundJobLogs serves a dedicated log history for a single outbound job.
func (s *Server) handleOutboundJobLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/outbound/jobs/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || parts[1] != "logs" {
		http.NotFound(w, r)
		return
	}
	jobID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || jobID <= 0 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid outbound job id"})
		return
	}
	pageSize := 10
	if size, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && size > 0 {
		pageSize = size
	}
	if pageSize > 100 {
		pageSize = 100
	}
	page := 1
	if requestedPage, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && requestedPage > 0 {
		page = requestedPage
	}
	total, err := s.db.CountOutboundJobLogs(jobID)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	logs, err := s.db.GetOutboundJobLogs(jobID, pageSize, (page-1)*pageSize)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Page", strconv.Itoa(page))
	w.Header().Set("X-Page-Size", strconv.Itoa(pageSize))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	jsonResponse(w, http.StatusOK, logs)
}

// handleInboundPullJobLogs serves a dedicated log history for a single inbound pull job.
func (s *Server) handleInboundPullJobLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/inbound/pull-jobs/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || parts[1] != "logs" {
		http.NotFound(w, r)
		return
	}
	jobID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || jobID <= 0 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid inbound pull job id"})
		return
	}
	pageSize := 10
	if size, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && size > 0 {
		pageSize = size
	}
	if pageSize > 100 {
		pageSize = 100
	}
	page := 1
	if requestedPage, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && requestedPage > 0 {
		page = requestedPage
	}
	total, err := s.db.CountInboundPullJobLogs(jobID)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	logs, err := s.db.GetInboundPullJobLogs(jobID, pageSize, (page-1)*pageSize)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Page", strconv.Itoa(page))
	w.Header().Set("X-Page-Size", strconv.Itoa(pageSize))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	jsonResponse(w, http.StatusOK, logs)
}

// handleAccountBridgeLogs serves a dedicated log history for a single account bridge.
func (s *Server) handleAccountBridgeLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/account-bridges/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) != 2 || parts[1] != "logs" {
		http.NotFound(w, r)
		return
	}
	bridgeID, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || bridgeID <= 0 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid account bridge id"})
		return
	}
	pageSize := 10
	if size, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && size > 0 {
		pageSize = size
	}
	if pageSize > 100 {
		pageSize = 100
	}
	page := 1
	if requestedPage, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && requestedPage > 0 {
		page = requestedPage
	}
	total, err := s.db.CountAccountBridgeLogs(bridgeID)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	logs, err := s.db.GetAccountBridgeLogs(bridgeID, pageSize, (page-1)*pageSize)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Page", strconv.Itoa(page))
	w.Header().Set("X-Page-Size", strconv.Itoa(pageSize))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	jsonResponse(w, http.StatusOK, logs)
}

func (s *Server) handleSFTPSecurity(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		settings, rules, err := s.db.GetSFTPAccessControl()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		blocked, err := s.db.ListSFTPBlockedIPs()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{"settings": settings, "rules": rules, "blocked_ips": blocked})
	case http.MethodPut, http.MethodPost:
		var request struct {
			IPMode            string `json:"ip_mode"`
			LockoutMinutes    *int   `json:"lockout_minutes"`
			MaxFailedAttempts *int   `json:"max_failed_attempts"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid settings"})
			return
		}
		if request.IPMode != "allow_all" && request.IPMode != "allow_list" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "ip_mode must be allow_all or allow_list"})
			return
		}
		lockoutMinutes := 60
		if request.LockoutMinutes != nil {
			if *request.LockoutMinutes <= 0 {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "lockout_minutes must be positive"})
				return
			}
			lockoutMinutes = *request.LockoutMinutes
		}
		maxFailedAttempts := 5
		if request.MaxFailedAttempts != nil {
			if *request.MaxFailedAttempts < 0 {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "max_failed_attempts cannot be negative"})
				return
			}
			maxFailedAttempts = *request.MaxFailedAttempts
		}
		if err := s.db.SetSFTPSecuritySettings(request.IPMode, lockoutMinutes, maxFailedAttempts); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "SFTP_SECURITY", Protocol: "SFTP", Username: "admin", Status: "SUCCESS",
			Details: fmt.Sprintf("SFTP security settings updated: mode=%s, lockout=%d min, max_attempts=%d", request.IPMode, lockoutMinutes, maxFailedAttempts),
		})
		jsonResponse(w, http.StatusOK, map[string]string{"status": "updated"})
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSFTPIPRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var request struct {
			CIDR   string `json:"cidr"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid IP rule"})
			return
		}
		request.CIDR = strings.TrimSpace(request.CIDR)
		request.Action = strings.ToLower(strings.TrimSpace(request.Action))
		if request.Action != "allow" && request.Action != "block" {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "action must be allow or block"})
			return
		}
		if ip := net.ParseIP(request.CIDR); ip != nil {
			request.CIDR = ip.String()
		} else if _, network, err := net.ParseCIDR(request.CIDR); err == nil {
			request.CIDR = network.String()
		} else {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "enter a valid IP address or CIDR range"})
			return
		}
		if err := s.db.AddSFTPIPRule(request.CIDR, request.Action, nil); err != nil {
			jsonResponse(w, http.StatusConflict, map[string]string{"error": "this IP rule already exists"})
			return
		}
		status := "SUCCESS"
		details := fmt.Sprintf("Permanent SFTP IP %s rule added for %s", request.Action, request.CIDR)
		if request.Action == "block" {
			status = "BLOCKED"
		}
		_ = s.db.LogAudit(models.AuditLog{EventType: "SFTP_SECURITY", Protocol: "SFTP", Username: "admin", ClientIP: request.CIDR, Status: status, Details: details})
		jsonResponse(w, http.StatusCreated, map[string]string{"status": "created"})
	case http.MethodDelete:
		id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		if err != nil || id <= 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "valid rule id is required"})
			return
		}
		if err := s.db.DeleteSFTPIPRule(id); err != nil {
			jsonResponse(w, http.StatusNotFound, map[string]string{"error": "IP rule not found"})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{EventType: "SFTP_SECURITY", Protocol: "SFTP", Username: "admin", Status: "SUCCESS", Details: fmt.Sprintf("SFTP IP rule %d removed", id)})
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSFTPBlockedIPs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		blocked, err := s.db.ListSFTPBlockedIPs()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, blocked)
	case http.MethodDelete:
		ip := net.ParseIP(strings.TrimSpace(r.URL.Query().Get("ip")))
		if ip == nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "valid IP address is required"})
			return
		}
		canonicalIP := ip.String()
		if err := s.db.UnblockSFTPIP(canonicalIP); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{EventType: "SFTP_SECURITY", Protocol: "SFTP", Username: "admin", ClientIP: canonicalIP, Status: "UNBLOCKED", Details: "Temporary SFTP IP block cleared"})
		jsonResponse(w, http.StatusOK, map[string]string{"status": "unblocked"})
	default:
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handlePinLockout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var event struct {
		Timestamp     time.Time `json:"timestamp"`
		Attempts      int       `json:"attempts"`
		LockoutSecond int       `json:"lockout_seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&event); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid security event"})
		return
	}
	if event.Attempts < 1 || event.Attempts > 100 || event.LockoutSecond < 1 || event.LockoutSecond > 3600 {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid security event"})
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}
	details := fmt.Sprintf("Application PIN locked after %d failed attempts for %d seconds", event.Attempts, event.LockoutSecond)
	if err := s.db.LogAudit(models.AuditLog{
		EventType: "PIN_LOCKOUT",
		Protocol:  "APP",
		Username:  "application",
		ClientIP:  "127.0.0.1",
		Status:    "LOCKED",
		Details:   details,
		Timestamp: event.Timestamp,
	}); err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "could not store security event"})
		return
	}
	jsonResponse(w, http.StatusCreated, map[string]string{"status": "recorded"})
}

func (s *Server) handleInboundConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		cfg, err := s.db.GetInboundConfig()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, cfg)
		return
	}

	if r.Method == http.MethodPut || r.Method == http.MethodPost {
		var cfg models.InboundConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.UpdateInboundConfig(&cfg); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "updated"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		users, err := s.db.ListUsers()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, users)
		return
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		var u models.User
		if err := json.NewDecoder(r.Body).Decode(&u); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.SaveUser(&u); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "saved"})
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
			return
		}
		if err := s.db.DeleteUser(id); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

type FolderNode struct {
	Name        string        `json:"name"`
	Path        string        `json:"path"`
	HasChildren bool          `json:"has_children"`
	Children    []*FolderNode `json:"children"`
}

type FolderDetailItem struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	FileType   string `json:"file_type"`
	ModifiedAt string `json:"modified_at"`
}

func cleanUserSubpath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "." || raw == "/" {
		return "/"
	}
	cleaned := filepath.ToSlash(filepath.Clean("/" + raw))
	parts := strings.Split(cleaned, "/")
	var safeParts []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == ".." {
			continue
		}
		safeParts = append(safeParts, p)
	}
	if len(safeParts) == 0 {
		return "/"
	}
	return "/" + strings.Join(safeParts, "/")
}

func buildFolderTreeNode(diskPath, relPath, name string, depth int) *FolderNode {
	node := &FolderNode{
		Name:     name,
		Path:     relPath,
		Children: []*FolderNode{},
	}
	if depth > 4 {
		return node
	}
	entries, err := os.ReadDir(diskPath)
	if err != nil {
		return node
	}
	for _, entry := range entries {
		if entry.IsDir() {
			n := entry.Name()
			if strings.HasPrefix(n, ".") {
				continue
			}
			childRel := relPath
			if childRel == "/" {
				childRel = "/" + n
			} else {
				childRel = childRel + "/" + n
			}
			childNode := buildFolderTreeNode(filepath.Join(diskPath, n), childRel, n, depth+1)
			node.Children = append(node.Children, childNode)
		}
	}
	node.HasChildren = len(node.Children) > 0
	return node
}

func (s *Server) handleUserFolders(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		idStr := r.URL.Query().Get("id")
		if idStr == "" {
			idStr = r.URL.Query().Get("user_id")
		}
		userID, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || userID <= 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
			return
		}

		user, err := s.db.GetUserByID(userID)
		if err != nil || user == nil {
			jsonResponse(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}

		inboundCfg, err := s.db.GetInboundConfig()
		targetDir := "data/inbound"
		if err == nil && inboundCfg != nil && strings.TrimSpace(inboundCfg.TargetDir) != "" {
			targetDir = strings.TrimSpace(inboundCfg.TargetDir)
		}

		userPath := filepath.Join(targetDir, user.RootDir)
		_ = os.MkdirAll(userPath, 0755)

		subpath := cleanUserSubpath(r.URL.Query().Get("subpath"))
		currentDiskPath := userPath
		if subpath != "/" {
			currentDiskPath = filepath.Join(userPath, filepath.FromSlash(strings.TrimPrefix(subpath, "/")))
			_ = os.MkdirAll(currentDiskPath, 0755)
		}

		// Read top-level folders for backward compatibility
		topEntries, _ := os.ReadDir(userPath)
		var folders []string
		for _, entry := range topEntries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
				folders = append(folders, entry.Name())
			}
		}
		sort.Strings(folders)

		// Read items in current subpath
		currentEntries, err := os.ReadDir(currentDiskPath)
		var items []FolderDetailItem
		if err == nil {
			for _, entry := range currentEntries {
				if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
					itemRel := subpath
					if itemRel == "/" {
						itemRel = "/" + entry.Name()
					} else {
						itemRel = itemRel + "/" + entry.Name()
					}
					info, _ := entry.Info()
					modTime := ""
					if info != nil {
						modTime = info.ModTime().Format("2006-01-02 15:04:05")
					}
					items = append(items, FolderDetailItem{
						Name:       entry.Name(),
						Path:       itemRel,
						FileType:   "File folder",
						ModifiedAt: modTime,
					})
				}
			}
		}

		tree := buildFolderTreeNode(userPath, "/", "/", 0)
		absPath, _ := filepath.Abs(userPath)

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"user_id":         user.ID,
			"username":        user.Username,
			"root_dir":        user.RootDir,
			"base_path":       absPath,
			"current_subpath": subpath,
			"folders":         folders,
			"tree":            tree,
			"items":           items,
		})
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			UserID        int64  `json:"user_id"`
			ParentSubpath string `json:"parent_subpath"`
			FolderName    string `json:"folder_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID <= 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		folderName := strings.TrimSpace(req.FolderName)
		if folderName == "" || strings.Contains(folderName, "..") || strings.ContainsAny(folderName, `/\:*?"<>|`) {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid folder name"})
			return
		}

		user, err := s.db.GetUserByID(req.UserID)
		if err != nil || user == nil {
			jsonResponse(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}

		inboundCfg, err := s.db.GetInboundConfig()
		targetDir := "data/inbound"
		if err == nil && inboundCfg != nil && strings.TrimSpace(inboundCfg.TargetDir) != "" {
			targetDir = strings.TrimSpace(inboundCfg.TargetDir)
		}

		userPath := filepath.Join(targetDir, user.RootDir)
		parentSubpath := cleanUserSubpath(req.ParentSubpath)
		parentDiskPath := userPath
		if parentSubpath != "/" {
			parentDiskPath = filepath.Join(userPath, filepath.FromSlash(strings.TrimPrefix(parentSubpath, "/")))
		}

		newPath := filepath.Join(parentDiskPath, folderName)
		if err := os.MkdirAll(newPath, 0755); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": "failed to create folder: " + err.Error()})
			return
		}

		topEntries, _ := os.ReadDir(userPath)
		var folders []string
		for _, entry := range topEntries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
				folders = append(folders, entry.Name())
			}
		}
		sort.Strings(folders)

		// Read items in parentSubpath
		currentEntries, _ := os.ReadDir(parentDiskPath)
		var items []FolderDetailItem
		for _, entry := range currentEntries {
			if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
				itemRel := parentSubpath
				if itemRel == "/" {
					itemRel = "/" + entry.Name()
				} else {
					itemRel = itemRel + "/" + entry.Name()
				}
				info, _ := entry.Info()
				modTime := ""
				if info != nil {
					modTime = info.ModTime().Format("2006-01-02 15:04:05")
				}
				items = append(items, FolderDetailItem{
					Name:       entry.Name(),
					Path:       itemRel,
					FileType:   "File folder",
					ModifiedAt: modTime,
				})
			}
		}

		tree := buildFolderTreeNode(userPath, "/", "/", 0)
		absPath, _ := filepath.Abs(userPath)

		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"user_id":         user.ID,
			"username":        user.Username,
			"created_folder":  folderName,
			"parent_subpath":  parentSubpath,
			"base_path":       absPath,
			"folders":         folders,
			"tree":            tree,
			"items":           items,
		})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleOutboundJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jobs, err := s.db.ListOutboundJobs()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, jobs)
		return
	}

	if r.Method == http.MethodPost {
		var job models.OutboundJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.SaveOutboundJob(&job); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		// Refresh active cron jobs
		s.scheduler.ReloadJobs()
		jsonResponse(w, http.StatusOK, map[string]string{"status": "saved"})
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid job id"})
			return
		}
		if err := s.db.DeleteOutboundJob(id); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.scheduler.ReloadJobs()
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleOutboundTestConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var job models.OutboundJob
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&job); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid connection settings"})
		return
	}
	if err := outbound.TestConnection(&job); err != nil {
		jsonResponse(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (s *Server) handleOutboundJobRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	jobs, err := s.db.ListOutboundJobs()
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var targetJob *models.OutboundJob
	for _, j := range jobs {
		if j.ID == req.ID {
			targetJob = &j
			break
		}
	}
	if targetJob == nil {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	go func() {
		if err := s.scheduler.OutboundWorker().ExecuteJob(targetJob); err != nil {
			log.Printf("[API] Manual run for Outbound Job %d failed: %v", targetJob.ID, err)
		}
	}()
	jsonResponse(w, http.StatusOK, map[string]string{"status": "triggered"})
}

func (s *Server) handleInboundPullJobs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		jobs, err := s.db.ListInboundPullJobs()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, jobs)
		return
	}

	if r.Method == http.MethodPost {
		var job models.InboundPullJob
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.SaveInboundPullJob(&job); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.scheduler.ReloadJobs()
		jsonResponse(w, http.StatusOK, map[string]string{"status": "saved"})
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid job id"})
			return
		}
		if err := s.db.DeleteInboundPullJob(id); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.scheduler.ReloadJobs()
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleInboundPullJobRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	job, err := s.db.GetInboundPullJob(req.ID)
	if err != nil {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "job not found"})
		return
	}
	go func() {
		if err := s.scheduler.PullWorker().ExecuteJob(job); err != nil {
			log.Printf("[API] Manual run for Pull Job %d failed: %v", job.ID, err)
		}
	}()
	jsonResponse(w, http.StatusOK, map[string]string{"status": "triggered"})
}

func (s *Server) handleInboundPullTestConnection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var job models.InboundPullJob
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&job); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid connection settings"})
		return
	}
	if err := inbound.TestPullConnection(&job); err != nil {
		jsonResponse(w, http.StatusBadGateway, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (s *Server) handlePGPGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name    string `json:"name"`
		Email   string `json:"email"`
		Comment string `json:"comment"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Odoo SCB Bridge"
	}
	pubKey, privKey, err := utils.GeneratePGPKeyPair(name, strings.TrimSpace(req.Email), strings.TrimSpace(req.Comment))
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	jsonResponse(w, http.StatusOK, map[string]string{
		"public_key":  pubKey,
		"private_key": privKey,
	})
}

func (s *Server) handlePGPValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		KeyType    string `json:"key_type"` // "public" or "private"
		KeyData    string `json:"key_data"`
		Key        string `json:"key"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	keyData := strings.TrimSpace(req.KeyData)
	if keyData == "" {
		keyData = strings.TrimSpace(req.Key)
	}
	if req.KeyType == "private" {
		if err := utils.ValidatePGPPrivateKey(keyData, req.Passphrase); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	} else {
		if err := utils.ValidatePGPPublicKey(keyData); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	jsonResponse(w, http.StatusOK, map[string]interface{}{"valid": true})
}

func (s *Server) handleAccountBridges(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		bridges, err := s.db.ListAccountBridges()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if bridges == nil {
			bridges = []models.AccountBridgeJob{}
		}
		jsonResponse(w, http.StatusOK, bridges)
		return
	}

	if r.Method == http.MethodPost {
		var bridge models.AccountBridgeJob
		if err := json.NewDecoder(r.Body).Decode(&bridge); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.SaveAccountBridge(&bridge); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "saved"})
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid bridge id"})
			return
		}
		if err := s.db.DeleteAccountBridge(id); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleAccountBridgeRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID int64 `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	bridge, err := s.db.GetAccountBridge(req.ID)
	if err != nil {
		jsonResponse(w, http.StatusNotFound, map[string]string{"error": "bridge not found"})
		return
	}
	go func() {
		if err := s.bridgeWorker.ExecuteBridge(bridge); err != nil {
			log.Printf("[API] Manual run for Account Bridge %d failed: %v", bridge.ID, err)
		}
	}()
	jsonResponse(w, http.StatusOK, map[string]string{"status": "triggered"})
}

func (s *Server) handleSystemSeed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	summary, err := s.db.SeedInitialData()
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{
			"error": err.Error(),
		})
		return
	}

	jsonResponse(w, http.StatusOK, summary)
}

func (s *Server) handleSCBHashStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	status := scbhash.CheckEnvironment("", "")
	jsonResponse(w, http.StatusOK, status)
}

func (s *Server) handleSCBHashTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	env := scbhash.CheckEnvironment("", "")
	if !env.Ready {
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"ok":    false,
			"error": "SCBBCMHash environment not ready: " + env.Error,
			"env":   env,
		})
		return
	}

	var fileBytes []byte
	fileName := "self_test.txt"
	mode := scbhash.ModeSHA1Only

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10 MB max
		if err := r.ParseMultipartForm(10 << 20); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "ไม่สามารถอ่านไฟล์ที่อัปโหลดได้: " + err.Error()})
			return
		}
		if m := strings.TrimSpace(r.FormValue("mode")); m != "" {
			mode = scbhash.NormalizeMode(m)
		} else {
			mode = scbhash.ModePayment
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "กรุณาเลือกไฟล์ .txt สำหรับทดสอบ"})
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 10<<20))
		if err != nil || len(data) == 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]interface{}{"ok": false, "error": "ไฟล์ว่างเปล่าหรือไม่สามารถอ่านได้"})
			return
		}
		fileBytes = data
		if hdr != nil && strings.TrimSpace(hdr.Filename) != "" {
			fileName = filepath.Base(hdr.Filename)
		}
	} else {
		// Quick self-test without uploading a file: verify Java + SCBBCMHash.jar executes end-to-end in sha1only mode
		fileBytes = []byte("001TESTCORP    SCBSELFTEST                     20261218120000BCMSELFTEST\r\n")
		fileName = "scb_hash_self_test.txt"
		mode = scbhash.ModeSHA1Only
	}

	tmpDir, err := os.MkdirTemp("", "scbhash-test-*")
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	defer os.RemoveAll(tmpDir)

	safeName := strings.ReplaceAll(fileName, " ", "_")
	inPath := filepath.Join(tmpDir, safeName)
	outPath := filepath.Join(tmpDir, "hashed_"+safeName)
	if err := os.WriteFile(inPath, fileBytes, 0600); err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	start := time.Now()
	res, err := scbhash.Run(r.Context(), inPath, outPath, scbhash.Options{
		Mode:    mode,
		Timeout: 60 * time.Second,
	})
	elapsedMs := time.Since(start).Milliseconds()

	if err != nil {
		var valErr *scbhash.ValidationError
		if errors.As(err, &valErr) {
			jsonResponse(w, http.StatusOK, map[string]interface{}{
				"ok":                false,
				"validation_failed": true,
				"mode":              mode,
				"file_name":         fileName,
				"duration_ms":       elapsedMs,
				"java_source":       env.JavaSource,
				"error":             valErr.Details,
			})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"ok":          false,
			"mode":        mode,
			"file_name":   fileName,
			"duration_ms": elapsedMs,
			"java_source": env.JavaSource,
			"error":       err.Error(),
		})
		return
	}

	jsonResponse(w, http.StatusOK, map[string]interface{}{
		"ok":          true,
		"mode":        mode,
		"file_name":   fileName,
		"hash_value":  res.HashValue,
		"duration_ms": elapsedMs,
		"java_source": env.JavaSource,
	})
}

func (s *Server) handleMCPSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := s.db.GetMCPSettings()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		running := false
		lastErr := ""
		if s.mcpManager != nil {
			running, lastErr = s.mcpManager.Status()
		}
		tsIPs := mcpserver.DetectTailscaleIPs()
		if tsIPs == nil {
			tsIPs = []string{}
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"enabled":       settings.Enabled,
			"listen_addr":   settings.ListenAddr,
			"allowed_cidrs": settings.AllowedCIDRs,
			"allow_actions": settings.AllowActions,
			"running":       running,
			"last_error":    lastErr,
			"tailscale_ips": tsIPs,
		})
		return
	}

	if r.Method == http.MethodPost {
		var req models.MCPSettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		// Validate config fail-closed before saving
		if req.Enabled {
			if _, err := mcpserver.New(mcpserver.Config{
				ListenAddr:    req.ListenAddr,
				BridgeAPIBase: fmt.Sprintf("http://127.0.0.1:%d", s.port),
				TokenVerifier: s.db.VerifyMCPToken,
				AllowedCIDRs:  strings.Split(req.AllowedCIDRs, ","),
				AllowActions:  req.AllowActions,
			}); err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
		}
		if err := s.db.SaveMCPSettings(&req); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if s.mcpManager != nil {
			if err := s.mcpManager.Restart(); err != nil {
				jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "saved, but failed to start MCP server: " + err.Error()})
				return
			}
		}
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "MCP_SECURITY",
			Protocol:  "MCP",
			Username:  "admin",
			ClientIP:  "127.0.0.1",
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("MCP settings updated (enabled=%v, listen=%s)", req.Enabled, req.ListenAddr),
			Timestamp: time.Now(),
		})
		running := false
		lastErr := ""
		if s.mcpManager != nil {
			running, lastErr = s.mcpManager.Status()
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"status":     "saved",
			"running":    running,
			"last_error": lastErr,
		})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleMCPTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		tokens, err := s.db.ListMCPTokens()
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		jsonResponse(w, http.StatusOK, tokens)
		return
	}

	if r.Method == http.MethodPost {
		var req struct {
			Name         string `json:"name"`
			AllowActions bool   `json:"allow_actions"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&req); err != nil {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		tok, plaintext, err := s.db.CreateMCPToken(req.Name, req.AllowActions)
		if err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "MCP_SECURITY",
			Protocol:  "MCP",
			Username:  "admin",
			ClientIP:  "127.0.0.1",
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("Created MCP token %q (%s, allow_actions=%v)", tok.Name, tok.TokenPrefix, tok.AllowActions),
			Timestamp: time.Now(),
		})
		settings, _ := s.db.GetMCPSettings()
		listen := "127.0.0.1:9528"
		if settings != nil && settings.ListenAddr != "" {
			listen = settings.ListenAddr
		}
		jsonResponse(w, http.StatusOK, map[string]interface{}{
			"token":       tok,
			"plaintext":   plaintext,
			"mcp_url":     fmt.Sprintf("http://%s/mcp", listen),
			"client_json": fmt.Sprintf("{\n  \"mcpServers\": {\n    \"odoo-scb-bridge\": {\n      \"url\": \"http://%s/mcp\",\n      \"headers\": {\n        \"Authorization\": \"Bearer %s\"\n      }\n    }\n  }\n}", listen, plaintext),
		})
		return
	}

	if r.Method == http.MethodPut {
		var req struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&req); err != nil || req.ID <= 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
			return
		}
		if err := s.db.SetMCPTokenEnabled(req.ID, req.Enabled); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "MCP_SECURITY",
			Protocol:  "MCP",
			Username:  "admin",
			ClientIP:  "127.0.0.1",
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("Updated MCP token #%d enabled=%v", req.ID, req.Enabled),
			Timestamp: time.Now(),
		})
		jsonResponse(w, http.StatusOK, map[string]string{"status": "updated"})
		return
	}

	if r.Method == http.MethodDelete {
		idStr := r.URL.Query().Get("id")
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			jsonResponse(w, http.StatusBadRequest, map[string]string{"error": "invalid token id"})
			return
		}
		if err := s.db.DeleteMCPToken(id); err != nil {
			jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		_ = s.db.LogAudit(models.AuditLog{
			EventType: "MCP_SECURITY",
			Protocol:  "MCP",
			Username:  "admin",
			ClientIP:  "127.0.0.1",
			Status:    "SUCCESS",
			Details:   fmt.Sprintf("Revoked and deleted MCP token #%d", id),
			Timestamp: time.Now(),
		})
		jsonResponse(w, http.StatusOK, map[string]string{"status": "deleted"})
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleMCPLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenName := strings.TrimSpace(r.URL.Query().Get("token_name"))
	eventType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	searchColumn := strings.TrimSpace(r.URL.Query().Get("search_column"))

	page := 1
	if p, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && p > 0 {
		page = p
	}
	pageSize := 10
	if ps, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && ps > 0 {
		if ps > 200 {
			ps = 200
		}
		pageSize = ps
	}

	total, err := s.db.CountMCPLogsFiltered(tokenName, eventType, search, searchColumn)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * pageSize

	logs, err := s.db.GetMCPLogsFiltered(pageSize, tokenName, eventType, search, searchColumn, offset)
	if err != nil {
		jsonResponse(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	w.Header().Set("X-Total-Pages", strconv.Itoa(totalPages))
	w.Header().Set("X-Page", strconv.Itoa(page))
	w.Header().Set("X-Page-Size", strconv.Itoa(pageSize))
	jsonResponse(w, http.StatusOK, logs)
}

func jsonResponse(w http.ResponseWriter, code int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}
