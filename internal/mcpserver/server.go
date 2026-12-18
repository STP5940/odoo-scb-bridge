package mcpserver

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ProtocolVersion    = "2025-03-26"
	ServerName         = "odoo-scb-bridge-mcp"
	MaxRequestBodySize = 64 * 1024 // 64 KB
	MaxAuthFailures    = 5
	AuthLockoutWindow  = 15 * time.Minute
	DefaultAllowedCIDR = "127.0.0.1/32,::1/128,100.64.0.0/10" // Loopback + Tailscale CGNAT only
)

// TokenVerifyFunc validates a presented Bearer token dynamically (e.g. against SQLite SHA-256 hashes).
type TokenVerifyFunc func(token string) (valid bool, allowActions bool, tokenName string)

// AuditLogFunc records MCP activity into the Bridge's persistent SQLite audit log.
type AuditLogFunc func(eventType, tokenName, clientIP, toolName, status, details string)

// Config configures the security-hardened MCP server.
type Config struct {
	ListenAddr    string          // Default: 127.0.0.1:9528
	BridgeAPIBase string          // Default: http://127.0.0.1:9527
	BearerToken   string          // Static 256-bit shared secret (used if TokenVerifier is nil)
	TokenVerifier TokenVerifyFunc // Optional dynamic multi-token verifier (e.g. DB-backed)
	AuditLogger   AuditLogFunc    // Optional persistent audit logger for MCP connections & tool calls
	AllowedCIDRs  []string        // Default: loopback + Tailscale (100.64.0.0/10)
	AllowActions  bool            // Default: false (strict Read-Only mode for static token)
	AllowWildcard bool            // Must be true to bind 0.0.0.0 (discouraged)
	Version       string          // Server version
	HTTPTimeout   time.Duration   // Timeout for calls to local Bridge API
}

type authContextKey struct{}

type authContext struct {
	allowActions bool
	tokenName    string
}

type authFailureState struct {
	attempts     int
	blockedUntil time.Time
}

// Server implements a security-hardened MCP Streamable HTTP server (JSON-RPC 2.0)
// that proxies curated, secret-redacted operations to the local Odoo SCB Bridge API.
type Server struct {
	cfg         Config
	allowedNets []*net.IPNet
	httpClient  *http.Client
	srv         *http.Server

	authMu       sync.Mutex
	authFailures map[string]*authFailureState

	oauthMu    sync.Mutex
	oauthCodes map[string]oauthAuthCode
}

// GenerateToken creates a cryptographically random 256-bit hex bearer token.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureTokenFile loads an existing token from path or generates a new 256-bit token with 0600 permissions.
func EnsureTokenFile(path string) (string, bool, error) {
	if data, err := os.ReadFile(path); err == nil {
		tok := strings.TrimSpace(string(data))
		if len(tok) >= 32 {
			return tok, false, nil
		}
	}
	tok, err := GenerateToken()
	if err != nil {
		return "", false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", false, fmt.Errorf("create token directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(tok+"\n"), 0600); err != nil {
		return "", false, fmt.Errorf("write token file: %w", err)
	}
	return tok, true, nil
}

// New validates Config (fail-closed) and creates a hardened MCP Server.
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:9528"
	}
	host, _, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid listen address %q: %w", cfg.ListenAddr, err)
	}
	if (host == "" || host == "0.0.0.0" || host == "::") && !cfg.AllowWildcard {
		return nil, errors.New("refusing to bind wildcard address (0.0.0.0/::) without --allow-wildcard; bind to 127.0.0.1 or your Tailscale 100.x.y.z IP instead")
	}

	cfg.BearerToken = strings.TrimSpace(cfg.BearerToken)
	if cfg.TokenVerifier == nil && len(cfg.BearerToken) < 32 {
		return nil, errors.New("bearer token is required and must be at least 32 characters (run 'init-token' to generate one)")
	}

	if strings.TrimSpace(cfg.BridgeAPIBase) == "" {
		cfg.BridgeAPIBase = "http://127.0.0.1:9527"
	}
	cfg.BridgeAPIBase = strings.TrimRight(cfg.BridgeAPIBase, "/")

	// Enforce that BridgeAPIBase is loopback only (prevent SSRF misconfiguration)
	parsedBase, err := url.Parse(cfg.BridgeAPIBase)
	if err != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") {
		return nil, fmt.Errorf("invalid bridge API base URL: %q", cfg.BridgeAPIBase)
	}
	baseHost := parsedBase.Hostname()
	if baseHost != "127.0.0.1" && baseHost != "localhost" && baseHost != "::1" {
		return nil, fmt.Errorf("bridge API base must be a loopback address, got %q", baseHost)
	}

	if len(cfg.AllowedCIDRs) == 0 {
		cfg.AllowedCIDRs = strings.Split(DefaultAllowedCIDR, ",")
	}
	var nets []*net.IPNet
	for _, raw := range cfg.AllowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed CIDR %q: %w", raw, err)
		}
		nets = append(nets, ipNet)
	}
	if len(nets) == 0 {
		return nil, errors.New("at least one allowed CIDR is required")
	}

	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 20 * time.Second
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}

	s := &Server{
		cfg:          cfg,
		allowedNets:  nets,
		httpClient:   &http.Client{Timeout: cfg.HTTPTimeout},
		authFailures: make(map[string]*authFailureState),
		oauthCodes:   make(map[string]oauthAuthCode),
	}
	return s, nil
}

// Handler returns the hardened HTTP handler (also usable in httptest).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.withSecurityHeaders(s.handleHealthz))
	mux.HandleFunc("/mcp", s.withSecurityHeaders(s.withNetworkAndAuth(s.handleMCP)))
	s.registerOAuthRoutes(mux)
	return mux
}

// Start begins listening on Config.ListenAddr.
func (s *Server) Start() error {
	s.srv = &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	mode := "READ-ONLY"
	if s.cfg.AllowActions {
		mode = "READ+ACTIONS"
	}
	log.Printf("[MCP] Listening on %s (%s mode, allowed CIDRs: %s)", s.cfg.ListenAddr, mode, strings.Join(s.cfg.AllowedCIDRs, ", "))
	return s.srv.ListenAndServe()
}

// Stop gracefully closes the HTTP server.
func (s *Server) Stop() error {
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

func (s *Server) withSecurityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *Server) withNetworkAndAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Reject cross-origin browser requests (CSRF / DNS rebinding defense)
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			http.Error(w, "Cross-origin browser requests are not allowed", http.StatusForbidden)
			return
		}

		// 2. Enforce CIDR allowlist (default: loopback + Tailscale 100.64.0.0/10 only)
		clientIP := extractClientIP(r.RemoteAddr)
		if clientIP == nil || !s.isIPAllowed(clientIP) {
			log.Printf("[MCP][SECURITY] Rejected request from disallowed IP %q", r.RemoteAddr)
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		ipKey := clientIP.String()

		// 3. Brute-force lockout check
		if s.isLockedOut(ipKey) {
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		// 4. Bearer Token verification (dynamic DB hash lookup or constant-time static token)
		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			s.recordAuthFailure(ipKey)
			s.logAudit("MCP_AUTH", "anonymous", ipKey, "auth", "FAILED", "Missing or invalid Authorization header")
			w.Header().Set("WWW-Authenticate", s.wwwAuthenticateHeader(r))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		presented := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		valid, allowActions, tokenName := s.verifyToken(presented)
		if !valid {
			s.recordAuthFailure(ipKey)
			s.logAudit("MCP_AUTH", "anonymous", ipKey, "auth", "FAILED", "Invalid or disabled MCP Bearer token")
			w.Header().Set("WWW-Authenticate", s.wwwAuthenticateHeader(r))
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		s.resetAuthFailures(ipKey)

		ctx := context.WithValue(r.Context(), authContextKey{}, authContext{
			allowActions: allowActions,
			tokenName:    tokenName,
		})
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) verifyToken(presented string) (bool, bool, string) {
	if s.cfg.TokenVerifier != nil {
		return s.cfg.TokenVerifier(presented)
	}
	valid := subtle.ConstantTimeCompare([]byte(presented), []byte(s.cfg.BearerToken)) == 1
	return valid, s.cfg.AllowActions, "static"
}

func (s *Server) isIPAllowed(ip net.IP) bool {
	for _, n := range s.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) isLockedOut(ip string) bool {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	st, ok := s.authFailures[ip]
	if !ok {
		return false
	}
	return st.blockedUntil.After(time.Now())
}

func (s *Server) recordAuthFailure(ip string) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	now := time.Now()
	st, ok := s.authFailures[ip]
	if !ok {
		st = &authFailureState{}
		s.authFailures[ip] = st
	}
	st.attempts++
	if st.attempts >= MaxAuthFailures {
		st.attempts = 0
		st.blockedUntil = now.Add(AuthLockoutWindow)
		log.Printf("[MCP][SECURITY] Locked out IP %s for %v after %d failed auth attempts", ip, AuthLockoutWindow, MaxAuthFailures)
	}
}

func (s *Server) resetAuthFailures(ip string) {
	s.authMu.Lock()
	delete(s.authFailures, ip)
	s.authMu.Unlock()
}

func extractClientIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	return net.ParseIP(strings.TrimSpace(host))
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	clientIP := extractClientIP(r.RemoteAddr)
	if clientIP == nil || !s.isIPAllowed(clientIP) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- JSON-RPC 2.0 / MCP Protocol Types ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
}

type callToolParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBodySize+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "Failed to read request body"}})
		return
	}
	if len(body) > MaxRequestBodySize {
		http.Error(w, "Request Entity Too Large", http.StatusRequestEntityTooLarge)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeJSON(w, http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32600, Message: "Invalid JSON-RPC 2.0 request"}})
		return
	}

	// JSON-RPC notifications (no ID) require 202 Accepted with empty body
	if len(req.ID) == 0 || string(bytes.TrimSpace(req.ID)) == "null" {
		if req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	ac, _ := r.Context().Value(authContextKey{}).(authContext)
	clientIPStr := ""
	if ip := extractClientIP(r.RemoteAddr); ip != nil {
		clientIPStr = ip.String()
	}

	switch req.Method {
	case "initialize":
		var initParams struct {
			ClientInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		clientDesc := "MCP Client"
		if initParams.ClientInfo.Name != "" {
			clientDesc = initParams.ClientInfo.Name
			if initParams.ClientInfo.Version != "" {
				clientDesc += " v" + initParams.ClientInfo.Version
			}
		}
		s.logAudit("MCP_CONNECT", ac.tokenName, clientIPStr, "initialize", "SUCCESS", fmt.Sprintf("Connected (%s, protocol=%s)", clientDesc, ProtocolVersion))
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]interface{}{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]interface{}{
					"tools": map[string]interface{}{"listChanged": false},
				},
				"serverInfo": map[string]string{
					"name":    ServerName,
					"version": s.cfg.Version,
				},
			},
		})
	case "ping":
		writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]interface{}{}})
	case "tools/list":
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]interface{}{"tools": s.listTools(ac.allowActions)},
		})
	case "tools/call":
		var params callToolParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "Invalid tool call params"}})
			return
		}
		log.Printf("[MCP] Tool call: %s (token=%q, from=%s)", params.Name, ac.tokenName, clientIPStr)
		start := time.Now()
		result, isErr := s.executeTool(params.Name, params.Arguments, ac.allowActions)
		elapsedMs := time.Since(start).Milliseconds()

		eventType := "MCP_TOOL"
		if isActionTool(params.Name) {
			eventType = "MCP_ACTION"
		}
		argsSummary := summarizeToolArgs(params.Arguments)
		status := "SUCCESS"
		details := fmt.Sprintf("args=%s | %dms", argsSummary, elapsedMs)
		if isErr {
			lowerRes := strings.ToLower(result)
			if strings.HasPrefix(lowerRes, "permission denied") || strings.Contains(lowerRes, "action tools are disabled") || strings.Contains(lowerRes, "read-only mode") {
				status = "DENIED"
			} else {
				status = "FAILED"
			}
			errSnippet := strings.ReplaceAll(strings.TrimSpace(result), "\n", " ")
			if len(errSnippet) > 220 {
				errSnippet = errSnippet[:220] + "..."
			}
			details = fmt.Sprintf("args=%s | %dms | %s", argsSummary, elapsedMs, errSnippet)
		}
		s.logAudit(eventType, ac.tokenName, clientIPStr, params.Name, status, details)

		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]interface{}{
				"content": []map[string]string{{"type": "text", "text": result}},
				"isError": isErr,
			},
		})
	default:
		writeJSON(w, http.StatusOK, rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		})
	}
}

func (s *Server) listTools(allowActions bool) []toolDefinition {
	tools := []toolDefinition{
		{
			Name:        "get_bridge_status",
			Description: "Get Odoo SCB Bridge service status, SFTP listener state, license activation state, version, and Java/SCBBCMHash.jar environment readiness.",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "list_audit_logs",
			Description: "List recent audit logs (logins, inbound/outbound file transfers, SCBBCMHash validation errors, SFTP security events). Supports filtering by event_type, status, and search query.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"limit":      map[string]interface{}{"type": "integer", "description": "Max logs to return (1-100, default 30)"},
					"event_type": map[string]interface{}{"type": "string", "description": "Optional filter: LOGIN, INBOUND_FILE, OUTBOUND_FILE, ACCOUNT_BRIDGE, SFTP_SECURITY"},
					"status":     map[string]interface{}{"type": "string", "description": "Optional filter: SUCCESS, FAILED, WAITING_CONTROL, ORPHAN_CONTROL, BLOCKED"},
					"search":     map[string]interface{}{"type": "string", "description": "Optional filename, username, or error detail substring"},
				},
			},
		},
		{
			Name:        "get_inbound_config",
			Description: "Get embedded SFTP/FTPS inbound server configuration (protocol, port, target_dir, temp_dir, auto_move_enabled).",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "get_outbound_job_logs",
			Description: "Get execution and transfer logs for a specific outbound job ID (including SCBBCMHash validation errors and SFTP push errors).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"job_id"},
				"properties": map[string]interface{}{
					"job_id": map[string]interface{}{"type": "integer", "description": "ID of the outbound job"},
					"limit":  map[string]interface{}{"type": "integer", "description": "Max logs to return (1-100, default 30)"},
				},
			},
		},
		{
			Name:        "get_inbound_pull_job_logs",
			Description: "Get execution and download logs for a specific inbound pull job ID (SCB return files).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"job_id"},
				"properties": map[string]interface{}{
					"job_id": map[string]interface{}{"type": "integer", "description": "ID of the inbound pull job"},
					"limit":  map[string]interface{}{"type": "integer", "description": "Max logs to return (1-100, default 30)"},
				},
			},
		},
		{
			Name:        "get_account_bridge_logs",
			Description: "Get relay transfer logs for a specific account bridge ID (e.g. Odoo -> PTVN).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"bridge_id"},
				"properties": map[string]interface{}{
					"bridge_id": map[string]interface{}{"type": "integer", "description": "ID of the account bridge"},
					"limit":     map[string]interface{}{"type": "integer", "description": "Max logs to return (1-100, default 30)"},
				},
			},
		},
		{
			Name:        "list_user_folders",
			Description: "Inspect folders inside a local SFTP user's home directory (e.g. to_scb, to_ptvn, from_scb, archive).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"user_id"},
				"properties": map[string]interface{}{
					"user_id": map[string]interface{}{"type": "integer", "description": "ID of the local SFTP user"},
					"subpath": map[string]interface{}{"type": "string", "description": "Optional subpath inside user home (default '/')"},
				},
			},
		},
		{
			Name:        "validate_pgp_public_key",
			Description: "Validate an ASCII-armored PGP public key (e.g. SCB's encryption public key) without storing it.",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"public_key"},
				"properties": map[string]interface{}{
					"public_key": map[string]interface{}{"type": "string", "description": "ASCII-armored PGP public key block"},
				},
			},
		},
		{
			Name:        "list_outbound_jobs",
			Description: "List configured outbound push jobs (all passwords, SSH keys, and PGP private keys are redacted).",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "list_inbound_pull_jobs",
			Description: "List configured inbound pull jobs for SCB return files (all secrets are redacted).",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "list_account_bridges",
			Description: "List configured internal account-to-account relay bridges (all secrets are redacted).",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "list_sftp_users",
			Description: "List local SFTP user accounts and their permissions (passwords are never returned).",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "get_sftp_security",
			Description: "Get SFTP IP access policy, IP allow/block rules, and currently locked-out IPs.",
			InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		},
		{
			Name:        "test_outbound_connection",
			Description: "Test SFTP/FTPS connectivity for an existing saved outbound job ID (SSRF-safe; uses stored credentials without exposing them).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"job_id"},
				"properties": map[string]interface{}{
					"job_id": map[string]interface{}{"type": "integer", "description": "ID of the saved outbound job"},
				},
			},
		},
		{
			Name:        "test_pull_connection",
			Description: "Test SFTP/FTPS connectivity for an existing saved inbound pull job ID (SSRF-safe).",
			InputSchema: map[string]interface{}{
				"type":     "object",
				"required": []string{"job_id"},
				"properties": map[string]interface{}{
					"job_id": map[string]interface{}{"type": "integer", "description": "ID of the saved inbound pull job"},
				},
			},
		},
	}

	if allowActions {
		tools = append(tools,
			toolDefinition{
				Name:        "trigger_outbound_job",
				Description: "Manually trigger an existing saved outbound job by ID. Requires --allow-actions mode.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"job_id"},
					"properties": map[string]interface{}{
						"job_id": map[string]interface{}{"type": "integer", "description": "ID of the outbound job to run"},
					},
				},
			},
			toolDefinition{
				Name:        "trigger_pull_job",
				Description: "Manually trigger an existing saved inbound pull job by ID. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"job_id"},
					"properties": map[string]interface{}{
						"job_id": map[string]interface{}{"type": "integer", "description": "ID of the inbound pull job to run"},
					},
				},
			},
			toolDefinition{
				Name:        "trigger_account_bridge",
				Description: "Manually trigger an existing saved account relay bridge by ID (e.g. Odoo -> PTVN). Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"bridge_id"},
					"properties": map[string]interface{}{
						"bridge_id": map[string]interface{}{"type": "integer", "description": "ID of the account bridge to run"},
					},
				},
			},
			toolDefinition{
				Name:        "set_job_enabled",
				Description: "Enable or disable an existing outbound_job, inbound_pull_job, or account_bridge without modifying credentials or keys. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"job_type", "job_id", "enabled"},
					"properties": map[string]interface{}{
						"job_type": map[string]interface{}{"type": "string", "enum": []string{"outbound", "inbound_pull", "account_bridge"}, "description": "Type of job to toggle"},
						"job_id":   map[string]interface{}{"type": "integer", "description": "ID of the job"},
						"enabled":  map[string]interface{}{"type": "boolean", "description": "true to enable, false to disable"},
					},
				},
			},
			toolDefinition{
				Name:        "update_outbound_job_settings",
				Description: "Partially update non-secret settings of an existing Outbound Push Job (e.g. cron_expr, file_pattern, remote_host/port/user/dir, archive_dir, post_action, scb_hash_enabled/mode/full_report, scb_auto_rename, pgp_enabled/pgp_file_extension, auto_generate_control_file, require_control_file, enabled). Never modifies or exposes passwords, SSH keys, or PGP keys. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"job_id"},
					"properties": map[string]interface{}{
						"job_id":                     map[string]interface{}{"type": "integer", "description": "ID of the outbound job"},
						"name":                       map[string]interface{}{"type": "string"},
						"cron_expr":                  map[string]interface{}{"type": "string"},
						"source_user_id":             map[string]interface{}{"type": "integer"},
						"source_dir":                 map[string]interface{}{"type": "string"},
						"file_pattern":               map[string]interface{}{"type": "string"},
						"protocol":                   map[string]interface{}{"type": "string", "enum": []string{"sftp", "ftps"}},
						"remote_host":                map[string]interface{}{"type": "string"},
						"remote_port":                map[string]interface{}{"type": "integer"},
						"remote_user":                map[string]interface{}{"type": "string"},
						"remote_dir":                 map[string]interface{}{"type": "string"},
						"post_action":                map[string]interface{}{"type": "string", "enum": []string{"archive", "delete", "none"}},
						"archive_dir":                map[string]interface{}{"type": "string"},
						"enabled":                    map[string]interface{}{"type": "boolean"},
						"scb_hash_enabled":           map[string]interface{}{"type": "boolean"},
						"scb_hash_mode":              map[string]interface{}{"type": "string", "enum": []string{"payment", "promptpay", "sha1only", "preregister", "directdebit"}},
						"scb_hash_full_report":       map[string]interface{}{"type": "boolean"},
						"scb_hash_report_dir":        map[string]interface{}{"type": "string"},
						"scb_auto_rename":            map[string]interface{}{"type": "boolean"},
						"scb_corp_group":             map[string]interface{}{"type": "string"},
						"scb_corp_id":                map[string]interface{}{"type": "string"},
						"pgp_enabled":                map[string]interface{}{"type": "boolean"},
						"pgp_file_extension":         map[string]interface{}{"type": "string", "enum": []string{".gpg", ".pgp"}},
						"require_control_file":       map[string]interface{}{"type": "boolean"},
						"auto_generate_control_file": map[string]interface{}{"type": "boolean"},
						"control_file_extension":     map[string]interface{}{"type": "string"},
						"strict_ordering":            map[string]interface{}{"type": "boolean"},
					},
				},
			},
			toolDefinition{
				Name:        "update_inbound_pull_job_settings",
				Description: "Partially update non-secret settings of an existing Inbound Pull Job (e.g. cron_expr, remote_host/port/user/dir, file_pattern, local_dir, pgp_decrypt_enabled, require_control_file, remote_post_action, enabled). Never modifies or exposes passwords, SSH keys, or PGP private keys. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"job_id"},
					"properties": map[string]interface{}{
						"job_id":                 map[string]interface{}{"type": "integer", "description": "ID of the inbound pull job"},
						"name":                   map[string]interface{}{"type": "string"},
						"cron_expr":              map[string]interface{}{"type": "string"},
						"protocol":               map[string]interface{}{"type": "string", "enum": []string{"sftp", "ftps"}},
						"remote_host":            map[string]interface{}{"type": "string"},
						"remote_port":            map[string]interface{}{"type": "integer"},
						"remote_user":            map[string]interface{}{"type": "string"},
						"remote_dir":             map[string]interface{}{"type": "string"},
						"file_pattern":           map[string]interface{}{"type": "string"},
						"local_user_id":          map[string]interface{}{"type": "integer"},
						"local_dir":              map[string]interface{}{"type": "string"},
						"remote_post_action":     map[string]interface{}{"type": "string", "enum": []string{"none", "delete", "archive"}},
						"remote_archive_dir":     map[string]interface{}{"type": "string"},
						"pgp_decrypt_enabled":    map[string]interface{}{"type": "boolean"},
						"require_control_file":   map[string]interface{}{"type": "boolean"},
						"control_file_extension": map[string]interface{}{"type": "string"},
						"enabled":                map[string]interface{}{"type": "boolean"},
					},
				},
			},
			toolDefinition{
				Name:        "update_account_bridge_settings",
				Description: "Partially update non-secret settings of an existing Account Relay Bridge (e.g. name, source_subfolder, target_subfolder, file_pattern, post_action, pgp_enabled, pgp_file_extension, enabled). Never modifies or exposes PGP keys. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"bridge_id"},
					"properties": map[string]interface{}{
						"bridge_id":          map[string]interface{}{"type": "integer", "description": "ID of the account bridge"},
						"name":               map[string]interface{}{"type": "string"},
						"source_user_id":     map[string]interface{}{"type": "integer"},
						"source_subfolder":   map[string]interface{}{"type": "string"},
						"target_user_id":     map[string]interface{}{"type": "integer"},
						"target_subfolder":   map[string]interface{}{"type": "string"},
						"file_pattern":       map[string]interface{}{"type": "string"},
						"post_action":        map[string]interface{}{"type": "string", "enum": []string{"archive", "delete", "none"}},
						"pgp_enabled":        map[string]interface{}{"type": "boolean"},
						"pgp_file_extension": map[string]interface{}{"type": "string", "enum": []string{".gpg", ".pgp"}},
						"enabled":            map[string]interface{}{"type": "boolean"},
					},
				},
			},
			toolDefinition{
				Name:        "create_user_folder",
				Description: "Create a subfolder inside a local SFTP user's home directory (e.g. to_scb, from_scb). Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"user_id", "folder_name"},
					"properties": map[string]interface{}{
						"user_id":        map[string]interface{}{"type": "integer", "description": "ID of the local SFTP user"},
						"parent_subpath": map[string]interface{}{"type": "string", "description": "Optional parent subpath (default '/')"},
						"folder_name":    map[string]interface{}{"type": "string", "description": "Name of the new subfolder"},
					},
				},
			},
			toolDefinition{
				Name:        "add_sftp_ip_rule",
				Description: "Add a permanent SFTP IP/CIDR allow or block rule. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"cidr", "action"},
					"properties": map[string]interface{}{
						"cidr":   map[string]interface{}{"type": "string", "description": "IPv4/IPv6 address or CIDR (e.g. 192.168.1.10 or 10.0.0.0/24)"},
						"action": map[string]interface{}{"type": "string", "enum": []string{"allow", "block"}, "description": "Rule action"},
					},
				},
			},
			toolDefinition{
				Name:        "delete_sftp_ip_rule",
				Description: "Delete an existing SFTP IP rule by ID. Requires an Action-enabled token.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"rule_id"},
					"properties": map[string]interface{}{
						"rule_id": map[string]interface{}{"type": "integer", "description": "ID of the SFTP IP rule to remove"},
					},
				},
			},
			toolDefinition{
				Name:        "unblock_sftp_ip",
				Description: "Remove a temporary authentication lockout for a specific IP address. Requires --allow-actions mode.",
				InputSchema: map[string]interface{}{
					"type":     "object",
					"required": []string{"ip"},
					"properties": map[string]interface{}{
						"ip": map[string]interface{}{"type": "string", "description": "IPv4 or IPv6 address to unblock"},
					},
				},
			},
		)
	}
	return tools
}

func (s *Server) executeTool(name string, args map[string]interface{}, allowActions bool) (string, bool) {
	switch name {
	case "get_bridge_status":
		status, err := s.bridgeGET("/api/status")
		if err != nil {
			return "Failed to query bridge status: " + err.Error(), true
		}
		hashEnv, hashErr := s.bridgeGET("/api/system/scb-hash/status")
		out := map[string]interface{}{
			"service":  status,
			"scb_hash": hashEnv,
		}
		if hashErr != nil {
			out["scb_hash_error"] = hashErr.Error()
		}
		return marshalPretty(out), false

	case "list_audit_logs":
		limit := argInt(args, "limit", 30)
		if limit < 1 {
			limit = 1
		}
		if limit > 100 {
			limit = 100
		}
		q := url.Values{}
		q.Set("page", "1")
		q.Set("page_size", strconv.Itoa(limit))
		if ev := argString(args, "event_type"); ev != "" {
			q.Set("event_type", ev)
		}
		if st := argString(args, "status"); st != "" {
			q.Set("status", st)
		}
		if qStr := argString(args, "search"); qStr != "" {
			q.Set("search", qStr)
		}
		data, err := s.bridgeGET("/api/logs?" + q.Encode())
		if err != nil {
			return "Failed to fetch audit logs: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "get_inbound_config":
		data, err := s.bridgeGET("/api/inbound")
		if err != nil {
			return "Failed to fetch inbound config: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "get_outbound_job_logs":
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		limit := clampLimit(argInt(args, "limit", 30))
		data, err := s.bridgeGET(fmt.Sprintf("/api/outbound/jobs/%d/logs?page=1&page_size=%d", jobID, limit))
		if err != nil {
			return "Failed to fetch outbound job logs: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "get_inbound_pull_job_logs":
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		limit := clampLimit(argInt(args, "limit", 30))
		data, err := s.bridgeGET(fmt.Sprintf("/api/inbound/pull-jobs/%d/logs?page=1&page_size=%d", jobID, limit))
		if err != nil {
			return "Failed to fetch inbound pull job logs: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "get_account_bridge_logs":
		bridgeID := argInt64(args, "bridge_id")
		if bridgeID <= 0 {
			return "bridge_id must be a positive integer", true
		}
		limit := clampLimit(argInt(args, "limit", 30))
		data, err := s.bridgeGET(fmt.Sprintf("/api/account-bridges/%d/logs?page=1&page_size=%d", bridgeID, limit))
		if err != nil {
			return "Failed to fetch account bridge logs: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "list_user_folders":
		userID := argInt64(args, "user_id")
		if userID <= 0 {
			return "user_id must be a positive integer", true
		}
		subpath := argString(args, "subpath")
		if subpath == "" {
			subpath = "/"
		}
		data, err := s.bridgeGET(fmt.Sprintf("/api/users/folders?id=%d&subpath=%s", userID, url.QueryEscape(subpath)))
		if err != nil {
			return "Failed to list user folders: " + err.Error(), true
		}
		return marshalPretty(data), false

	case "validate_pgp_public_key":
		pubKey := argString(args, "public_key")
		if pubKey == "" {
			return "public_key is required", true
		}
		res, err := s.bridgePOST("/api/pgp/validate", map[string]string{
			"key_type": "public",
			"key_data": pubKey,
		})
		if err != nil {
			return "PGP public key validation failed: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "list_outbound_jobs":
		raw, err := s.bridgeGET("/api/outbound/jobs")
		if err != nil {
			return "Failed to list outbound jobs: " + err.Error(), true
		}
		return marshalPretty(redactJobList(raw)), false

	case "list_inbound_pull_jobs":
		raw, err := s.bridgeGET("/api/inbound/pull-jobs")
		if err != nil {
			return "Failed to list inbound pull jobs: " + err.Error(), true
		}
		return marshalPretty(redactJobList(raw)), false

	case "list_account_bridges":
		raw, err := s.bridgeGET("/api/account-bridges")
		if err != nil {
			return "Failed to list account bridges: " + err.Error(), true
		}
		return marshalPretty(redactJobList(raw)), false

	case "list_sftp_users":
		raw, err := s.bridgeGET("/api/users")
		if err != nil {
			return "Failed to list SFTP users: " + err.Error(), true
		}
		return marshalPretty(redactJobList(raw)), false

	case "get_sftp_security":
		sec, err := s.bridgeGET("/api/security/sftp")
		if err != nil {
			return "Failed to get SFTP security settings: " + err.Error(), true
		}
		blocked, _ := s.bridgeGET("/api/security/sftp/blocked")
		return marshalPretty(map[string]interface{}{
			"security":    sec,
			"blocked_ips": blocked,
		}), false

	case "test_outbound_connection":
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		job, err := s.findRawJobByID("/api/outbound/jobs", jobID)
		if err != nil {
			return err.Error(), true
		}
		res, err := s.bridgePOST("/api/outbound/test-connection", job)
		if err != nil {
			return "Connection test failed: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "test_pull_connection":
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		job, err := s.findRawJobByID("/api/inbound/pull-jobs", jobID)
		if err != nil {
			return err.Error(), true
		}
		res, err := s.bridgePOST("/api/inbound/pull-test-connection", job)
		if err != nil {
			return "Connection test failed: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "trigger_outbound_job":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		res, err := s.bridgePOST("/api/outbound/jobs/run", map[string]int64{"id": jobID})
		if err != nil {
			return "Failed to trigger outbound job: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "trigger_pull_job":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "job_id must be a positive integer", true
		}
		res, err := s.bridgePOST("/api/inbound/pull-jobs/run", map[string]int64{"id": jobID})
		if err != nil {
			return "Failed to trigger pull job: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "trigger_account_bridge":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		bridgeID := argInt64(args, "bridge_id")
		if bridgeID <= 0 {
			return "bridge_id must be a positive integer", true
		}
		res, err := s.bridgePOST("/api/account-bridges/run", map[string]int64{"id": bridgeID})
		if err != nil {
			return "Failed to trigger account bridge: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "set_job_enabled":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		jobType := argString(args, "job_type")
		jobID := argInt64(args, "job_id")
		enabled, hasEnabled := args["enabled"].(bool)
		if jobID <= 0 || !hasEnabled {
			return "job_type, positive job_id, and boolean enabled are required", true
		}
		endpoint := ""
		switch jobType {
		case "outbound":
			endpoint = "/api/outbound/jobs"
		case "inbound_pull":
			endpoint = "/api/inbound/pull-jobs"
		case "account_bridge":
			endpoint = "/api/account-bridges"
		default:
			return "job_type must be one of: outbound, inbound_pull, account_bridge", true
		}
		job, err := s.findRawJobByID(endpoint, jobID)
		if err != nil {
			return err.Error(), true
		}
		job["enabled"] = enabled
		res, err := s.bridgePOST(endpoint, job)
		if err != nil {
			return "Failed to update job enabled state: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "update_outbound_job_settings":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "positive job_id is required", true
		}
		job, err := s.findRawJobByID("/api/outbound/jobs", jobID)
		if err != nil {
			return err.Error(), true
		}
		updated := applyAllowedFields(job, args,
			[]string{"name", "cron_expr", "source_dir", "file_pattern", "protocol", "remote_host", "remote_user", "remote_dir", "post_action", "archive_dir", "scb_hash_mode", "scb_hash_report_dir", "scb_corp_group", "scb_corp_id", "pgp_file_extension", "control_file_extension"},
			[]string{"source_user_id", "remote_port"},
			[]string{"enabled", "scb_hash_enabled", "scb_hash_full_report", "scb_auto_rename", "pgp_enabled", "require_control_file", "auto_generate_control_file", "strict_ordering"},
		)
		if len(updated) == 0 {
			return "no allowed non-secret settings provided to update", true
		}
		if _, err := s.bridgePOST("/api/outbound/jobs", job); err != nil {
			return "Failed to update outbound job settings: " + err.Error(), true
		}
		return marshalPretty(map[string]interface{}{
			"status":         "updated",
			"job_id":         jobID,
			"updated_fields": updated,
		}), false

	case "update_inbound_pull_job_settings":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		jobID := argInt64(args, "job_id")
		if jobID <= 0 {
			return "positive job_id is required", true
		}
		job, err := s.findRawJobByID("/api/inbound/pull-jobs", jobID)
		if err != nil {
			return err.Error(), true
		}
		updated := applyAllowedFields(job, args,
			[]string{"name", "cron_expr", "protocol", "remote_host", "remote_user", "remote_dir", "file_pattern", "local_dir", "remote_post_action", "remote_archive_dir", "control_file_extension"},
			[]string{"remote_port", "local_user_id"},
			[]string{"enabled", "pgp_decrypt_enabled", "require_control_file"},
		)
		if len(updated) == 0 {
			return "no allowed non-secret settings provided to update", true
		}
		if _, err := s.bridgePOST("/api/inbound/pull-jobs", job); err != nil {
			return "Failed to update inbound pull job settings: " + err.Error(), true
		}
		return marshalPretty(map[string]interface{}{
			"status":         "updated",
			"job_id":         jobID,
			"updated_fields": updated,
		}), false

	case "update_account_bridge_settings":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		bridgeID := argInt64(args, "bridge_id")
		if bridgeID <= 0 {
			return "positive bridge_id is required", true
		}
		job, err := s.findRawJobByID("/api/account-bridges", bridgeID)
		if err != nil {
			return err.Error(), true
		}
		updated := applyAllowedFields(job, args,
			[]string{"name", "source_subfolder", "target_subfolder", "file_pattern", "post_action", "pgp_file_extension"},
			[]string{"source_user_id", "target_user_id"},
			[]string{"enabled", "pgp_enabled"},
		)
		if len(updated) == 0 {
			return "no allowed non-secret settings provided to update", true
		}
		if _, err := s.bridgePOST("/api/account-bridges", job); err != nil {
			return "Failed to update account bridge settings: " + err.Error(), true
		}
		return marshalPretty(map[string]interface{}{
			"status":         "updated",
			"bridge_id":      bridgeID,
			"updated_fields": updated,
		}), false

	case "create_user_folder":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		userID := argInt64(args, "user_id")
		folderName := argString(args, "folder_name")
		if userID <= 0 || folderName == "" {
			return "user_id and folder_name are required", true
		}
		parentSubpath := argString(args, "parent_subpath")
		if parentSubpath == "" {
			parentSubpath = "/"
		}
		res, err := s.bridgePOST("/api/users/folders", map[string]interface{}{
			"user_id":        userID,
			"parent_subpath": parentSubpath,
			"folder_name":    folderName,
		})
		if err != nil {
			return "Failed to create folder: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "add_sftp_ip_rule":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		cidr := argString(args, "cidr")
		action := argString(args, "action")
		if cidr == "" || (action != "allow" && action != "block") {
			return "cidr and action ('allow' or 'block') are required", true
		}
		res, err := s.bridgePOST("/api/security/sftp/rules", map[string]string{
			"cidr":   cidr,
			"action": action,
		})
		if err != nil {
			return "Failed to add SFTP IP rule: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "delete_sftp_ip_rule":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		ruleID := argInt64(args, "rule_id")
		if ruleID <= 0 {
			return "rule_id must be a positive integer", true
		}
		res, err := s.bridgeDELETE(fmt.Sprintf("/api/security/sftp/rules?id=%d", ruleID))
		if err != nil {
			return "Failed to delete SFTP IP rule: " + err.Error(), true
		}
		return marshalPretty(res), false

	case "unblock_sftp_ip":
		if !allowActions {
			return "Action tools are disabled for this token (read-only mode)", true
		}
		ipStr := argString(args, "ip")
		if net.ParseIP(ipStr) == nil {
			return "ip must be a valid IPv4 or IPv6 address", true
		}
		res, err := s.bridgeDELETE("/api/security/sftp/blocked?ip=" + url.QueryEscape(ipStr))
		if err != nil {
			return "Failed to unblock IP: " + err.Error(), true
		}
		return marshalPretty(res), false

	default:
		return fmt.Sprintf("Unknown or disabled tool: %s", name), true
	}
}

// --- Secret Redaction Layer ---

var secretFields = map[string]string{
	"password":                 "has_password",
	"remote_password":          "has_remote_password",
	"remote_ssh_private_key":   "has_ssh_private_key",
	"remote_ssh_passphrase":    "has_ssh_passphrase",
	"pgp_signer_private_key":   "has_pgp_signer_private_key",
	"pgp_signer_passphrase":    "has_pgp_signer_passphrase",
	"pgp_private_key":          "has_pgp_private_key",
	"pgp_passphrase":           "has_pgp_passphrase",
}

func redactJobList(raw interface{}) interface{} {
	list, ok := raw.([]interface{})
	if !ok {
		return redactMap(raw)
	}
	out := make([]interface{}, 0, len(list))
	for _, item := range list {
		out = append(out, redactMap(item))
	}
	return out
}

func redactMap(raw interface{}) interface{} {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return raw
	}
	clean := make(map[string]interface{}, len(m))
	for k, v := range m {
		if flagName, isSecret := secretFields[strings.ToLower(k)]; isSecret {
			strVal, _ := v.(string)
			clean[flagName] = strings.TrimSpace(strVal) != ""
			continue
		}
		clean[k] = v
	}
	return clean
}

// --- Local Bridge API Client ---

func (s *Server) findRawJobByID(endpoint string, id int64) (map[string]interface{}, error) {
	raw, err := s.bridgeGET(endpoint)
	if err != nil {
		return nil, err
	}
	list, ok := raw.([]interface{})
	if !ok {
		return nil, errors.New("unexpected job list format from bridge API")
	}
	for _, item := range list {
		m, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		if f, ok := m["id"].(float64); ok && int64(f) == id {
			return m, nil
		}
	}
	return nil, fmt.Errorf("job ID %d not found", id)
}

func (s *Server) bridgeGET(path string) (interface{}, error) {
	return s.bridgeDo(http.MethodGet, path, nil)
}

func (s *Server) bridgePOST(path string, payload interface{}) (interface{}, error) {
	return s.bridgeDo(http.MethodPost, path, payload)
}

func (s *Server) bridgeDELETE(path string) (interface{}, error) {
	return s.bridgeDo(http.MethodDelete, path, nil)
}

func (s *Server) bridgeDo(method, path string, payload interface{}) (interface{}, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.cfg.BridgeAPIBase+path, bodyReader)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	var parsed interface{}
	_ = json.Unmarshal(respBytes, &parsed)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if m, ok := parsed.(map[string]interface{}); ok {
			if msg, ok := m["error"].(string); ok && msg != "" {
				return nil, fmt.Errorf("bridge API HTTP %d: %s", resp.StatusCode, msg)
			}
		}
		return nil, fmt.Errorf("bridge API HTTP %d", resp.StatusCode)
	}
	return parsed, nil
}

func clampLimit(limit int) int {
	if limit < 1 {
		return 1
	}
	if limit > 100 {
		return 100
	}
	return limit
}

func argString(args map[string]interface{}, key string) string {
	if args == nil {
		return ""
	}
	if s, ok := args[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func argInt(args map[string]interface{}, key string, def int) int {
	if args == nil {
		return def
	}
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return def
}

func argInt64(args map[string]interface{}, key string) int64 {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	}
	return 0
}

func marshalPretty(v interface{}) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) logAudit(eventType, tokenName, clientIP, toolName, status, details string) {
	if s.cfg.AuditLogger == nil {
		return
	}
	if strings.TrimSpace(tokenName) == "" {
		tokenName = "mcp"
	}
	s.cfg.AuditLogger(eventType, tokenName, clientIP, toolName, status, details)
}

func isActionTool(name string) bool {
	switch name {
	case "trigger_outbound_job",
		"trigger_pull_job",
		"trigger_account_bridge",
		"set_job_enabled",
		"update_outbound_job_settings",
		"update_inbound_pull_job_settings",
		"update_account_bridge_settings",
		"create_user_folder",
		"add_sftp_ip_rule",
		"delete_sftp_ip_rule",
		"unblock_sftp_ip":
		return true
	default:
		return false
	}
}

func applyAllowedFields(target, args map[string]interface{}, strKeys, intKeys, boolKeys []string) []string {
	updated := make([]string, 0)
	for _, k := range strKeys {
		if raw, ok := args[k]; ok {
			if s, ok := raw.(string); ok {
				target[k] = s
				updated = append(updated, k)
			}
		}
	}
	for _, k := range intKeys {
		if _, ok := args[k]; ok {
			target[k] = argInt64(args, k)
			updated = append(updated, k)
		}
	}
	for _, k := range boolKeys {
		if raw, ok := args[k]; ok {
			if b, ok := raw.(bool); ok {
				target[k] = b
				updated = append(updated, k)
			}
		}
	}
	return updated
}

func summarizeToolArgs(args map[string]interface{}) string {
	if len(args) == 0 {
		return "{}"
	}
	sanitized := make(map[string]interface{}, len(args))
	for k, v := range args {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "private_key") || strings.Contains(lk, "passphrase") {
			sanitized[k] = "[REDACTED]"
			continue
		}
		if str, ok := v.(string); ok && len(str) > 80 {
			sanitized[k] = str[:80] + "..."
			continue
		}
		sanitized[k] = v
	}
	b, err := json.Marshal(sanitized)
	if err != nil {
		return "{}"
	}
	out := string(b)
	if len(out) > 220 {
		return out[:220] + "..."
	}
	return out
}
