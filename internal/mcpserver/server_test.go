package mcpserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/models"
)

const testToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newMockBridgeAPI(t *testing.T, triggerCounter *int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "RUNNING", "sftp_running": true, "activated": true, "version": "0.1.93"})
	})
	mux.HandleFunc("/api/system/scb-hash/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"ready": true, "java_ready": true, "jar_ready": true})
	})
	mux.HandleFunc("/api/outbound/jobs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, []map[string]interface{}{
			{
				"id":                     1,
				"name":                   "SCB UAT Push",
				"remote_host":            "ctfsservice-uat.se.scb.co.th",
				"remote_password":        "SUPER_SECRET_PASSWORD_123",
				"remote_ssh_private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_SSH_KEY\n-----END OPENSSH PRIVATE KEY-----",
				"remote_ssh_passphrase":  "SSH_PASS_999",
				"pgp_signer_private_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nTOP_SECRET_PGP\n-----END PGP PRIVATE KEY BLOCK-----",
				"pgp_signer_passphrase":  "PGP_PASS_888",
			},
		})
	})
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, []map[string]interface{}{
			{"id": 1, "username": "odoo_prod", "password": "USER_SECRET_HASH", "enabled": true},
		})
	})
	mux.HandleFunc("/api/outbound/jobs/run", func(w http.ResponseWriter, r *http.Request) {
		if triggerCounter != nil {
			*triggerCounter++
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "triggered"})
	})
	mux.HandleFunc("/api/outbound/jobs/1/logs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, []map[string]interface{}{
			{"id": 10, "status": "FAILED", "file_name": "SCB_TEST.txt", "details": "SCB format validation failed: Value Date"},
		})
	})
	mux.HandleFunc("/api/inbound", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"protocol": "sftp", "sftp_port": 2222, "target_dir": "data/inbound"})
	})
	mux.HandleFunc("/api/users/folders", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"user_id": 1, "folders": []string{"to_scb", "to_ptvn", "from_scb"}})
	})
	return httptest.NewServer(mux)
}

func doMCPCall(t *testing.T, handler http.Handler, remoteAddr, token, origin string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestConfigFailClosedValidation(t *testing.T) {
	// Wildcard listen refused by default
	if _, err := New(Config{ListenAddr: "0.0.0.0:9528", BearerToken: testToken}); err == nil {
		t.Errorf("expected error for wildcard bind without AllowWildcard")
	}
	// Short/empty token refused
	if _, err := New(Config{ListenAddr: "127.0.0.1:9528", BearerToken: "short"}); err == nil {
		t.Errorf("expected error for short bearer token")
	}
	// Non-loopback BridgeAPIBase refused (SSRF protection)
	if _, err := New(Config{ListenAddr: "127.0.0.1:9528", BearerToken: testToken, BridgeAPIBase: "http://169.254.169.254"}); err == nil {
		t.Errorf("expected error for non-loopback BridgeAPIBase")
	}
}

func TestSecurityControlsCIDROriginAuthAndLockout(t *testing.T) {
	bridge := newMockBridgeAPI(t, nil)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		BearerToken:   testToken,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()
	pingReq := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	// 1. Disallowed public IP -> 403 Forbidden
	rec := doMCPCall(t, h, "203.0.113.5:55555", testToken, "", pingReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("public IP expected 403, got %d", rec.Code)
	}

	// 2. Tailscale CGNAT IP (100.64.0.0/10) with valid token -> 200 OK
	rec = doMCPCall(t, h, "100.88.12.34:44444", testToken, "", pingReq)
	if rec.Code != http.StatusOK {
		t.Errorf("Tailscale IP expected 200, got %d", rec.Code)
	}

	// 3. Cross-origin browser request -> 403 Forbidden (CSRF defense)
	rec = doMCPCall(t, h, "127.0.0.1:44444", testToken, "https://evil.example", pingReq)
	if rec.Code != http.StatusForbidden {
		t.Errorf("Origin header expected 403, got %d", rec.Code)
	}

	// 4. Oversized body (> 64KB) -> 413
	huge := strings.Repeat("A", MaxRequestBodySize+10)
	rec = doMCPCall(t, h, "127.0.0.1:44444", testToken, "", huge)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body expected 413, got %d", rec.Code)
	}

	// 5. Brute-force lockout after 5 wrong tokens from same Tailscale IP
	attackerIP := "100.99.1.2:12345"
	for i := 0; i < MaxAuthFailures; i++ {
		rec = doMCPCall(t, h, attackerIP, "wrong-token", "", pingReq)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, rec.Code)
		}
	}
	// 6th attempt even with valid token must be locked out (429)
	rec = doMCPCall(t, h, attackerIP, testToken, "", pingReq)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("locked-out IP expected 429, got %d", rec.Code)
	}
}

func TestSecretRedactionAndReadOnlyMode(t *testing.T) {
	triggers := 0
	bridge := newMockBridgeAPI(t, &triggers)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		BearerToken:   testToken,
		AllowActions:  false, // strict Read-Only default
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	// 1. Initialize handshake
	rec := doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ProtocolVersion) {
		t.Fatalf("initialize failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Notification returns 202 Accepted
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted {
		t.Errorf("notification expected 202, got %d", rec.Code)
	}

	// 3. tools/list in read-only mode must NOT expose trigger_outbound_job
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if strings.Contains(rec.Body.String(), "trigger_outbound_job") {
		t.Errorf("read-only mode must not expose trigger_outbound_job")
	}

	// 4. Calling trigger_outbound_job directly in read-only mode must fail without calling Bridge API
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)
	if triggers != 0 {
		t.Fatalf("Bridge API trigger endpoint was called in read-only mode!")
	}
	if !strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Errorf("expected isError:true for disabled action tool, got: %s", rec.Body.String())
	}

	// 5. list_outbound_jobs MUST redact all passwords, SSH keys, and PGP private keys
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_outbound_jobs","arguments":{}}}`)
	body := rec.Body.String()
	for _, secret := range []string{"SUPER_SECRET_PASSWORD_123", "TOP_SECRET_SSH_KEY", "SSH_PASS_999", "TOP_SECRET_PGP", "PGP_PASS_888"} {
		if strings.Contains(body, secret) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked in MCP response!", secret)
		}
	}
	if !strings.Contains(body, "has_ssh_private_key") || !strings.Contains(body, "ctfsservice-uat.se.scb.co.th") {
		t.Errorf("expected redacted metadata in response, got: %s", body)
	}

	// 6. list_sftp_users MUST redact user passwords
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_sftp_users","arguments":{}}}`)
	if strings.Contains(rec.Body.String(), "USER_SECRET_HASH") {
		t.Fatalf("SECURITY VIOLATION: user password leaked in MCP response!")
	}

	// 7. When AllowActions=true, trigger_outbound_job succeeds
	srvActions, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		BearerToken:   testToken,
		AllowActions:  true,
	})
	if err != nil {
		t.Fatalf("New(AllowActions): %v", err)
	}
	rec = doMCPCall(t, srvActions.Handler(), "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)
	var parsed rpcResponse
	if err := json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&parsed); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if triggers != 1 {
		t.Errorf("expected 1 trigger call when AllowActions=true, got %d", triggers)
	}
}

func TestDynamicDBTokensCreateDisableRevoke(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	triggers := 0
	bridge := newMockBridgeAPI(t, &triggers)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		TokenVerifier: db.VerifyMCPToken,
	})
	if err != nil {
		t.Fatalf("New with TokenVerifier: %v", err)
	}
	h := srv.Handler()

	// 1. Create a Read-Only token and an Action token
	roTok, roPlain, err := db.CreateMCPToken("Laptop ReadOnly", false)
	if err != nil {
		t.Fatalf("CreateMCPToken RO: %v", err)
	}
	actTok, actPlain, err := db.CreateMCPToken("Laptop Actions", true)
	if err != nil {
		t.Fatalf("CreateMCPToken Actions: %v", err)
	}

	// 2. Verify plaintext is NOT returned by ListMCPTokens
	listed, err := db.ListMCPTokens()
	if err != nil || len(listed) < 2 {
		t.Fatalf("ListMCPTokens failed: len=%d err=%v", len(listed), err)
	}
	listedJSON, _ := json.Marshal(listed)
	if strings.Contains(string(listedJSON), roPlain) || strings.Contains(string(listedJSON), actPlain) {
		t.Fatalf("SECURITY VIOLATION: plaintext token found in ListMCPTokens output!")
	}

	// 3. Read-Only token can ping, but CANNOT trigger_outbound_job
	rec := doMCPCall(t, h, "127.0.0.1:1111", roPlain, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("RO token ping expected 200, got %d", rec.Code)
	}
	rec = doMCPCall(t, h, "127.0.0.1:1111", roPlain, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)
	if triggers != 0 || !strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("RO token must not be able to trigger job; triggers=%d body=%s", triggers, rec.Body.String())
	}

	// 4. Action token CAN trigger_outbound_job
	rec = doMCPCall(t, h, "127.0.0.1:1111", actPlain, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)
	if rec.Code != http.StatusOK || triggers != 1 {
		t.Fatalf("Action token expected trigger=1, got code=%d triggers=%d", rec.Code, triggers)
	}

	// 5. Disable RO token -> immediately returns 401
	if err := db.SetMCPTokenEnabled(roTok.ID, false); err != nil {
		t.Fatalf("SetMCPTokenEnabled: %v", err)
	}
	rec = doMCPCall(t, h, "127.0.0.1:2222", roPlain, "", `{"jsonrpc":"2.0","id":4,"method":"ping"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled token expected 401, got %d", rec.Code)
	}

	// 6. Delete Action token -> immediately returns 401
	if err := db.DeleteMCPToken(actTok.ID); err != nil {
		t.Fatalf("DeleteMCPToken: %v", err)
	}
	rec = doMCPCall(t, h, "127.0.0.1:3333", actPlain, "", `{"jsonrpc":"2.0","id":5,"method":"ping"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("deleted token expected 401, got %d", rec.Code)
	}
}

func TestExpandedDiagnosticToolsAndSensitiveExclusion(t *testing.T) {
	bridge := newMockBridgeAPI(t, nil)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		BearerToken:   testToken,
		AllowActions:  true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	// 1. Verify tools/list includes diagnostic tools and NEVER exposes sensitive operations
	rec := doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	listBody := rec.Body.String()
	for _, mustHave := range []string{
		"get_bridge_status", "get_inbound_config", "list_audit_logs",
		"get_outbound_job_logs", "get_inbound_pull_job_logs", "get_account_bridge_logs",
		"list_user_folders", "validate_pgp_public_key", "set_job_enabled", "trigger_account_bridge",
	} {
		if !strings.Contains(listBody, `"`+mustHave+`"`) {
			t.Errorf("expected tool %q in tools/list", mustHave)
		}
	}
	var listResp struct {
		Result struct {
			Tools []toolDefinition `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	for _, tool := range listResp.Result.Tools {
		lowerName := strings.ToLower(tool.Name)
		for _, mustForbid := range []string{"password", "token", "license", "seed", "delete_user", "create_user_account"} {
			if strings.Contains(lowerName, mustForbid) {
				t.Errorf("sensitive tool %q must not be exposed via MCP", tool.Name)
			}
		}
	}

	// 2. Call get_outbound_job_logs -> returns SCBBCMHash validation error from mock Bridge API
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_outbound_job_logs","arguments":{"job_id":1,"limit":10}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "SCB format validation failed") {
		t.Errorf("get_outbound_job_logs failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. Call list_user_folders -> returns to_scb, to_ptvn, from_scb
	rec = doMCPCall(t, h, "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_user_folders","arguments":{"user_id":1}}}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "to_scb") {
		t.Errorf("list_user_folders failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMCPOAuth21PKCEFlow(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}
	_, plainTok, err := db.CreateMCPToken("OAuth Test Client", false)
	if err != nil {
		t.Fatalf("CreateMCPToken: %v", err)
	}
	bridge := newMockBridgeAPI(t, nil)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		TokenVerifier: db.VerifyMCPToken,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	// 1. Unauthenticated /mcp returns 401 with resource_metadata WWW-Authenticate header
	rec := doMCPCall(t, h, "100.88.1.2:4444", "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "oauth-protected-resource") {
		t.Fatalf("expected 401 with resource_metadata, got code=%d hdr=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// 2. Discovery endpoints return valid metadata
	for _, ep := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.RemoteAddr = "100.88.1.2:4444"
		req.Host = "100.99.122.125:9528"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, w.Code)
		}
	}

	// 3. /oauth/register rejects non-loopback redirect URI (prevents open redirect / token theft)
	badReg := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"evil","redirect_uris":["https://evil.example/cb"]}`))
	badReg.RemoteAddr = "100.88.1.2:4444"
	wBad := httptest.NewRecorder()
	h.ServeHTTP(wBad, badReg)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-loopback redirect_uri, got %d", wBad.Code)
	}

	// 4. POST /oauth/authorize with valid token + PKCE S256 challenge -> 302 redirect with code
	verifier := "super_secret_pkce_verifier_1234567890_abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	form := url.Values{}
	form.Set("client_id", "oscb_client_test")
	form.Set("redirect_uri", "http://127.0.0.1:54321/callback")
	form.Set("state", "xyz123")
	form.Set("code_challenge", challenge)
	form.Set("code_challenge_method", "S256")
	form.Set("mcp_token", plainTok)

	authReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authReq.RemoteAddr = "100.88.1.2:4444"
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wAuth := httptest.NewRecorder()
	h.ServeHTTP(wAuth, authReq)
	if wAuth.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect from /oauth/authorize, got %d", wAuth.Code)
	}
	loc, err := url.Parse(wAuth.Header().Get("Location"))
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != "xyz123" {
		t.Fatalf("unexpected redirect location: %q", wAuth.Header().Get("Location"))
	}
	code := loc.Query().Get("code")

	// 5. POST /oauth/token with valid code + PKCE verifier -> returns access_token
	tokForm := url.Values{}
	tokForm.Set("grant_type", "authorization_code")
	tokForm.Set("code", code)
	tokForm.Set("redirect_uri", "http://127.0.0.1:54321/callback")
	tokForm.Set("code_verifier", verifier)

	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.RemoteAddr = "100.88.1.2:4444"
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wTok := httptest.NewRecorder()
	h.ServeHTTP(wTok, tokReq)
	if wTok.Code != http.StatusOK || !strings.Contains(wTok.Body.String(), plainTok) {
		t.Fatalf("expected 200 with access_token, got code=%d body=%s", wTok.Code, wTok.Body.String())
	}

	// 6. Replaying the same authorization code must fail (single-use)
	tokReq2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq2.RemoteAddr = "100.88.1.2:4444"
	tokReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wTok2 := httptest.NewRecorder()
	h.ServeHTTP(wTok2, tokReq2)
	if wTok2.Code != http.StatusBadRequest {
		t.Fatalf("replayed code expected 400, got %d", wTok2.Code)
	}
}

func TestMCPAuditLoggingAndPerTokenFilter(t *testing.T) {
	db, err := database.Init(":memory:")
	if err != nil {
		t.Fatalf("database.Init: %v", err)
	}

	triggers := 0
	bridge := newMockBridgeAPI(t, &triggers)
	defer bridge.Close()

	srv, err := New(Config{
		ListenAddr:    "127.0.0.1:9528",
		BridgeAPIBase: bridge.URL,
		TokenVerifier: db.VerifyMCPToken,
		AuditLogger: func(eventType, tokenName, clientIP, toolName, status, details string) {
			_ = db.LogAudit(models.AuditLog{
				EventType: eventType,
				Protocol:  "MCP",
				Username:  tokenName,
				ClientIP:  clientIP,
				FileName:  toolName,
				Status:    status,
				Details:   details,
				Timestamp: time.Now(),
			})
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	_, tokA, err := db.CreateMCPToken("Google Antigravity", false)
	if err != nil {
		t.Fatalf("CreateMCPToken A: %v", err)
	}
	_, tokB, err := db.CreateMCPToken("Other Client", true)
	if err != nil {
		t.Fatalf("CreateMCPToken B: %v", err)
	}

	// Token A: initialize, read tool, denied action
	doMCPCall(t, h, "100.99.122.125:5000", tokA, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"antigravity","version":"1.0"}}}`)
	doMCPCall(t, h, "100.99.122.125:5001", tokA, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_bridge_status","arguments":{}}}`)
	doMCPCall(t, h, "100.99.122.125:5002", tokA, "", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)

	// Token B: action tool
	doMCPCall(t, h, "100.99.122.126:5003", tokB, "", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"trigger_outbound_job","arguments":{"job_id":1}}}`)

	// Query logs only for "Google Antigravity"
	logsA, err := db.GetMCPLogsFiltered(20, "Google Antigravity", "", "", "all", 0)
	if err != nil {
		t.Fatalf("GetMCPLogsFiltered A: %v", err)
	}
	if len(logsA) != 3 {
		t.Fatalf("expected 3 logs for Google Antigravity, got %d: %+v", len(logsA), logsA)
	}
	// Ordered DESC: trigger_outbound_job (DENIED), get_bridge_status (SUCCESS), initialize (SUCCESS)
	if logsA[0].EventType != "MCP_ACTION" || logsA[0].FileName != "trigger_outbound_job" || logsA[0].Status != "DENIED" {
		t.Fatalf("unexpected log[0]: %+v", logsA[0])
	}
	if logsA[1].EventType != "MCP_TOOL" || logsA[1].FileName != "get_bridge_status" || logsA[1].Status != "SUCCESS" {
		t.Fatalf("unexpected log[1]: %+v", logsA[1])
	}
	if logsA[2].EventType != "MCP_CONNECT" || logsA[2].FileName != "initialize" || logsA[2].Status != "SUCCESS" {
		t.Fatalf("unexpected log[2]: %+v", logsA[2])
	}

	// Filter by event_type = MCP_TOOL and search by tool name
	count, err := db.CountMCPLogsFiltered("Google Antigravity", "MCP_TOOL", "get_bridge_status", "tool")
	if err != nil || count != 1 {
		t.Fatalf("expected count=1 for MCP_TOOL get_bridge_status, got count=%d err=%v", count, err)
	}
}

func TestSafeJobSettingsUpdatePreservesSecrets(t *testing.T) {
	var savedJob map[string]interface{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/outbound/jobs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, []map[string]interface{}{
				{
					"id":                         1,
					"name":                       "SCB UAT",
					"file_pattern":               "*.*",
					"remote_password":            "ORIGINAL-SECRET-PASS",
					"pgp_signer_private_key":     "ORIGINAL-PRIV-KEY",
					"scb_hash_enabled":           false,
					"pgp_file_extension":         ".pgp",
					"auto_generate_control_file": false,
				},
			})
			return
		}
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&savedJob)
			writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
			return
		}
	})
	bridge := httptest.NewServer(mux)
	defer bridge.Close()

	// 1. Read-Only server must deny update_outbound_job_settings
	srvRO, err := New(Config{ListenAddr: "127.0.0.1:9528", BridgeAPIBase: bridge.URL, BearerToken: testToken, AllowActions: false})
	if err != nil {
		t.Fatalf("New RO: %v", err)
	}
	rec := doMCPCall(t, srvRO.Handler(), "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_outbound_job_settings","arguments":{"job_id":1,"file_pattern":"*.txt"}}}`)
	if !strings.Contains(rec.Body.String(), `"isError":true`) || savedJob != nil {
		t.Fatalf("RO token must not update job settings: body=%s", rec.Body.String())
	}

	// 2. Action-enabled server updates allowed fields ONLY and preserves secrets untouched
	srvAct, err := New(Config{ListenAddr: "127.0.0.1:9528", BridgeAPIBase: bridge.URL, BearerToken: testToken, AllowActions: true})
	if err != nil {
		t.Fatalf("New Act: %v", err)
	}
	rec = doMCPCall(t, srvAct.Handler(), "127.0.0.1:1111", testToken, "", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"update_outbound_job_settings","arguments":{"job_id":1,"file_pattern":"*.txt","scb_hash_enabled":true,"pgp_file_extension":".gpg","auto_generate_control_file":true,"remote_password":"HACKED","pgp_signer_private_key":"HACKED"}}}`)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"isError":true`) {
		t.Fatalf("expected success, got code=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ORIGINAL-SECRET-PASS") || strings.Contains(rec.Body.String(), "ORIGINAL-PRIV-KEY") {
		t.Fatalf("SECURITY VIOLATION: secret leaked in update response: %s", rec.Body.String())
	}
	if savedJob == nil {
		t.Fatalf("expected bridge POST to be called")
	}
	if savedJob["file_pattern"] != "*.txt" || savedJob["scb_hash_enabled"] != true || savedJob["pgp_file_extension"] != ".gpg" || savedJob["auto_generate_control_file"] != true {
		t.Fatalf("expected allowed fields updated, got %+v", savedJob)
	}
	if savedJob["remote_password"] != "ORIGINAL-SECRET-PASS" || savedJob["pgp_signer_private_key"] != "ORIGINAL-PRIV-KEY" {
		t.Fatalf("SECURITY VIOLATION: secrets were modified! got %+v", savedJob)
	}
}
