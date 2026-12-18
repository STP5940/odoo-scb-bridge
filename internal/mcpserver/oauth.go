package mcpserver

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type oauthAuthCode struct {
	token         string
	redirectURI   string
	clientID      string
	codeChallenge string
	expiresAt     time.Time
}

func (s *Server) registerOAuthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/.well-known/oauth-protected-resource", s.withSecurityHeaders(s.withCIDROnly(s.handleProtectedResourceMetadata)))
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", s.withSecurityHeaders(s.withCIDROnly(s.handleProtectedResourceMetadata)))
	mux.HandleFunc("/.well-known/oauth-authorization-server", s.withSecurityHeaders(s.withCIDROnly(s.handleAuthServerMetadata)))
	mux.HandleFunc("/oauth/register", s.withSecurityHeaders(s.withCIDROnly(s.handleOAuthRegister)))
	mux.HandleFunc("/oauth/authorize", s.withSecurityHeaders(s.withCIDROnly(s.handleOAuthAuthorize)))
	mux.HandleFunc("/oauth/token", s.withSecurityHeaders(s.withCIDROnly(s.handleOAuthToken)))
}

func (s *Server) withCIDROnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientIP := extractClientIP(r.RemoteAddr)
		if clientIP == nil || !s.isIPAllowed(clientIP) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "127.0.0.1:9528"
	}
	return scheme + "://" + host
}

func (s *Server) wwwAuthenticateHeader(r *http.Request) string {
	return fmt.Sprintf(`Bearer realm="odoo-scb-bridge-mcp", resource_metadata="%s/.well-known/oauth-protected-resource"`, requestBaseURL(r))
}

func (s *Server) handleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	base := requestBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"resource":                 base + "/mcp",
		"authorization_servers":    []string{base},
		"bearer_methods_supported": []string{"header"},
	})
}

func (s *Server) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	base := requestBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"issuer":                                base,
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"registration_endpoint":                 base + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
	})
}

func (s *Server) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)

	// Only allow loopback redirect URIs for security
	for _, uri := range req.RedirectURIs {
		if !isSafeRedirectURI(uri) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_redirect_uri", "error_description": "only loopback redirect URIs are permitted"})
			return
		}
	}

	b := make([]byte, 16)
	_, _ = rand.Read(b)
	clientID := "oscb_client_" + hex.EncodeToString(b)

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"client_id":                  clientID,
		"client_name":                req.ClientName,
		"redirect_uris":              req.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
	})
}

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		q := r.URL.Query()
		redirectURI := q.Get("redirect_uri")
		if !isSafeRedirectURI(redirectURI) {
			http.Error(w, "Invalid redirect_uri (only localhost/127.0.0.1 callbacks are permitted)", http.StatusBadRequest)
			return
		}
		renderAuthorizePage(w, authorizePageData{
			ClientID:            q.Get("client_id"),
			RedirectURI:         redirectURI,
			State:               q.Get("state"),
			CodeChallenge:       q.Get("code_challenge"),
			CodeChallengeMethod: q.Get("code_challenge_method"),
		})
		return
	}

	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		clientIP := extractClientIP(r.RemoteAddr)
		ipKey := ""
		if clientIP != nil {
			ipKey = clientIP.String()
		}
		if ipKey != "" && s.isLockedOut(ipKey) {
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
			return
		}

		redirectURI := r.FormValue("redirect_uri")
		clientID := r.FormValue("client_id")
		state := r.FormValue("state")
		codeChallenge := r.FormValue("code_challenge")
		codeChallengeMethod := r.FormValue("code_challenge_method")
		presentedToken := strings.TrimSpace(r.FormValue("mcp_token"))

		if !isSafeRedirectURI(redirectURI) {
			http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
			return
		}

		valid, _, _ := s.verifyToken(presentedToken)
		if !valid {
			if ipKey != "" {
				s.recordAuthFailure(ipKey)
			}
			renderAuthorizePage(w, authorizePageData{
				ClientID:            clientID,
				RedirectURI:         redirectURI,
				State:               state,
				CodeChallenge:       codeChallenge,
				CodeChallengeMethod: codeChallengeMethod,
				ErrorMsg:            "Token ไม่ถูกต้องหรือถูกปิดใช้งานแล้ว กรุณาตรวจสอบ Token จากแอป Odoo SCB Bridge Monitor",
			})
			return
		}
		if ipKey != "" {
			s.resetAuthFailures(ipKey)
		}

		codeBytes := make([]byte, 32)
		_, _ = rand.Read(codeBytes)
		code := hex.EncodeToString(codeBytes)

		s.oauthMu.Lock()
		now := time.Now()
		for k, v := range s.oauthCodes {
			if now.After(v.expiresAt) {
				delete(s.oauthCodes, k)
			}
		}
		s.oauthCodes[code] = oauthAuthCode{
			token:         presentedToken,
			redirectURI:   redirectURI,
			clientID:      clientID,
			codeChallenge: codeChallenge,
			expiresAt:     now.Add(2 * time.Minute),
		}
		s.oauthMu.Unlock()

		u, err := url.Parse(redirectURI)
		if err != nil {
			http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
			return
		}
		qp := u.Query()
		qp.Set("code", code)
		if state != "" {
			qp.Set("state", state)
		}
		u.RawQuery = qp.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	grantType := r.FormValue("grant_type")
	if grantType != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	redirectURI := r.FormValue("redirect_uri")
	codeVerifier := r.FormValue("code_verifier")

	s.oauthMu.Lock()
	entry, ok := s.oauthCodes[code]
	delete(s.oauthCodes, code) // single-use code
	s.oauthMu.Unlock()

	if !ok || time.Now().After(entry.expiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "authorization code expired or invalid"})
		return
	}
	if entry.redirectURI != "" && redirectURI != "" && entry.redirectURI != redirectURI {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "redirect_uri mismatch"})
		return
	}
	if entry.codeChallenge != "" {
		sum := sha256.Sum256([]byte(codeVerifier))
		computed := base64.RawURLEncoding.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(entry.codeChallenge)) != 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
			return
		}
	}

	// Re-verify token is still active in DB
	valid, _, _ := s.verifyToken(entry.token)
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "token has been revoked"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"access_token": entry.token,
		"token_type":   "Bearer",
		"expires_in":   31536000,
	})
}

func isSafeRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

type authorizePageData struct {
	ClientID            string
	RedirectURI         string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	ErrorMsg            string
}

func renderAuthorizePage(w http.ResponseWriter, d authorizePageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	errHTML := ""
	if d.ErrorMsg != "" {
		errHTML = fmt.Sprintf(`<div class="err">%s</div>`, html.EscapeString(d.ErrorMsg))
	}
	page := fmt.Sprintf(`<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Odoo SCB Bridge — ยืนยันตัวตน MCP</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 28px; width: 100%%; max-width: 440px; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }
  h1 { font-size: 18px; margin: 0 0 6px; color: #fff; }
  p { font-size: 13px; color: #94a3b8; margin: 0 0 18px; line-height: 1.5; }
  label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
  input[type=password] { width: 100%%; box-sizing: border-box; padding: 11px 12px; border-radius: 10px; border: 1px solid #475569; background: #0f172a; color: #fff; font-family: monospace; font-size: 13px; margin-bottom: 14px; }
  button { width: 100%%; padding: 11px; border: 0; border-radius: 10px; background: #22c55e; color: #052e16; font-weight: 700; font-size: 13px; cursor: pointer; }
  button:hover { background: #4ade80; }
  .err { background: rgba(244,63,94,0.15); border: 1px solid rgba(244,63,94,0.4); color: #fda4af; padding: 10px 12px; border-radius: 10px; font-size: 12px; margin-bottom: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>Odoo SCB Bridge — MCP Auth</h1>
    <p>วาง <strong>Bearer Token</strong> ที่สร้างจากแอป <em>Odoo SCB Bridge Monitor</em> (เมนู ตั้งค่า &rarr; AI / Remote MCP Server) เพื่อยืนยันตัวตนให้ AI Client เชื่อมต่อ</p>
    %s
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="%s">
      <input type="hidden" name="redirect_uri" value="%s">
      <input type="hidden" name="state" value="%s">
      <input type="hidden" name="code_challenge" value="%s">
      <input type="hidden" name="code_challenge_method" value="%s">
      <label for="mcp_token">MCP Bearer Token</label>
      <input id="mcp_token" name="mcp_token" type="password" placeholder="oscb_mcp_..." required autofocus>
      <button type="submit">ยืนยันการเชื่อมต่อ (Authorize)</button>
    </form>
  </div>
</body>
</html>`,
		errHTML,
		html.EscapeString(d.ClientID),
		html.EscapeString(d.RedirectURI),
		html.EscapeString(d.State),
		html.EscapeString(d.CodeChallenge),
		html.EscapeString(d.CodeChallengeMethod),
	)
	_, _ = w.Write([]byte(page))
}
