package mcpserver

import (
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"odoo-scb-bridge/internal/appversion"
	"odoo-scb-bridge/internal/database"
	"odoo-scb-bridge/internal/models"
)

// Manager controls the lifecycle of the embedded MCP server inside bridge_service.exe.
type Manager struct {
	db            *database.DB
	bridgeAPIBase string

	mu        sync.Mutex
	server    *Server
	running   bool
	lastError string
}

func NewManager(db *database.DB, bridgeAPIBase string) *Manager {
	if strings.TrimSpace(bridgeAPIBase) == "" {
		bridgeAPIBase = "http://127.0.0.1:9527"
	}
	return &Manager{
		db:            db,
		bridgeAPIBase: bridgeAPIBase,
	}
}

// StartIfEnabled reads mcp_settings from SQLite and starts the MCP server if enabled.
func (m *Manager) StartIfEnabled() error {
	settings, err := m.db.GetMCPSettings()
	if err != nil {
		return err
	}
	if !settings.Enabled {
		m.Stop()
		return nil
	}
	return m.Restart()
}

// Restart stops any running MCP server and starts a new one using the latest DB settings.
func (m *Manager) Restart() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.server != nil {
		_ = m.server.Stop()
		m.server = nil
		m.running = false
	}

	settings, err := m.db.GetMCPSettings()
	if err != nil {
		m.lastError = err.Error()
		return err
	}
	if !settings.Enabled {
		m.lastError = ""
		return nil
	}

	srv, err := New(Config{
		ListenAddr:    settings.ListenAddr,
		BridgeAPIBase: m.bridgeAPIBase,
		TokenVerifier: m.db.VerifyMCPToken,
		AuditLogger: func(eventType, tokenName, clientIP, toolName, status, details string) {
			_ = m.db.LogAudit(models.AuditLog{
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
		AllowedCIDRs: strings.Split(settings.AllowedCIDRs, ","),
		AllowActions: settings.AllowActions,
		Version:      appversion.Current,
	})
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	// Verify we can bind the listener synchronously so UI gets immediate error feedback
	ln, err := net.Listen("tcp", settings.ListenAddr)
	if err != nil {
		m.lastError = err.Error()
		return err
	}

	srv.srv = &http.Server{
		Addr:    settings.ListenAddr,
		Handler: srv.Handler(),
	}
	m.server = srv
	m.running = true
	m.lastError = ""

	go func(s *Server, l net.Listener) {
		log.Printf("[MCP] Embedded server listening on %s", s.cfg.ListenAddr)
		if serveErr := s.srv.Serve(l); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[MCP] Embedded server error: %v", serveErr)
			m.mu.Lock()
			if m.server == s {
				m.running = false
				m.lastError = serveErr.Error()
			}
			m.mu.Unlock()
		}
	}(srv, ln)

	return nil
}

// Stop shuts down the embedded MCP server if running.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.server != nil {
		_ = m.server.Stop()
		m.server = nil
	}
	m.running = false
}

// Status returns whether the embedded MCP server is currently listening and its last error (if any).
func (m *Manager) Status() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running, m.lastError
}

// DetectTailscaleIPs returns active IPv4 addresses in the Tailscale CGNAT range (100.64.0.0/10).
func DetectTailscaleIPs() []string {
	_, tsNet, _ := net.ParseCIDR("100.64.0.0/10")
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip4 := ip.To4(); ip4 != nil && tsNet.Contains(ip4) {
				ips = append(ips, ip4.String())
			}
		}
	}
	return ips
}
