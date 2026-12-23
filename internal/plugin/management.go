package plugin

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/fengwk/cliproxyapi-concurrency-limit/internal/web"
)

const (
	routesPrefix   = "/plugins/" + PluginID
	usageRoute     = routesPrefix + "/usage"
	managementPath = "/v0/management"
	resourcePath   = "/v0/resource/plugins/" + PluginID
)

// managementRegistration declares the plugin-owned Management API and resource
// routes: one JSON usage endpoint plus the public /ui page and its assets.
func managementRegistration() managementRegistrationResponse {
	return managementRegistrationResponse{
		Routes: []pluginapi.ManagementRoute{
			{Method: http.MethodGet, Path: usageRoute, Description: "Per-auth concurrency limits and live in-use slots."},
		},
		Resources: []pluginapi.ResourceRoute{
			{Path: "/ui", Menu: PluginName, Description: PluginName + " management UI."},
			{Path: "/ui.js", Description: PluginName + " management UI script."},
			{Path: "/ui.css", Description: PluginName + " management UI styles."},
		},
	}
}

type managementRegistrationResponse struct {
	Routes    []pluginapi.ManagementRoute `json:"routes"`
	Resources []pluginapi.ResourceRoute   `json:"resources"`
}

type managementRequest struct {
	pluginapi.ManagementRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

func (m *Manager) handleManagement(request []byte) ([]byte, error) {
	var req managementRequest
	if err := json.Unmarshal(request, &req); err != nil {
		return errorEnvelope("invalid_request", "malformed management request", http.StatusBadRequest)
	}
	path := strings.TrimSpace(req.Path)
	switch {
	case req.Method == http.MethodGet && path == managementPath+usageRoute:
		return m.usageResponse()
	case req.Method == http.MethodGet && path == resourcePath+"/ui":
		return resourceResponse("ui.html")
	case req.Method == http.MethodGet && path == resourcePath+"/ui.js":
		return resourceResponse("ui.js")
	case req.Method == http.MethodGet && path == resourcePath+"/ui.css":
		return resourceResponse("ui.css")
	default:
		return managementJSON(http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

// authUsage is one credential row in the usage payload. It never carries
// credentials, file paths or API keys.
type authUsage struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Provider string `json:"provider"`
	// Configured marks an API key from config.yaml (an "AI provider" in CPA's UI).
	Configured bool   `json:"configured,omitempty"`
	Effective  Limits `json:"effective"`
	Level      string `json:"level"`
	InUse      Limits `json:"in_use"`
}

type providerGroup struct {
	Provider string      `json:"provider"`
	Auths    []authUsage `json:"auths"`
}

type usagePayload struct {
	Auths  []authUsage     `json:"auths"`
	Groups []providerGroup `json:"groups"`
	Stale  []string        `json:"stale_auth_ids"`
	ListOK bool            `json:"auth_list_ok"`
	Config configSnapshot  `json:"config"`
}

// usageResponse renders the read-only management view: every live credential
// grouped by provider with its effective limits, the level that supplied them,
// and the current in-use slot tally. It opportunistically refreshes the
// credential metadata cache before answering.
func (m *Manager) usageResponse() ([]byte, error) {
	if m != nil && m.bridge != nil {
		// The usage endpoint is a natural moment to refresh the provider cache.
		m.forceRefreshAuths()
	}
	cfg := m.config()
	entries, inUse, listOK := m.authSnapshot()

	auths := make([]authUsage, 0, len(entries))
	known := make(map[string]bool, len(entries))
	groups := map[string]*providerGroup{}
	listsConfigAuths := false

	for _, entry := range entries {
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			id = strings.TrimSpace(entry.Name)
		}
		if id == "" {
			continue
		}
		known[id] = true
		if configAuthProvider(id) != "" {
			listsConfigAuths = true
		}
		provider := strings.TrimSpace(entry.Provider)
		lim, level := cfg.Resolve(id, provider)
		row := authUsage{
			ID:         id,
			Label:      displayLabel(entry),
			Provider:   provider,
			Configured: configAuthProvider(id) != "",
			Effective:  lim,
			Level:      level,
			InUse:      inUse[id],
		}
		auths = append(auths, row)
		group := groups[provider]
		if group == nil {
			group = &providerGroup{Provider: provider}
			groups[provider] = group
		}
		group.Auths = append(group.Auths, row)
	}

	// Providers with limits stay editable even when no credential is listed.
	for provider := range cfg.Providers {
		if groups[provider] == nil {
			groups[provider] = &providerGroup{Provider: provider, Auths: []authUsage{}}
		}
	}

	// A failed listing cannot prove that a configured credential is gone, and
	// hosts before v8.1.34 never list config.yaml API keys.
	stale := make([]string, 0)
	if listOK {
		for _, id := range sortedKeys(cfg.Auths) {
			if !known[id] && (listsConfigAuths || configAuthProvider(id) == "") {
				stale = append(stale, id)
			}
		}
	}

	orderedGroups := make([]providerGroup, 0, len(groups))
	for _, provider := range sortedKeys(groups) {
		orderedGroups = append(orderedGroups, *groups[provider])
	}

	payload := usagePayload{
		Auths:  auths,
		Groups: orderedGroups,
		Stale:  stale,
		ListOK: listOK,
		Config: cfg.snapshot(),
	}
	return managementJSON(http.StatusOK, payload)
}

func displayLabel(entry pluginapi.HostAuthFileEntry) string {
	// CPA labels config.yaml keys "<provider>-apikey" and does not expose the
	// configured name, so the upstream host is what tells them apart.
	if configAuthProvider(entry.ID) != "" && strings.HasSuffix(entry.Label, "-apikey") {
		if parsed, err := url.Parse(strings.TrimSpace(entry.BaseURL)); err == nil && parsed.Host != "" {
			return parsed.Host
		}
	}
	for _, candidate := range []string{entry.Label, entry.Email, entry.Name, entry.ID} {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func resourceResponse(name string) ([]byte, error) {
	body, contentType, ok := web.Asset(name)
	if !ok {
		return managementRaw(http.StatusNotFound, "text/plain; charset=utf-8", []byte("not found"))
	}
	headers := http.Header{}
	headers.Set("Content-Type", contentType)
	// CPA embeds plugin pages in a same-origin iframe; other origins stay blocked.
	headers.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Cache-Control", "no-store")
	headers.Set("Referrer-Policy", "no-referrer")
	return okEnvelope(pluginapi.ManagementResponse{StatusCode: http.StatusOK, Headers: headers, Body: body})
}

func managementRaw(status int, contentType string, body []byte) ([]byte, error) {
	headers := http.Header{}
	headers.Set("Content-Type", contentType)
	return okEnvelope(pluginapi.ManagementResponse{StatusCode: status, Headers: headers, Body: body})
}

func managementJSON(status int, payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return managementRaw(http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("internal error"))
	}
	return managementRaw(status, "application/json; charset=utf-8", body)
}
