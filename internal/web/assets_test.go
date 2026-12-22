package web

import (
	"strings"
	"testing"
)

func TestAssetServesEmbeddedUIResources(t *testing.T) {
	cases := map[string]string{
		"ui.html": "text/html; charset=utf-8",
		"ui.js":   "text/javascript; charset=utf-8",
		"ui.css":  "text/css; charset=utf-8",
	}
	for name, wantType := range cases {
		body, contentType, ok := Asset(name)
		if !ok {
			t.Fatalf("Asset(%q) not found", name)
		}
		if contentType != wantType {
			t.Errorf("Asset(%q) contentType = %q, want %q", name, contentType, wantType)
		}
		if len(body) == 0 {
			t.Errorf("Asset(%q) returned empty content", name)
		}
	}
}

func TestAssetRejectsUnknownNames(t *testing.T) {
	for _, name := range []string{"", "nope", "../ui.html", "internal/web/ui.html", "ui.html.bak"} {
		if _, _, ok := Asset(name); ok {
			t.Errorf("Asset(%q) unexpectedly resolved", name)
		}
	}
}

func TestUIDocumentStaysCSPCompatible(t *testing.T) {
	body, _, ok := Asset("ui.html")
	if !ok {
		t.Fatal("ui.html not found")
	}
	html := string(body)
	for _, forbidden := range []string{"<style", " onclick=", " onload=", " onerror=", "javascript:"} {
		if strings.Contains(html, forbidden) {
			t.Errorf("ui.html must not contain %q", forbidden)
		}
	}
	for _, required := range []string{`href="./ui.css"`, `src="./ui.js" defer`} {
		if !strings.Contains(html, required) {
			t.Errorf("ui.html must contain %q", required)
		}
	}
	if !strings.Contains(html, "cliproxyapi-concurrency-limit") {
		t.Error("ui.html missing plugin ID")
	}
}
