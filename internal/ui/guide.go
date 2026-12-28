package ui

import (
	_ "embed"
	"net/http"
)

//go:embed agent_guide.md
var AgentGuideMarkdown string

// GuideHandler serves the plain-text agent self-install & API guide at /llms.txt and /api/v1/agent-guide.
func GuideHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(AgentGuideMarkdown))
	})
}
