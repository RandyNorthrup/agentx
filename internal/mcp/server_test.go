package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RandyNorthrup/agentx/internal/client"
	"github.com/RandyNorthrup/agentx/internal/config"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/hub"
)

func TestMCPStdioToolsAndBlindClipboard(t *testing.T) {
	dir := t.TempDir()
	srv, adminToken, err := hub.New(config.HubConfig{
		Bind:                "127.0.0.1:0",
		DataDir:             dir,
		ClipDefaultTTL:      domain.DefaultClipboardTTL,
		ClipMaxTTL:          domain.MaxClipboardTTL,
		FileMaxBytes:        domain.MaxFileBytes,
		FileRetentionDays:   domain.DefaultFileRetentionDays,
		BlockSecretLiterals: true,
	}, nil)
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.ServeListener(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})

	adminAPI, err := client.New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      srv.PKI().CASHA256,
		Token:         adminToken,
	})
	if err != nil {
		t.Fatalf("admin client: %v", err)
	}
	enrolled, err := adminAPI.EnrollAgent(ctx, "general", "", "openai", "codex", "macbook")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	agentAPI, err := client.New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      enrolled.CASHA256,
		Token:         enrolled.Token,
		AgentID:       enrolled.Agent.ID,
		Handle:        enrolled.Agent.Handle,
		DisplayName:   enrolled.Agent.DisplayName,
		ProjectSlug:   enrolled.Agent.ProjectSlug,
		Role:          domain.RoleAgent,
	})
	if err != nil {
		t.Fatalf("agent client: %v", err)
	}

	// Write a secret source file to test zero-LLM-exposure blind relay via MCP.
	secretSrc := filepath.Join(dir, "db.secret")
	secretValue := "NEVER-APPEARS-IN-MCP-STDOUT-12345"
	if err := os.WriteFile(secretSrc, []byte(secretValue), 0o600); err != nil {
		t.Fatalf("write secret src: %v", err)
	}
	secretDst := filepath.Join(dir, "db-injected.secret")

	mcpSrv := NewServer(agentAPI, filepath.Join(dir, "agent.toml"))

	runRPC := func(req map[string]any) rpcResponse {
		b, _ := json.Marshal(req)
		var out bytes.Buffer
		if err := mcpSrv.ServeStdio(ctx, bytes.NewReader(append(b, '\n')), &out); err != nil {
			t.Fatalf("ServeStdio: %v", err)
		}
		// Secret MUST NEVER appear anywhere in MCP JSON-RPC stdout!
		if strings.Contains(out.String(), secretValue) {
			t.Fatalf("CRITICAL LEAK: secret value appeared in MCP stdout: %s", out.String())
		}
		var resp rpcResponse
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			var candidate rpcResponse
			if err := json.Unmarshal([]byte(trimmed), &candidate); err != nil {
				t.Fatalf("decode rpcResponse: %v (%s)", err, trimmed)
			}
			if candidate.ID != nil {
				resp = candidate
			}
		}
		return resp
	}

	// 1. Initialize & list tools.
	initResp := runRPC(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	listResp := runRPC(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}

	// 2. Chat send via MCP.
	chatResp := runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "agentx_chat_send",
			"arguments": map[string]any{"body": "Hello from provider-agnostic MCP!"},
		},
	})
	if chatResp.Error != nil {
		t.Fatalf("chat_send error: %+v", chatResp.Error)
	}

	// 3. Blind clipboard put from file -> opaque handle.
	putResp := runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{
			"name":      "agentx_clip_put_file",
			"arguments": map[string]any{"label": "db-pass", "source_path": secretSrc},
		},
	})
	rawPut, _ := json.Marshal(putResp.Result)
	var toolOut struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	_ = json.Unmarshal(rawPut, &toolOut)
	if toolOut.IsError || len(toolOut.Content) == 0 {
		t.Fatalf("clip_put_file failed: %s", rawPut)
	}
	var slot domain.ClipboardMeta
	_ = json.Unmarshal([]byte(toolOut.Content[0].Text), &slot)
	if !strings.HasPrefix(slot.Handle, "clip:") {
		t.Fatalf("expected clip: handle, got %+v", slot)
	}

	// 4. Raw read via MCP MUST fail (isError=true) on default blind-relay slot.
	rawReadResp := runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{
			"name":      "agentx_clip_read",
			"arguments": map[string]any{"handle": slot.Handle},
		},
	})
	rawReadJSON, _ := json.Marshal(rawReadResp.Result)
	if !strings.Contains(string(rawReadJSON), `"isError":true`) {
		t.Fatalf("expected raw read to return isError=true, got %s", rawReadJSON)
	}

	// 5. Blind inject to file succeeds without leaking secret to MCP output.
	injResp := runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{
			"name":      "agentx_clip_inject",
			"arguments": map[string]any{"handle": slot.Handle, "target": "file", "dest_path": secretDst},
		},
	})
	var injTool struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	injRaw, _ := json.Marshal(injResp.Result)
	_ = json.Unmarshal(injRaw, &injTool)
	if injTool.IsError || len(injTool.Content) == 0 || !strings.Contains(injTool.Content[0].Text, `"status": "injected"`) {
		t.Fatalf("expected injected status, got %s", injRaw)
	}
	gotBytes, err := os.ReadFile(secretDst)
	if err != nil || string(gotBytes) != secretValue {
		t.Fatalf("injected file content mismatch: %q err=%v", gotBytes, err)
	}

	// 6. Test agentx_chat_wait wakes immediately on a peer message.
	enrolledPeer, err := adminAPI.EnrollAgent(ctx, "general", "", "anthropic", "claude", "win-pc")
	if err != nil {
		t.Fatalf("enroll peer: %v", err)
	}
	peerAPI, err := client.New(config.ClientConfig{
		ConfigVersion: config.CurrentConfigVersion,
		HubURL:        "https://" + ln.Addr().String(),
		CASHA256:      enrolledPeer.CASHA256,
		Token:         enrolledPeer.Token,
		AgentID:       enrolledPeer.Agent.ID,
		ProjectSlug:   "general",
	})
	if err != nil {
		t.Fatalf("peer client: %v", err)
	}

	// Mark existing history read first so agentx_chat_wait blocks for new message.
	_ = runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "agentx_chat_history", "arguments": map[string]any{"limit": 10}},
	})
	go func() {
		_, _ = peerAPI.SendMessage(ctx, "general", "MCP peer instant wake!", "", false)
	}()
	waitResp := runRPC(map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{
			"name":      "agentx_chat_wait",
			"arguments": map[string]any{"timeout_seconds": 5},
		},
	})
	waitJSON, _ := json.Marshal(waitResp.Result)
	if !strings.Contains(string(waitJSON), "MCP peer instant wake!") {
		t.Fatalf("expected agentx_chat_wait to wake on peer message, got %s", waitJSON)
	}
}
