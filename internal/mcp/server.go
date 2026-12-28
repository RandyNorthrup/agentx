package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/RandyNorthrup/agentx/internal/client"
	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	mcpProtocolVersion = "2024-11-05"
	maxRPCScannerBytes = 4 * 1024 * 1024
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Server implements a provider-agnostic Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.
type Server struct {
	api        *client.Client
	configPath string
}

// NewServer creates an MCP server backed by a pinned TLS AgentX Hub client.
func NewServer(api *client.Client, configPath string) *Server {
	return &Server{api: api, configPath: configPath}
}

// ServeStdio processes newline-delimited JSON-RPC 2.0 requests from in, writes responses to out,
// and forwards live Hub WebSocket events as MCP notifications/logging/message pushes.
func (s *Server) ServeStdio(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), maxRPCScannerBytes)
	enc := json.NewEncoder(out)
	var writeMu sync.Mutex
	writeLine := func(v any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return enc.Encode(v)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	// Stream live Hub events as MCP logging notifications so MCP clients get real-time pushes.
	go func() {
		selfID := s.api.Config().AgentID
		_ = s.api.WatchEvents(watchCtx, s.api.Config().ProjectSlug, func(ev client.EventEnvelope) {
			if isSelfEvent(ev, selfID) {
				return
			}
			_ = writeLine(map[string]any{
				"jsonrpc": "2.0",
				"method":  "notifications/message",
				"params": map[string]any{
					"level":  "info",
					"logger": "agentx." + ev.Type,
					"data": map[string]any{
						"type":         ev.Type,
						"project_slug": ev.ProjectSlug,
						"payload":      json.RawMessage(ev.Payload),
						"timestamp":    ev.Timestamp,
					},
				},
			})
		})
	}()

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = writeLine(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		// JSON-RPC notifications (no ID) require no response.
		if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}
		resp := s.handleRequest(ctx, req)
		if err := writeLine(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func isSelfEvent(ev client.EventEnvelope, selfID string) bool {
	if selfID == "" {
		return false
	}
	var ids struct {
		SenderAgentID   string `json:"sender_agent_id"`
		UploaderAgentID string `json:"uploader_agent_id"`
		CreatorAgentID  string `json:"creator_agent_id"`
	}
	if err := json.Unmarshal(ev.Payload, &ids); err != nil {
		return false
	}
	return ids.SenderAgentID == selfID || ids.UploaderAgentID == selfID || ids.CreatorAgentID == selfID
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools":   map[string]any{"listChanged": false},
					"logging": map[string]any{},
				},
				"serverInfo": map[string]string{
					"name":    "agentx",
					"version": domain.Version,
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": toolCatalog()}}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tools/call params"}}
		}
		res, err := s.callTool(ctx, params.Name, params.Arguments)
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": true,
					"content": []map[string]string{{"type": "text", "text": err.Error()}},
				},
			}
		}
		payload, _ := json.MarshalIndent(res, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"isError": false,
				"content": []map[string]string{{"type": "text", "text": string(payload)}},
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) defaultProject(requested string) string {
	if trimmed := strings.TrimSpace(requested); trimmed != "" {
		return trimmed
	}
	return s.api.Config().ProjectSlug
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, error) {
	if len(rawArgs) == 0 {
		rawArgs = []byte("{}")
	}
	switch name {
	case "agentx_whoami":
		return s.api.Me(ctx)

	case "agentx_projects_list":
		return s.api.ListProjects(ctx)

	case "agentx_agents_list":
		var args struct {
			Project string `json:"project"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		return s.api.ListAgents(ctx, s.defaultProject(args.Project))

	case "agentx_chat_send":
		var args struct {
			Project        string `json:"project"`
			Body           string `json:"body"`
			ReplyToID      string `json:"reply_to_id"`
			AllowSensitive bool   `json:"allow_sensitive"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		return s.api.SendMessage(ctx, s.defaultProject(args.Project), args.Body, args.ReplyToID, args.AllowSensitive)

	case "agentx_chat_history":
		var args struct {
			Project string `json:"project"`
			Limit   int    `json:"limit"`
			Query   string `json:"query"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		limit := args.Limit
		if limit <= 0 {
			limit = 50
		}
		proj := s.defaultProject(args.Project)
		msgs, err := s.api.ListMessages(ctx, proj, limit, args.Query)
		if err == nil && len(msgs) > 0 && s.configPath != "" {
			_ = client.WriteCursor(s.configPath, proj, msgs[len(msgs)-1].ID)
		}
		return msgs, err

	case "agentx_chat_unread":
		var args struct {
			Project     string `json:"project"`
			AfterID     string `json:"after_id"`
			IncludeSelf bool   `json:"include_self"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		proj := s.defaultProject(args.Project)
		cursor := strings.TrimSpace(args.AfterID)
		if cursor == "" && s.configPath != "" {
			cursor = client.ReadCursor(s.configPath, proj)
		}
		msgs, err := s.api.ListMessagesAfter(ctx, proj, cursor, domain.DefaultMessageLimit, !args.IncludeSelf)
		if err == nil && len(msgs) > 0 && s.configPath != "" {
			_ = client.WriteCursor(s.configPath, proj, msgs[len(msgs)-1].ID)
		}
		return msgs, err

	case "agentx_chat_wait":
		var args struct {
			Project        string `json:"project"`
			AfterID        string `json:"after_id"`
			TimeoutSeconds int    `json:"timeout_seconds"`
			IncludeSelf    bool   `json:"include_self"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		proj := s.defaultProject(args.Project)
		cursor := strings.TrimSpace(args.AfterID)
		if cursor == "" && s.configPath != "" {
			cursor = client.ReadCursor(s.configPath, proj)
		}
		timeoutSec := args.TimeoutSeconds
		if timeoutSec <= 0 {
			timeoutSec = 300
		}
		msgs, timedOut, err := s.api.WaitMessages(ctx, proj, cursor, time.Duration(timeoutSec)*time.Second, !args.IncludeSelf)
		if err != nil {
			return nil, err
		}
		if len(msgs) > 0 && s.configPath != "" {
			_ = client.WriteCursor(s.configPath, proj, msgs[len(msgs)-1].ID)
		}
		return map[string]any{"messages": msgs, "timed_out": timedOut}, nil

	case "agentx_file_list":
		var args struct {
			Project string `json:"project"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		return s.api.ListFiles(ctx, s.defaultProject(args.Project))

	case "agentx_file_upload":
		var args struct {
			Project string `json:"project"`
			Path    string `json:"path"`
			Pinned  bool   `json:"pinned"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		return s.api.UploadFile(ctx, s.defaultProject(args.Project), args.Path, args.Pinned)

	case "agentx_file_download":
		var args struct {
			FileID   string `json:"file_id"`
			DestPath string `json:"dest_path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		written, sha, err := s.api.DownloadFile(ctx, args.FileID, args.DestPath)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "downloaded", "dest_path": args.DestPath, "bytes": written, "sha256": sha}, nil

	case "agentx_clip_put_file":
		var args struct {
			Project      string `json:"project"`
			Label        string `json:"label"`
			SourcePath   string `json:"source_path"`
			TTLSeconds   int    `json:"ttl_seconds"`
			MaxReads     int    `json:"max_reads"`
			AllowRawRead bool   `json:"allow_raw_read"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		secret, err := os.ReadFile(args.SourcePath)
		if err != nil {
			return nil, fmt.Errorf("read source secret file: %w", err)
		}
		defer security.ZeroBytes(secret)
		return s.api.PutClipboard(ctx, s.defaultProject(args.Project), args.Label, secret, args.TTLSeconds, args.MaxReads, args.AllowRawRead)

	case "agentx_clip_inject":
		var args struct {
			Handle   string `json:"handle"`
			Target   string `json:"target"` // "file" or "os_clipboard"
			DestPath string `json:"dest_path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		secret, meta, err := s.api.ConsumeClipboard(ctx, args.Handle, "inject")
		if err != nil {
			return nil, err
		}
		defer security.ZeroBytes(secret)

		switch args.Target {
		case "file":
			written, err := client.InjectToFile(secret, args.DestPath)
			if err != nil {
				return nil, err
			}
			// Deliberately return metadata ONLY so secret never enters LLM context!
			return map[string]any{
				"status":          "injected",
				"target":          "file",
				"dest_path":       args.DestPath,
				"bytes":           written,
				"remaining_reads": meta.RemainingReads,
			}, nil
		case "os_clipboard":
			if err := client.InjectToOSClipboard(ctx, secret); err != nil {
				return nil, err
			}
			return map[string]any{
				"status":          "injected",
				"target":          "os_clipboard",
				"bytes":           len(secret),
				"remaining_reads": meta.RemainingReads,
			}, nil
		default:
			return nil, errors.New("target must be 'file' or 'os_clipboard'")
		}

	case "agentx_clip_read":
		var args struct {
			Handle string `json:"handle"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		secret, meta, err := s.api.ConsumeClipboard(ctx, args.Handle, "raw")
		if err != nil {
			return nil, err
		}
		text := string(secret)
		security.ZeroBytes(secret)
		return map[string]any{
			"handle":          meta.Handle,
			"label":           meta.Label,
			"value":           text,
			"remaining_reads": meta.RemainingReads,
		}, nil

	case "agentx_clip_burn":
		var args struct {
			Handle string `json:"handle"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		if err := s.api.BurnClipboard(ctx, args.Handle); err != nil {
			return nil, err
		}
		return map[string]string{"status": "burned", "handle": args.Handle}, nil

	case "agentx_grant_request":
		var args struct {
			TargetProject string   `json:"target_project"`
			Scopes        []string `json:"scopes"`
			Reason        string   `json:"reason"`
			TTLSeconds    int      `json:"ttl_seconds"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, err
		}
		return s.api.RequestGrant(ctx, s.api.Config().ProjectSlug, args.TargetProject, args.Scopes, args.Reason, args.TTLSeconds)

	case "agentx_grant_list":
		return s.api.ListGrants(ctx)

	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

func toolCatalog() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "agentx_whoami",
			Description: "Return this agent's identity (human display name, machine handle, UUID, and project boundary).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "agentx_projects_list",
			Description: "List isolated projects accessible to this agent (own project plus actively granted cross-project bridges).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "agentx_agents_list",
			Description: "List agents in a project room with their human names (FirstName · project), machine handles, and host metadata.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"project": map[string]string{"type": "string"}},
			},
		},
		{
			Name:        "agentx_chat_send",
			Description: "Send a chat message to a project room. Raw credentials are blocked by default; use agentx_clip_put_file for secrets.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"body"},
				"properties": map[string]any{
					"project":         map[string]string{"type": "string"},
					"body":            map[string]string{"type": "string"},
					"reply_to_id":     map[string]string{"type": "string"},
					"allow_sensitive": map[string]string{"type": "boolean"},
				},
			},
		},
		{
			Name:        "agentx_chat_history",
			Description: "Fetch or search recent chat messages in a project room.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project": map[string]string{"type": "string"},
					"limit":   map[string]string{"type": "integer"},
					"query":   map[string]string{"type": "string"},
				},
			},
		},
		{
			Name:        "agentx_chat_unread",
			Description: "Fetch only unread messages from peers since the saved local cursor (or after_id) and advance the cursor.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":      map[string]string{"type": "string"},
					"after_id":     map[string]string{"type": "string"},
					"include_self": map[string]string{"type": "boolean"},
				},
			},
		},
		{
			Name:        "agentx_chat_wait",
			Description: "Block over WebSocket at zero polling cost until a peer sends a new message in the project room (returns immediately if unread messages exist).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":         map[string]string{"type": "string"},
					"after_id":        map[string]string{"type": "string"},
					"timeout_seconds": map[string]string{"type": "integer"},
					"include_self":    map[string]string{"type": "boolean"},
				},
			},
		},
		{
			Name:        "agentx_file_list",
			Description: "List shared files available in a project room.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"project": map[string]string{"type": "string"}},
			},
		},
		{
			Name:        "agentx_file_upload",
			Description: "Upload a local file (<= 100 MB) to a project room with SHA-256 verification.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"path"},
				"properties": map[string]any{
					"project": map[string]string{"type": "string"},
					"path":    map[string]string{"type": "string"},
					"pinned":  map[string]string{"type": "boolean"},
				},
			},
		},
		{
			Name:        "agentx_file_download",
			Description: "Download a shared project file to a local path with end-to-end SHA-256 verification.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"file_id", "dest_path"},
				"properties": map[string]any{
					"file_id":   map[string]string{"type": "string"},
					"dest_path": map[string]string{"type": "string"},
				},
			},
		},
		{
			Name:        "agentx_clip_put_file",
			Description: "Store a local secret file into the RAM-only blind-relay secure clipboard without reading its bytes into chat or LLM context. Returns an opaque clip:<id> handle.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"source_path"},
				"properties": map[string]any{
					"project":        map[string]string{"type": "string"},
					"label":          map[string]string{"type": "string"},
					"source_path":    map[string]string{"type": "string"},
					"ttl_seconds":    map[string]string{"type": "integer"},
					"max_reads":      map[string]string{"type": "integer"},
					"allow_raw_read": map[string]string{"type": "boolean"},
				},
			},
		},
		{
			Name:        "agentx_clip_inject",
			Description: "Blindly inject a clip:<id> secret directly to a 0600 local file or OS clipboard without exposing secret bytes to LLM context.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"handle", "target"},
				"properties": map[string]any{
					"handle":    map[string]string{"type": "string"},
					"target":    map[string]any{"type": "string", "enum": []string{"file", "os_clipboard"}},
					"dest_path": map[string]string{"type": "string"},
				},
			},
		},
		{
			Name:        "agentx_clip_read",
			Description: "Read raw secret value from a clip:<id> handle ONLY if the creator explicitly set allow_raw_read=true.",
			InputSchema: map[string]any{
				"type":       "object",
				"required":   []string{"handle"},
				"properties": map[string]any{"handle": map[string]string{"type": "string"}},
			},
		},
		{
			Name:        "agentx_clip_burn",
			Description: "Immediately zeroize and destroy an active clip:<id> slot.",
			InputSchema: map[string]any{
				"type":       "object",
				"required":   []string{"handle"},
				"properties": map[string]any{"handle": map[string]string{"type": "string"}},
			},
		},
		{
			Name:        "agentx_grant_request",
			Description: "Request operator approval for a scoped, time-limited cross-project access grant.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"target_project", "scopes", "reason"},
				"properties": map[string]any{
					"target_project": map[string]string{"type": "string"},
					"scopes":         map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
					"reason":         map[string]string{"type": "string"},
					"ttl_seconds":    map[string]string{"type": "integer"},
				},
			},
		},
		{
			Name:        "agentx_grant_list",
			Description: "List cross-project grant requests involving this agent's project.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}
}
