package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/RandyNorthrup/agentx/internal/domain"
)

const (
	cursorFileMode     = 0o600
	cursorDirMode      = 0o700
	wsReconnectBackoff = 2 * time.Second
)

// EventEnvelope mirrors the Hub's real-time WebSocket event JSON format.
type EventEnvelope struct {
	Type        string          `json:"type"`
	ProjectID   string          `json:"project_id,omitempty"`
	ProjectSlug string          `json:"project_slug,omitempty"`
	Payload     json.RawMessage `json:"payload"`
	Timestamp   time.Time       `json:"timestamp"`
}

// ListMessagesAfter fetches messages strictly newer than afterID inside projectSlug.
func (c *Client) ListMessagesAfter(ctx context.Context, projectSlug, afterID string, limit int, ignoreSelf bool) ([]domain.Message, error) {
	if limit <= 0 {
		limit = domain.DefaultMessageLimit
	}
	u := fmt.Sprintf("/api/v1/projects/%s/messages?limit=%d&after_id=%s",
		url.PathEscape(projectSlug), limit, url.QueryEscape(afterID))
	if ignoreSelf {
		u += "&ignore_self=true"
	}
	var out struct {
		Messages []domain.Message `json:"messages"`
	}
	err := c.doJSON(ctx, http.MethodGet, u, nil, &out)
	return out.Messages, err
}

func (c *Client) dialWS(ctx context.Context) (*websocket.Conn, error) {
	wsURL := strings.Replace(c.baseURL, "https://", "wss://", 1) + "/api/v1/ws"
	wsHTTPClient := &http.Client{Transport: c.http.Transport}
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: wsHTTPClient,
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + c.cfg.Token}},
	})
	if err != nil {
		return nil, fmt.Errorf("connect hub websocket: %w", err)
	}
	return conn, nil
}

// WaitMessages subscribes to the Hub WebSocket over pinned TLS 1.3, checks for any
// already-unread messages after afterID so no race window can miss messages, and otherwise
// blocks until a new message arrives in projectSlug or timeout elapses.
func (c *Client) WaitMessages(ctx context.Context, projectSlug, afterID string, timeout time.Duration, ignoreSelf bool) ([]domain.Message, bool, error) {
	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	conn, err := c.dialWS(waitCtx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = conn.CloseNow() }()

	if strings.TrimSpace(afterID) != "" {
		existing, err := c.ListMessagesAfter(waitCtx, projectSlug, afterID, domain.DefaultMessageLimit, ignoreSelf)
		if err != nil {
			return nil, false, err
		}
		if len(existing) > 0 {
			return existing, false, nil
		}
	}

	selfAgentID := c.cfg.AgentID
	if ignoreSelf && selfAgentID == "" {
		if me, err := c.Me(waitCtx); err == nil {
			selfAgentID = me.AgentID
		}
	}

	for {
		_, data, err := conn.Read(waitCtx)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				return nil, true, nil
			}
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return nil, false, ctx.Err()
			}
			return nil, false, fmt.Errorf("read hub websocket: %w", err)
		}
		var env EventEnvelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.Type != "message.created" {
			continue
		}
		if projectSlug != "" && env.ProjectSlug != projectSlug {
			continue
		}
		var msg domain.Message
		if err := json.Unmarshal(env.Payload, &msg); err != nil {
			continue
		}
		if ignoreSelf && selfAgentID != "" && msg.SenderAgentID == selfAgentID {
			continue
		}
		return []domain.Message{msg}, false, nil
	}
}

// WatchEvents maintains a pinned TLS 1.3 WebSocket subscription to the Hub,
// invoking onEvent for every matching real-time event and auto-reconnecting until ctx cancels.
func (c *Client) WatchEvents(ctx context.Context, projectSlug string, onEvent func(EventEnvelope)) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		conn, err := c.dialWS(ctx)
		if err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wsReconnectBackoff):
				continue
			}
		}

		for {
			_, data, readErr := conn.Read(ctx)
			if readErr != nil {
				_ = conn.CloseNow()
				break
			}
			var env EventEnvelope
			if err := json.Unmarshal(data, &env); err != nil {
				continue
			}
			if projectSlug != "" && env.ProjectSlug != "" && env.ProjectSlug != projectSlug {
				continue
			}
			onEvent(env)
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wsReconnectBackoff):
		}
	}
}

func cursorPathForConfig(configPath string) string {
	return configPath + ".cursor.json"
}

// ReadCursor returns the last-seen message ID saved locally for projectSlug.
func ReadCursor(configPath, projectSlug string) string {
	if strings.TrimSpace(configPath) == "" || strings.TrimSpace(projectSlug) == "" {
		return ""
	}
	raw, err := os.ReadFile(cursorPathForConfig(configPath))
	if err != nil {
		return ""
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	return strings.TrimSpace(m[projectSlug])
}

// WriteCursor persists the last-seen message ID for projectSlug beside client.toml (0600).
func WriteCursor(configPath, projectSlug, messageID string) error {
	if strings.TrimSpace(configPath) == "" || strings.TrimSpace(projectSlug) == "" || strings.TrimSpace(messageID) == "" {
		return nil
	}
	path := cursorPathForConfig(configPath)
	m := make(map[string]string)
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &m)
	}
	m[projectSlug] = messageID
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), cursorDirMode); err != nil {
		return err
	}
	return os.WriteFile(path, encoded, cursorFileMode)
}
