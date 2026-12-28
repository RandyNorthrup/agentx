package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/RandyNorthrup/agentx/internal/domain"
)

const (
	wsSendBufferSize = 64
	wsWriteTimeout   = 5 * time.Second
	wsPingInterval   = 30 * time.Second
)

// Event is pushed to authorized WebSocket subscribers in real time.
type Event struct {
	Type        string    `json:"type"`
	ProjectID   string    `json:"project_id,omitempty"`
	ProjectSlug string    `json:"project_slug,omitempty"`
	Payload     any       `json:"payload"`
	Timestamp   time.Time `json:"timestamp"`
}

type subscriber struct {
	principal domain.Principal
	ch        chan Event
}

// Broker fans out real-time events strictly within each subscriber's authorized project boundary.
type Broker struct {
	mu   sync.RWMutex
	subs map[*subscriber]struct{}
}

// NewBroker constructs a WebSocket event broker.
func NewBroker() *Broker {
	return &Broker{
		subs: make(map[*subscriber]struct{}),
	}
}

func (b *Broker) add(sub *subscriber) {
	b.mu.Lock()
	b.subs[sub] = struct{}{}
	b.mu.Unlock()
}

func (b *Broker) remove(sub *subscriber) {
	b.mu.Lock()
	if _, ok := b.subs[sub]; ok {
		delete(b.subs, sub)
		close(sub.ch)
	}
	b.mu.Unlock()
}

// ActiveCount returns the number of currently connected WebSocket clients.
func (b *Broker) ActiveCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Subscribe registers an in-process event subscriber (used by HTTP long-poll wait)
// and returns the event channel along with an unsubscribe cleanup function.
func (b *Broker) Subscribe(principal domain.Principal) (<-chan Event, func()) {
	sub := &subscriber{
		principal: principal,
		ch:        make(chan Event, wsSendBufferSize),
	}
	b.add(sub)
	return sub.ch, func() { b.remove(sub) }
}

// Publish sends ev only to subscribers for whom allow(principal) returns true.
func (b *Broker) Publish(ev Event, allow func(domain.Principal) bool) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for sub := range b.subs {
		if !allow(sub.principal) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Slow consumer: drop oldest-unbuffered edge rather than blocking Hub broadcast.
		}
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.authenticateRequest(w, r)
	if !ok {
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// Same-origin / CLI clients without Origin header are allowed; cross-origin browser hijacks rejected.
		OriginPatterns: nil,
	})
	if err != nil {
		s.logger.Warn("websocket accept failed", "error", err)
		return
	}
	defer func() { _ = conn.CloseNow() }()

	sub := &subscriber{
		principal: principal,
		ch:        make(chan Event, wsSendBufferSize),
	}
	s.broker.add(sub)
	defer s.broker.remove(sub)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Drain client frames so close handshakes and pings process promptly.
	go func() {
		defer cancel()
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()

	ticker := time.NewTicker(wsPingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			_ = conn.Close(websocket.StatusNormalClosure, "closing")
			return
		case <-ticker.C:
			pingCtx, pingCancel := context.WithTimeout(ctx, wsWriteTimeout)
			err := conn.Ping(pingCtx)
			pingCancel()
			if err != nil {
				return
			}
		case ev, open := <-sub.ch:
			if !open {
				return
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			writeCtx, writeCancel := context.WithTimeout(ctx, wsWriteTimeout)
			err = conn.Write(writeCtx, websocket.MessageText, payload)
			writeCancel()
			if err != nil {
				return
			}
		}
	}
}
