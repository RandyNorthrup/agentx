package clipboard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/RandyNorthrup/agentx/internal/domain"
	"github.com/RandyNorthrup/agentx/internal/security"
)

const (
	HandlePrefix = "clip:"
	aesKeyBytes  = 32
)

// Clipboard vault errors.
var (
	ErrSlotNotFound     = errors.New("clipboard slot not found or expired")
	ErrRawReadForbidden = errors.New("raw secret read is forbidden on blind-relay slot (use local inject)")
	ErrPayloadInvalid   = errors.New("clipboard secret payload is empty or exceeds size limit")
	ErrVaultFull        = errors.New("clipboard vault capacity reached")
)

type encryptedSlot struct {
	meta       domain.ClipboardMeta
	key        []byte
	nonce      []byte
	ciphertext []byte
}

func (s *encryptedSlot) zeroize() {
	security.ZeroBytes(s.key)
	security.ZeroBytes(s.nonce)
	security.ZeroBytes(s.ciphertext)
	s.key = nil
	s.nonce = nil
	s.ciphertext = nil
}

// Vault stores ephemeral credentials exclusively in RAM encrypted with per-slot AES-256-GCM keys.
// Payloads are never persisted to SQLite, files, or logs and are zeroized on expiry, read exhaustion,
// manual burn, or Hub shutdown.
type Vault struct {
	mu         sync.Mutex
	slots      map[string]*encryptedSlot
	defaultTTL time.Duration
	maxTTL     time.Duration
}

// NewVault initializes a RAM-only encrypted secure clipboard vault.
func NewVault(defaultTTL, maxTTL time.Duration) *Vault {
	if defaultTTL <= 0 {
		defaultTTL = domain.DefaultClipboardTTL
	}
	if maxTTL <= 0 || maxTTL > domain.MaxClipboardTTL {
		maxTTL = domain.MaxClipboardTTL
	}
	return &Vault{
		slots:      make(map[string]*encryptedSlot),
		defaultTTL: defaultTTL,
		maxTTL:     maxTTL,
	}
}

// PutInput specifies parameters for storing a secret into the blind-relay vault.
type PutInput struct {
	ProjectID      string
	ProjectSlug    string
	CreatorAgentID string
	CreatorDisplay string
	Label          string
	Secret         []byte
	TTL            time.Duration
	MaxReads       int
	AllowRawRead   bool
	Now            time.Time
}

// Put encrypts secret in RAM with a fresh 256-bit AES-GCM key and returns opaque metadata (no secret).
func (v *Vault) Put(in PutInput) (domain.ClipboardMeta, error) {
	if len(in.Secret) == 0 || len(in.Secret) > domain.MaxClipboardBytes {
		return domain.ClipboardMeta{}, fmt.Errorf("%w (max %d bytes)", ErrPayloadInvalid, domain.MaxClipboardBytes)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = v.defaultTTL
	}
	if ttl > v.maxTTL {
		ttl = v.maxTTL
	}
	maxReads := in.MaxReads
	if maxReads <= 0 {
		maxReads = domain.DefaultClipboardMaxReads
	}
	if maxReads > domain.MaxClipboardMaxReads {
		maxReads = domain.MaxClipboardMaxReads
	}

	shortID, err := security.GenerateShortID()
	if err != nil {
		return domain.ClipboardMeta{}, err
	}
	key := make([]byte, aesKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return domain.ClipboardMeta{}, fmt.Errorf("generate slot key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		security.ZeroBytes(key)
		return domain.ClipboardMeta{}, fmt.Errorf("init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		security.ZeroBytes(key)
		return domain.ClipboardMeta{}, fmt.Errorf("init gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		security.ZeroBytes(key)
		return domain.ClipboardMeta{}, fmt.Errorf("generate gcm nonce: %w", err)
	}

	handle := HandlePrefix + shortID
	aad := []byte(in.ProjectID + "|" + handle)
	ciphertext := gcm.Seal(nil, nonce, in.Secret, aad)

	label := strings.TrimSpace(in.Label)
	if label == "" {
		label = "secret"
	}
	meta := domain.ClipboardMeta{
		ID:                 shortID,
		Handle:             handle,
		ProjectID:          in.ProjectID,
		ProjectSlug:        in.ProjectSlug,
		CreatorAgentID:     in.CreatorAgentID,
		CreatorDisplayName: in.CreatorDisplay,
		Label:              label,
		AllowRawRead:       in.AllowRawRead,
		MaxReads:           maxReads,
		RemainingReads:     maxReads,
		SizeBytes:          len(in.Secret),
		CreatedAt:          now.UTC(),
		ExpiresAt:          now.UTC().Add(ttl),
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	v.sweepLocked(now)
	if len(v.slots) >= domain.MaxClipboardSlots {
		security.ZeroBytes(key)
		security.ZeroBytes(nonce)
		security.ZeroBytes(ciphertext)
		return domain.ClipboardMeta{}, ErrVaultFull
	}
	v.slots[handle] = &encryptedSlot{
		meta:       meta,
		key:        key,
		nonce:      nonce,
		ciphertext: ciphertext,
	}
	return meta, nil
}

// PeekMeta returns non-secret metadata for authorization checks without consuming a read.
func (v *Vault) PeekMeta(handle string, now time.Time) (domain.ClipboardMeta, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sweepLocked(now)
	slot, ok := v.slots[handle]
	if !ok {
		return domain.ClipboardMeta{}, ErrSlotNotFound
	}
	return slot.meta, nil
}

// Take decrypts and consumes one read from handle. When rawRequested is true, the slot MUST have
// AllowRawRead=true; otherwise ErrRawReadForbidden is returned without exposing plaintext.
// Callers MUST zeroize the returned slice after use.
func (v *Vault) Take(handle string, rawRequested bool, now time.Time) ([]byte, domain.ClipboardMeta, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sweepLocked(now)

	entry, ok := v.slots[handle]
	if !ok {
		return nil, domain.ClipboardMeta{}, ErrSlotNotFound
	}
	slot := entry.meta
	if rawRequested && !slot.AllowRawRead {
		return nil, domain.ClipboardMeta{}, ErrRawReadForbidden
	}

	block, err := aes.NewCipher(entry.key)
	if err != nil {
		return nil, domain.ClipboardMeta{}, fmt.Errorf("reinit aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, domain.ClipboardMeta{}, fmt.Errorf("reinit gcm: %w", err)
	}
	aad := []byte(slot.ProjectID + "|" + slot.Handle)
	plaintext, err := gcm.Open(nil, entry.nonce, entry.ciphertext, aad)
	if err != nil {
		return nil, domain.ClipboardMeta{}, fmt.Errorf("decrypt clipboard slot: %w", err)
	}

	entry.meta.RemainingReads--
	updatedMeta := entry.meta
	if entry.meta.RemainingReads <= 0 {
		entry.zeroize()
		delete(v.slots, handle)
	}
	return plaintext, updatedMeta, nil
}

// ListByProject returns metadata (never plaintext) of active slots in projectID.
func (v *Vault) ListByProject(projectID string, now time.Time) []domain.ClipboardMeta {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sweepLocked(now)
	out := make([]domain.ClipboardMeta, 0)
	for _, entry := range v.slots {
		if projectID == "" || entry.meta.ProjectID == projectID {
			out = append(out, entry.meta)
		}
	}
	return out
}

// Burn immediately zeroizes and removes a clipboard slot.
func (v *Vault) Burn(handle string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.slots[handle]
	if !ok {
		return false
	}
	entry.zeroize()
	delete(v.slots, handle)
	return true
}

// SweepExpired zeroizes and removes all expired slots.
func (v *Vault) SweepExpired(now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sweepLocked(now)
}

// Close zeroizes and destroys all active slots in RAM.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for handle, entry := range v.slots {
		entry.zeroize()
		delete(v.slots, handle)
	}
}

func (v *Vault) sweepLocked(now time.Time) int {
	removed := 0
	for handle, entry := range v.slots {
		if !now.Before(entry.meta.ExpiresAt) {
			entry.zeroize()
			delete(v.slots, handle)
			removed++
		}
	}
	return removed
}
