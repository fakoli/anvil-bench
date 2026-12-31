package api

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// ChatLocation is a navigation hint, never a runtime or channel grant.
type ChatLocation struct {
	Parent     string `json:"parent"`
	Bench      string `json:"bench"`
	Channel    string `json:"channel"`
	Invitation string `json:"invitation,omitempty"`
}

func (l ChatLocation) allowed(list BenchesResponse, caller Caller) bool {
	if _, ok := findAuthorizedBenchSummary(list, caller, l.Parent); !ok {
		return false
	}
	if l.Invitation == "" {
		return l.Bench == l.Parent
	}
	for _, grant := range list.ChannelInvites {
		if !grant.Outgoing && grant.InviteID == l.Invitation && grant.SandboxID == l.Bench && grant.ChannelID == l.Channel && grant.ExpiresAt.After(time.Now()) {
			return true
		}
	}
	return false
}

type chatDraft struct {
	Text      string `json:"text"`
	Kind      string `json:"kind"`
	RequestID string `json:"requestId,omitempty"`
}
type readingPosition struct {
	Seq    int64   `json:"seq"` // zero follows the newest message
	Offset float64 `json:"offset"`
}
type channelState struct {
	Draft           chatDraft       `json:"draft"`
	Position        readingPosition `json:"position"`
	DraftVersion    int64           `json:"draftVersion"`
	PositionVersion int64           `json:"positionVersion"`
}
type chatAccount struct {
	Location ChatLocation            `json:"location"`
	Channels map[string]channelState `json:"channels"`
}
type chatChange struct {
	ChatLocation
	Principal string           `json:"principal"`
	Action    string           `json:"action"`
	Version   *int64           `json:"version,omitempty"`
	Draft     *chatDraft       `json:"draft,omitempty"`
	Position  *readingPosition `json:"position,omitempty"`
}

var chatChannel = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")

func (change chatChange) valid() bool {
	if !chatChannel.MatchString(change.Channel) {
		return false
	}
	switch change.Action {
	case "open":
		return change.Draft == nil && change.Position == nil && change.Version == nil
	case "draft":
		d := change.Draft
		return change.Version != nil && d != nil && change.Position == nil && len(d.Text) <= 32768 && len(d.RequestID) <= 128 && (d.Kind == "message" || d.Kind == "decision" || d.Kind == "brief" || d.Kind == "review")
	case "position":
		p := change.Position
		return change.Version != nil && p != nil && change.Draft == nil && p.Seq >= 0 && p.Offset >= 0 && p.Offset <= 1
	}
	return false
}

// The single API daemon owns this directory. Serialize compare-and-replace
// across requests and retain versioned empty drafts to reject stale writes.
type ChatStateStore struct {
	directory string
	mu        sync.Mutex
}

func NewChatStateStore(directory string) (*ChatStateStore, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) == "/" {
		return nil, errors.New("chat state requires a private absolute directory")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(directory)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("chat state directory must be private")
	}
	return &ChatStateStore{directory: directory}, nil
}

const maxAccountBytes = 4 << 20

func (store *ChatStateStore) path(principal string) string {
	return filepath.Join(store.directory, fmt.Sprintf("%x.json", sha256.Sum256([]byte(principal))))
}
func (store *ChatStateStore) read(principal string) (chatAccount, error) {
	var account chatAccount
	f, err := os.Open(store.path(principal))
	if errors.Is(err, os.ErrNotExist) {
		account.Channels = make(map[string]channelState)
		return account, nil
	}
	if err != nil {
		return account, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxAccountBytes+1))
	if err != nil || len(raw) > maxAccountBytes || json.Unmarshal(raw, &account) != nil || account.Channels == nil {
		return chatAccount{}, errors.New("chat state unreadable")
	}
	return account, nil
}
func (store *ChatStateStore) save(principal string, account chatAccount) error {
	raw, err := json.Marshal(account)
	if err != nil || len(raw) > maxAccountBytes {
		return errors.New("chat storage full")
	}
	f, err := os.CreateTemp(store.directory, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), store.path(principal))
}

var errChatConflict = errors.New("chat state changed")

func (store *ChatStateStore) apply(principal string, change chatChange) (channelState, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	account, err := store.read(principal)
	if err != nil {
		return channelState{}, err
	}
	key := change.Bench + "/" + change.Channel
	state, exists := account.Channels[key]
	if !exists {
		state.Draft.Kind = "message"
	}
	switch change.Action {
	case "open":
		if account.Location == change.ChatLocation {
			return state, nil
		}
		account.Location = change.ChatLocation
	case "draft":
		if state.DraftVersion != *change.Version {
			return state, errChatConflict
		}
		state.Draft = *change.Draft
		state.DraftVersion++
		account.Channels[key] = state
	case "position":
		if state.PositionVersion != *change.Version {
			return state, errChatConflict
		}
		state.Position = *change.Position
		state.PositionVersion++
		account.Channels[key] = state
	}
	return state, store.save(principal, account)
}

func (s *Server) handleChatState(w http.ResponseWriter, r *http.Request, caller Caller) {
	if r.Method != http.MethodPost {
		writeAPIError(w, 405, "method_not_allowed", "POST required")
		return
	}
	if s.chatState == nil || s.benchService == nil {
		writeAPIError(w, 503, "backend_unavailable", "Chat sync is unavailable.")
		return
	}
	// Account for JSON escapes (up to six bytes per input byte) without
	// raising a deployment's explicitly configured request limit.
	limit := s.maxBodyBytes
	if limit == DefaultMaxBodyBytes {
		limit = 200 << 10
	}
	fields, ok := readLimitedJSONBody(w, r, map[string]struct{}{"principal": {}, "parent": {}, "bench": {}, "channel": {}, "invitation": {}, "action": {}, "version": {}, "draft": {}, "position": {}}, true, limit)
	if !ok {
		return
	}
	raw, _ := json.Marshal(fields)
	var change chatChange
	if json.Unmarshal(raw, &change) != nil || !change.valid() {
		writeAPIError(w, 400, "invalid_request", "Invalid chat preference.")
		return
	}
	list, err := s.benchService.ListMyBenches(r.Context(), caller)
	if err != nil {
		s.writeBackendError(w, err)
		return
	}
	if change.Principal != caller.Principal || !change.allowed(list, caller) {
		writeAPIError(w, 403, "forbidden", "Channel access changed.")
		return
	}
	state, err := s.chatState.apply(caller.Principal, change)
	if errors.Is(err, errChatConflict) {
		writeAPIError(w, 409, "chat_conflict", "A newer version is saved on another device.")
		return
	}
	if err != nil {
		writeAPIError(w, 503, "backend_unavailable", "Chat sync is unavailable.")
		return
	}
	writeAPIJSON(w, r, http.StatusOK, state)
}
