package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func withChatStore(t *testing.T, dir string) func(*Config) {
	t.Helper()
	return func(cfg *Config) {
		var err error
		cfg.ChatState, err = NewChatStateStore(dir + "/private")
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestAccountResume(t *testing.T) {
	dir := t.TempDir()
	h := newTestHarness(t, 1000, withChatStore(t, dir))
	principal := testAlicePrincipal
	call := func(change chatChange, status int) channelState {
		t.Helper()
		raw, _ := json.Marshal(change)
		csrf := h.fetchCSRF(principal, "member")
		req := h.newAuthReq(principal, "member", http.MethodPost, "/api/v1/me/chat-state", string(raw))
		req.Header.Set(CSRFHeaderName, csrf)
		rr := h.do(req)
		if rr.Code != status {
			t.Fatalf("status %d: %s", rr.Code, rr.Body.String())
		}
		var state channelState
		if status == 200 {
			if err := json.Unmarshal(rr.Body.Bytes(), &state); err != nil {
				t.Fatal(err)
			}
		}
		return state
	}
	loc := ChatLocation{Parent: "bob", Bench: "bob", Channel: "general"}
	open := chatChange{Principal: principal, ChatLocation: loc, Action: "open"}
	first := call(open, 200)
	draft := chatDraft{Text: "  @lead\n  test  ", Kind: "brief", RequestID: "retry"}
	save := chatChange{Principal: principal, ChatLocation: loc, Action: "draft", Draft: &draft, Version: &first.DraftVersion}
	saved := call(save, 200)
	position := readingPosition{Seq: 7, Offset: 0.32}
	read := chatChange{Principal: principal, ChatLocation: loc, Action: "position", Position: &position, Version: &first.PositionVersion}
	call(read, 200)
	call(read, 409)
	h = newTestHarness(t, 1000, withChatStore(t, dir))
	rr := h.do(h.newAuthReq(principal, "member", "GET", "/api/v1/me/benches", ""))
	var benches BenchesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &benches); err != nil || benches.ChatResume == nil || *benches.ChatResume != loc {
		t.Fatal("last selection not restored")
	}
	if state := call(open, 200); state.Draft != draft || state.Position != position {
		t.Fatal("lost state")
	}
	other := open
	other.Parent = "alice"
	other.Bench = "alice"
	if call(other, 200).Draft.Text != "" {
		t.Fatal("draft crossed benches")
	}
	principal = testBobPrincipal
	call(open, 403)
	bob := open
	bob.Principal = principal
	if call(bob, 200).Draft.Text != "" {
		t.Fatal("draft crossed accounts")
	}
	principal = testAlicePrincipal
	clear := save
	clear.Draft = &chatDraft{Kind: "message"}
	clear.Version = &saved.DraftVersion
	call(clear, 200)
	call(save, 409)
	if call(open, 200).Draft.Text != "" {
		t.Fatal("revived stale draft")
	}
}

func TestEscapedChatDraft(t *testing.T) {
	for _, tc := range []struct {
		limit        int64
		size, status int
	}{
		{0, 32768, 200},
		{0, 32769, 400},
		{0, 35000, 413},
		{DefaultMaxBodyBytes, 32768, 413},
	} {
		h := newTestHarness(t, 1000, withChatStore(t, t.TempDir()), func(cfg *Config) { cfg.MaxBodyBytes = tc.limit })
		csrf := h.fetchCSRF(testAlicePrincipal, "member")
		draft := chatDraft{Kind: "message", Text: strings.Repeat("\x01", tc.size)}
		change := chatChange{ChatLocation: ChatLocation{Parent: "alice", Bench: "alice", Channel: "general"}, Principal: testAlicePrincipal, Action: "draft", Draft: &draft, Version: new(int64)}
		raw, _ := json.Marshal(change)
		req := h.newAuthReq(testAlicePrincipal, "member", "POST", "/api/v1/me/chat-state", string(raw))
		req.Header.Set(CSRFHeaderName, csrf)
		rr := h.do(req)
		if rr.Code != tc.status {
			t.Fatalf("limit %d, %d bytes, status %d, want %d", tc.limit, tc.size, rr.Code, tc.status)
		}
	}
}

func TestChatGrantScope(t *testing.T) {
	caller := Caller{Principal: testAlicePrincipal, Role: "member"}
	list := BenchesResponse{Owned: []BenchSummary{{SandboxID: "own", OwnerPrincipal: caller.Principal}}, ChannelInvites: []InviteRecord{{SandboxID: "shared", ChannelID: "general", InviteID: "one", ExpiresAt: time.Now().Add(time.Hour)}}}
	loc := ChatLocation{Parent: "own", Bench: "shared", Channel: "general", Invitation: "one"}
	if !loc.allowed(list, caller) {
		t.Fatal("valid invitation rejected")
	}
	for _, field := range []*string{&loc.Invitation, &loc.Channel, &loc.Bench, &loc.Parent} {
		old := *field
		*field = "other"
		if loc.allowed(list, caller) {
			t.Fatal("scope mismatch accepted")
		}
		*field = old
	}
	list.ChannelInvites[0].Outgoing = true
	if loc.allowed(list, caller) {
		t.Fatal("outgoing accepted")
	}
	list.ChannelInvites[0].Outgoing = false
	list.ChannelInvites[0].ExpiresAt = time.Now().Add(-time.Second)
	if loc.allowed(list, caller) {
		t.Fatal("expired accepted")
	}
}
