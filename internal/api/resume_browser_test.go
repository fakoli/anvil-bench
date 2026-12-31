package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type resumeFixture struct {
	*mockBenchService
	shared bool
}

func (f resumeFixture) ListMyBenches(ctx context.Context, c Caller) (BenchesResponse, error) {
	b, err := f.mockBenchService.ListMyBenches(ctx, c)
	if f.shared {
		b.ChannelInvites = []InviteRecord{{InviteID: "channel-abc", SandboxID: "sam", ChannelID: "general", OwnerUsername: "sam", Recipient: "alice", UntilRevoked: true, ExpiresAt: time.Unix(253402300799, 0).UTC(), ChannelAccess: "agents"}}
	}
	return b, err
}

// Each stage runs a separate browser process. The only shared storage
// between different profiles is the authenticated API's temporary directory.
func TestBrowserChatResume(t *testing.T) {
	chrome := os.Getenv("BENCH_TEST_CHROME")
	if chrome == "" {
		t.Skip("set BENCH_TEST_CHROME to a local Chrome executable")
	}
	dir := t.TempDir()
	profile := t.TempDir()
	for i, stage := range []string{"outage", "seed", "reopen", "device", "failed", "retry", "cleared", "discarded", "revoked", "interrupted", "denied"} {
		h := newTestHarness(t, 1000, withChatStore(t, dir), func(cfg *Config) {
			cfg.BenchService = resumeFixture{cfg.BenchService.(*mockBenchService), stage != "revoked"}
		})
		var unavailable, movedElsewhere, lostRetry atomic.Bool
		unavailable.Store(stage == "outage")
		static := http.FileServer(http.Dir("../../web/dist"))
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			if path == "/" {
				page, _ := os.ReadFile("../../web/dist/index.html")
				fmt.Fprintf(w, "%s<script>const stage=%q; %s</script>", page, stage, browserJourney)
				return
			}
			if !strings.HasPrefix(path, "/api/v1/") {
				static.ServeHTTP(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch path {
			case "/api/v1/me/bench", "/api/v1/me/session", "/api/v1/me/benches", "/api/v1/me/chat-state":
				if path == "/api/v1/me/chat-state" && unavailable.Swap(false) {
					http.Error(w, "unavailable", 503)
					return
				}
				raw, _ := io.ReadAll(io.LimitReader(r.Body, 200<<10))
				if path == "/api/v1/me/chat-state" {
					if stage == "seed" && strings.Contains(string(raw), `"seq":56`) && !movedElsewhere.Swap(true) {
						// A second device moved while the first was reading.
						var move chatChange
						if err := json.Unmarshal(raw, &move); err != nil || move.Position == nil {
							t.Error("invalid position fixture")
							return
						}
						move.Position.Seq = 23
						if _, err := h.server.chatState.apply(testAlicePrincipal, move); err != nil {
							t.Error(err)
							return
						}
					} else if stage == "seed" && strings.Contains(string(raw), `"seq":56`) && !lostRetry.Swap(true) {
						http.Error(w, "unavailable", 503)
						return
					}
					if stage == "denied" {
						http.Error(w, "forbidden", 403)
						return
					}
					if stage == "interrupted" && strings.Contains(string(raw), `"action":"draft"`) {
						http.Error(w, "unavailable", 503)
						return
					}
				}
				req := h.newAuthReq(testAlicePrincipal, "member", r.Method, r.URL.RequestURI(), string(raw))
				req.Header.Set(CSRFHeaderName, r.Header.Get(CSRFHeaderName))
				rr := h.do(req)
				w.WriteHeader(rr.Code)
				w.Write(rr.Body.Bytes())
			case "/api/v1/me/swarms", "/api/v1/me/swarms/general":
				var posts []any
				total := 100
				if i > 1 {
					total = 190
				}
				for j := 1; j <= total; j++ {
					posts = append(posts, map[string]any{"seq": j, "at": 1735200010000 + j, "from": "alice", "kind": "message", "body": fmt.Sprintf("Message %d for the reading position.", j)})
				}
				board := map[string]any{"agentChat": true, "id": "general", "status": "active", "members": []string{}, "posts": posts, "viewerId": "alice"}
				if path == "/api/v1/me/swarms" {
					json.NewEncoder(w).Encode(map[string]any{"swarms": []any{board}, "viewerId": "alice", "agentChat": true})
				} else {
					json.NewEncoder(w).Encode(board)
				}
			case "/api/v1/me/swarms/general/board/posts":
				if r.Method != "POST" {
					io.WriteString(w, "{}")
					return
				}
				switch stage {
				case "failed", "interrupted":
					w.WriteHeader(http.StatusBadGateway)
					io.WriteString(w, `{"error":"temporarily_unavailable"}`)
				case "retry":
					io.WriteString(w, `{"seq":191,"kind":"decision","from":"alice","body":"sample"}`)
				default:
					t.Error("unexpected send")
				}
			default:
				if strings.HasSuffix(path, "/posts") && r.Method == "POST" {
					t.Error("draft was auto-sent")
				}
				io.WriteString(w, "{}")
			}
		}))
		if i >= 3 {
			profile = t.TempDir()
		}
		width := 1280
		if i == 3 {
			width = 860
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		cmd := exec.CommandContext(ctx, chrome, "--headless", "--disable-gpu", "--disable-background-networking", "--no-first-run", "--user-data-dir="+profile, fmt.Sprintf("--window-size=%d,800", width), "--virtual-time-budget=6500", "--dump-dom", server.URL)
		out, err := cmd.Output()
		cancel()
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		result := string(out)
		if !strings.Contains(result, "test-passed-"+stage) {
			t.Fatalf("%s: %s", stage, result[max(0, len(result)-650):])
		}
		t.Log(stage, "passed")
	}
}

const browserJourney = `
const draft = "  @lead  check this\nsecond line  ";
const wait = ms=>new Promise(r=>setTimeout(r,ms));
const find = async fn=>{for(let n=0;n<45;n++){const value=fn(); if(value)return value;await wait(45)}throw Error("missing "+fn)};
const box=()=>document.querySelector(".board-composer textarea");
const kind=()=>document.querySelector(".board-composer select");
const feed=()=>document.querySelector(".board-feed");
const shared=()=>document.querySelector(".swarm-room-title-row h1")?.textContent.includes("@sam");
const edit=async (text,category)=>{
 kind().value=category;kind().dispatchEvent(new Event("change",{bubbles:true}));
 Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,"value").set.call(box(),text);
 box().dispatchEvent(new Event("input",{bubbles:true}));
 await find(()=>document.body.innerText.includes("Draft saved"));
};
(async()=>{
 if(stage==="denied"){
   await find(()=>document.body.innerText.includes("Channel access changed"));
   if(box())throw Error("composer visible after denial");
   document.body.textContent="test-passed-"+stage;
   return;
 }
 await find(box);
 if(stage==="interrupted"){
   document.querySelector(".board-composer button[type=submit]").click();
   await find(()=>document.querySelectorAll(".board-composer [role=alert]").length===2);
   if(box().value!=="private")throw Error("post failed during outage and lost draft");
 }else if(stage==="outage"){
   const retry=await find(()=>document.querySelector(".board-composer [role=alert] button"));
   Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,"value").set.call(box(),"local edit");
   box().dispatchEvent(new Event("input",{bubbles:true}));
   retry.click();
   await find(()=>document.body.innerText.includes("Draft saved"));
   if(box().value!=="local edit")throw Error("lost transient edit");
 }else if(stage==="seed"){
   if(box().value!=="local edit")throw Error("retry did not sync");
   await edit('"'.repeat(32768),"brief");
   await edit("private","brief");
   (await find(()=>[...document.querySelectorAll(".channel-link")].find(b=>b.textContent.includes("@sam")))).click();
   await find(()=>shared() && box() && box().value==="");
   await edit(draft,"decision");
   const row=document.querySelector('[data-post-seq="56"]');
   feed().scrollTop+=row.getBoundingClientRect().top-feed().getBoundingClientRect().top+5;
   feed().dispatchEvent(new Event("scroll"));
   const resume = () => [...document.querySelectorAll("button")].find(b=>b.textContent==="Save my place here");
   await find(resume);
   Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,"value").set.call(box(),"x".repeat(32769));
   box().dispatchEvent(new Event("input",{bubbles:true}));
   await find(()=>document.body.innerText.includes("32 KiB"));
   resume().click();
   const retry = () => [...document.querySelectorAll(".board-mode button")].find(b=>b.textContent==="Retry");
   (await find(retry)).click();
   await find(()=>!retry() && !resume());
   await edit(draft,"decision");
   await wait(500);
 }else if(stage==="failed" || stage==="retry"){
   if(!shared()||box().value!==draft)throw Error("failed send lost draft");
   document.querySelector(".board-composer button[type=submit]").click();
   if(stage==="failed"){
     await find(()=>document.querySelector(".board-composer [role=alert]"));
     if(box().value!==draft)throw Error("failed send cleared draft");
   }else await find(()=>box().value==="");
   await wait(500);
 }else if(stage==="cleared" || stage==="discarded"){
   if(!shared()||box().value!=="")throw Error("cleared draft reappeared");
   if(stage==="cleared"){
     await edit("discard me","review");
     (await find(()=>[...document.querySelectorAll("button")].find(b=>b.textContent==="Discard draft"))).click();
     await wait(500);
   }
 }else if(stage==="revoked"){
   if(shared()||box().value!=="private"||kind().value!=="brief")throw Error("unsafe fallback");
 }else{
   if(!shared()||box().value!==draft||kind().value!=="decision")throw Error("wrong draft");
   await wait(350);
   const row=document.querySelector('[data-post-seq="56"]');
   if(!row || Math.abs(row.getBoundingClientRect().top-feed().getBoundingClientRect().top)>20)throw Error("reading anchor lost");
 }
 document.body.textContent="test-passed-"+stage;
})().catch(e=>{document.body.textContent=e.message+" | "+document.body.innerText.slice(0,450)});
`
