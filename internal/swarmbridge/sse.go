package swarmbridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultSSEKeepaliveInterval emits ": keepalive\n\n" on quiet SSE streams.
	DefaultSSEKeepaliveInterval = 15 * time.Second

	// DefaultSSEWriteTimeout bounds each downstream SSE write/flush via ResponseController.SetWriteDeadline.
	DefaultSSEWriteTimeout = 10 * time.Second
)

var (
	errSSELineTooLarge  = errors.New("swarmbridge: SSE line exceeds maximum size")
	errSSEEventTooLarge = errors.New("swarmbridge: SSE event exceeds maximum size")

	sseKeepaliveFrame = []byte(": keepalive\n\n")
)

type sseFrameChunk struct {
	data []byte
	err  error
}

// proxySSE relays a Server-Sent Events stream from a validated loopback/UDS bench
// upstream with strict header hygiene, Last-Event-ID / since resumption,
// bounded line/event buffering, periodic keepalive comments on quiet streams,
// downstream SetWriteDeadline enforcement, zero goroutine leaks on client
// disconnect or stalled writes, and structured 503 JSON responses if the
// upstream fails before stream headers are written.
func (b *Bridge) proxySSE(
	w http.ResponseWriter,
	r *http.Request,
	upstream resolvedUpstream,
	caller Caller,
	sandboxID string,
	route matchedRoute,
	sanitizedQuery string,
	lastEventID string,
) {
	service := route.service
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, ErrorResponse{
			Error:   "streaming_unsupported",
			Message: "response writer does not support SSE streaming",
			Service: string(service),
		})
		return
	}

	// Tie stream lifetime to both the incoming HTTP request context and the Bridge lifecycle.
	streamCtx, cancelStream := context.WithCancel(r.Context())
	defer cancelStream()

	if !caller.ownsBench {
		expectedChannel := ""
		if caller.channelOnly {
			expectedChannel = caller.ChannelID
		}
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-streamCtx.Done():
					return
				case <-ticker.C:
					verify, stop := context.WithTimeout(streamCtx, 2*time.Second)
					current, err := b.resolver.Resolve(verify, caller, sandboxID)
					stop()
					if err != nil || current.ChannelOnly != expectedChannel || current.SandboxID != sandboxID {
						cancelStream()
						return
					}
				}
			}
		}()
	}
	bridgeStop := context.AfterFunc(b.baseCtx, cancelStream)
	defer bridgeStop()

	outReq, err := upstream.buildRequest(streamCtx, http.MethodGet, route.upstreamPath, sanitizedQuery, nil)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_request",
			Message: "failed to construct upstream SSE request",
		})
		return
	}

	populateSafeRequestHeaders(outReq.Header, r.Header, caller, sandboxID, false, "")
	outReq.Header.Set("Accept", "text/event-stream")
	outReq.Header.Set("Cache-Control", "no-cache")
	if lastEventID != "" {
		outReq.Header.Set("Last-Event-ID", lastEventID)
	}

	// RoundTrip never follows redirects (prevents SSRF via 3xx Location).
	resp, err := b.sseTransport.RoundTrip(outReq)
	if err != nil {
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		if errors.Is(err, ErrForbiddenSocketPath) {
			writeJSONError(w, http.StatusForbidden, ErrorResponse{
				Error:   "forbidden_upstream",
				Message: "bench upstream socket failed security validation",
				Service: string(service),
			})
			return
		}
		if errors.Is(err, ErrInvalidUpstream) {
			writeJSONError(w, http.StatusBadGateway, ErrorResponse{
				Error:   "invalid_upstream",
				Message: "bench upstream route failed safety validation",
				Service: string(service),
			})
			return
		}
		b.logger.Warn("swarmbridge SSE upstream connect failed", "service", service, "error", err)
		b.writeBackendUnavailable(w, service)
		return
	}

	// Inspect upstream status and Content-Type BEFORE writing SSE headers so
	// connection failures and upstream errors return structured JSON.
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		b.writeSSEUpstreamStatusError(w, service, resp.StatusCode)
		return
	}
	if !isEventStreamContentType(resp.Header.Get("Content-Type")) {
		_ = resp.Body.Close()
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "invalid_upstream_response",
			Message: "bench SSE upstream returned unexpected content type",
			Service: string(service),
		})
		return
	}

	// Track active stream and guarantee resp.Body closes immediately on client
	// cancel or write timeout even if a custom transport does not interrupt blocking reads.
	b.activeStreams.Add(1)
	defer b.activeStreams.Add(-1)

	watchDone := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-streamCtx.Done():
			_ = resp.Body.Close()
		case <-watchDone:
		}
	}()
	defer func() {
		cancelStream()
		close(watchDone)
		_ = resp.Body.Close()
		watchWG.Wait()
	}()

	rc := http.NewResponseController(w)

	// Write strict SSE response headers and flush immediately so EventSource opens promptly.
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-cache, no-store")
	hdr.Set("X-Accel-Buffering", "no")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'")
	if err := setSSEWriteDeadline(rc, b.sseWriteTimeout); err != nil {
		b.logger.Warn("swarmbridge SSE initial write deadline failed", "service", service, "error", err)
		return
	}
	w.WriteHeader(http.StatusOK)
	if flushErr := flushSSE(rc, flusher); flushErr != nil {
		b.logger.Warn("swarmbridge SSE initial flush failed", "service", service, "error", flushErr)
		return
	}
	clearSSEWriteDeadline(rc, b.sseWriteTimeout)

	relayErr := relaySSEStream(
		streamCtx,
		cancelStream,
		w,
		flusher,
		rc,
		resp.Body,
		b.maxSSELineBytes,
		b.maxSSEEventBytes,
		b.sseKeepaliveInterval,
		b.sseWriteTimeout,
	)
	if relayErr != nil {
		if !errors.Is(relayErr, io.EOF) && !errors.Is(relayErr, context.Canceled) && streamCtx.Err() == nil {
			b.logger.Warn("swarmbridge SSE stream closed", "service", service, "error", relayErr)
		}
	}
}

func (b *Bridge) writeSSEUpstreamStatusError(w http.ResponseWriter, service backendService, status int) {
	switch status {
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		b.writeBackendUnavailable(w, service)
	case http.StatusNotFound:
		writeJSONError(w, http.StatusNotFound, ErrorResponse{
			Error:   "not_found",
			Message: "requested swarm board stream was not found",
			Service: string(service),
		})
	case http.StatusBadRequest:
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_request",
			Message: "upstream rejected SSE stream parameters",
			Service: string(service),
		})
	case http.StatusForbidden:
		writeJSONError(w, http.StatusForbidden, ErrorResponse{
			Error:   "forbidden",
			Message: "not authorized for target bench",
		})
	default:
		writeJSONError(w, http.StatusBadGateway, ErrorResponse{
			Error:   "upstream_error",
			Message: "bench SSE upstream returned an unexpected status",
			Service: string(service),
		})
	}
}

// relaySSEStream reads SSE frames from src using a strictly bounded reader
// goroutine, forwards complete events and comment lines to dst with enforced
// downstream SetWriteDeadline, and emits ": keepalive\n\n" periodically when
// the upstream stream is quiet.
func relaySSEStream(
	ctx context.Context,
	cancel context.CancelFunc,
	dst http.ResponseWriter,
	flusher http.Flusher,
	rc *http.ResponseController,
	src io.ReadCloser,
	maxLineBytes int,
	maxEventBytes int,
	keepaliveInterval time.Duration,
	writeTimeout time.Duration,
) error {
	chunks := make(chan sseFrameChunk, 1)
	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		defer close(chunks)
		readSSEFrames(ctx, src, maxLineBytes, maxEventBytes, chunks)
	}()

	defer func() {
		cancel()
		_ = src.Close()
		readerWG.Wait()
	}()

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if keepaliveInterval > 0 {
		ticker = time.NewTicker(keepaliveInterval)
		tickCh = ticker.C
		defer ticker.Stop()
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case chunk, ok := <-chunks:
			if !ok {
				return io.EOF
			}
			if chunk.err != nil {
				return chunk.err
			}
			if err := writeSSEFrame(dst, flusher, rc, writeTimeout, chunk.data); err != nil {
				return err
			}
			if ticker != nil {
				ticker.Reset(keepaliveInterval)
			}

		case <-tickCh:
			if err := writeSSEFrame(dst, flusher, rc, writeTimeout, sseKeepaliveFrame); err != nil {
				return err
			}
		}
	}
}

func readSSEFrames(
	ctx context.Context,
	src io.Reader,
	maxLineBytes int,
	maxEventBytes int,
	out chan<- sseFrameChunk,
) {
	bufSize := 64 * 1024
	if maxLineBytes+1 < bufSize {
		bufSize = maxLineBytes + 1
	}
	if bufSize < 4096 {
		bufSize = 4096
	}
	br := bufio.NewReaderSize(src, bufSize)

	send := func(chunk sseFrameChunk) bool {
		select {
		case out <- chunk:
			return true
		case <-ctx.Done():
			return false
		}
	}

	var eventBuf bytes.Buffer
	for {
		if ctx.Err() != nil {
			return
		}

		line, eof, err := readBoundedSSELine(br, maxLineBytes)
		if err != nil {
			send(sseFrameChunk{err: err})
			return
		}

		// Discard trailing incomplete line at EOF without a blank-line terminator.
		if eof && len(line) == 0 {
			send(sseFrameChunk{err: io.EOF})
			return
		}

		trimmed := bytes.TrimSuffix(line, []byte{'\n'})
		trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})

		// Blank line dispatches the accumulated event block.
		if len(trimmed) == 0 {
			if eventBuf.Len() > 0 {
				eventBuf.WriteByte('\n')
				frame := append([]byte(nil), eventBuf.Bytes()...)
				eventBuf.Reset()
				if !send(sseFrameChunk{data: frame}) {
					return
				}
			}
			if eof {
				send(sseFrameChunk{err: io.EOF})
				return
			}
			continue
		}

		// Comment / heartbeat line: forward & flush immediately regardless of whether
		// an SSE event is currently buffered, without counting toward maxEventBytes.
		if trimmed[0] == ':' {
			comment := make([]byte, len(trimmed)+1)
			copy(comment, trimmed)
			comment[len(trimmed)] = '\n'
			if !send(sseFrameChunk{data: comment}) {
				return
			}
			if eof {
				send(sseFrameChunk{err: io.EOF})
				return
			}
			continue
		}

		// Accumulate SSE field line into bounded event buffer (normalized to \n).
		if eventBuf.Len()+len(trimmed)+2 > maxEventBytes {
			send(sseFrameChunk{err: errSSEEventTooLarge})
			return
		}
		eventBuf.Write(trimmed)
		eventBuf.WriteByte('\n')

		if eof {
			// Upstream closed mid-event without blank line terminator; discard partial frame cleanly.
			send(sseFrameChunk{err: io.EOF})
			return
		}
	}
}

func writeSSEFrame(
	w http.ResponseWriter,
	flusher http.Flusher,
	rc *http.ResponseController,
	writeTimeout time.Duration,
	payload []byte,
) error {
	if err := setSSEWriteDeadline(rc, writeTimeout); err != nil {
		return err
	}
	if _, err := w.Write(payload); err != nil {
		return err
	}
	if err := flushSSE(rc, flusher); err != nil {
		return err
	}
	clearSSEWriteDeadline(rc, writeTimeout)
	return nil
}

func setSSEWriteDeadline(rc *http.ResponseController, writeTimeout time.Duration) error {
	if rc == nil || writeTimeout <= 0 {
		return nil
	}
	err := rc.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func clearSSEWriteDeadline(rc *http.ResponseController, writeTimeout time.Duration) {
	if rc == nil || writeTimeout <= 0 {
		return
	}
	_ = rc.SetWriteDeadline(time.Time{})
}

func flushSSE(rc *http.ResponseController, flusher http.Flusher) error {
	if rc != nil {
		err := rc.Flush()
		if err == nil {
			return nil
		}
		if !errors.Is(err, http.ErrNotSupported) {
			return err
		}
	}
	flusher.Flush()
	return nil
}

// readBoundedSSELine reads a single \n-terminated line (or final bytes before EOF)
// without ever allocating more than maxLineBytes bytes.
func readBoundedSSELine(br *bufio.Reader, maxLineBytes int) (line []byte, eof bool, err error) {
	var acc []byte
	for {
		frag, rErr := br.ReadSlice('\n')
		if len(acc)+len(frag) > maxLineBytes {
			return nil, false, errSSELineTooLarge
		}
		if rErr == nil {
			if acc == nil {
				return frag, false, nil
			}
			return append(acc, frag...), false, nil
		}
		if len(frag) > 0 {
			acc = append(acc, frag...)
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(rErr, io.EOF) {
			return acc, true, nil
		}
		return nil, false, rErr
	}
}

func isEventStreamContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mt, "text/event-stream")
}
