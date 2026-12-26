package swarmbridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

var (
	errSSELineTooLarge  = errors.New("swarmbridge: SSE line exceeds maximum size")
	errSSEEventTooLarge = errors.New("swarmbridge: SSE event exceeds maximum size")
)

// proxySSE relays a Server-Sent Events stream from a validated loopback bench
// upstream with strict header hygiene, Last-Event-ID / since resumption,
// bounded line/event buffering, zero goroutine leaks on client disconnect, and
// structured 503 JSON responses if the upstream fails before stream headers are written.
func (b *Bridge) proxySSE(
	w http.ResponseWriter,
	r *http.Request,
	targetURL *url.URL,
	caller Caller,
	sandboxID string,
	service backendService,
	lastEventID string,
) {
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

	bridgeStop := context.AfterFunc(b.baseCtx, cancelStream)
	defer bridgeStop()

	outReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet, targetURL.String(), nil)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, ErrorResponse{
			Error:   "invalid_request",
			Message: "failed to construct upstream SSE request",
		})
		return
	}
	outReq.Host = targetURL.Host
	outReq.ContentLength = 0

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
	// cancel even if a custom transport does not interrupt blocking reads.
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
		close(watchDone)
		_ = resp.Body.Close()
		watchWG.Wait()
	}()

	// Write strict SSE response headers and flush immediately so EventSource opens promptly.
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream")
	hdr.Set("Cache-Control", "no-cache, no-store")
	hdr.Set("X-Accel-Buffering", "no")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Content-Security-Policy", "default-src 'none'")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	if relayErr := relaySSEStream(streamCtx, w, flusher, resp.Body, b.maxSSELineBytes, b.maxSSEEventBytes); relayErr != nil {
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

// relaySSEStream reads SSE lines from src using a strictly bounded buffer,
// groups event fields up to maxEventBytes, writes complete events/comments to
// dst, and flushes immediately after each dispatched event or heartbeat comment.
func relaySSEStream(
	ctx context.Context,
	dst io.Writer,
	flusher http.Flusher,
	src io.Reader,
	maxLineBytes int,
	maxEventBytes int,
) error {
	bufSize := 64 * 1024
	if maxLineBytes+1 < bufSize {
		bufSize = maxLineBytes + 1
	}
	if bufSize < 4096 {
		bufSize = 4096
	}
	br := bufio.NewReaderSize(src, bufSize)

	var eventBuf bytes.Buffer

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		line, eof, err := readBoundedSSELine(br, maxLineBytes)
		if err != nil {
			return err
		}

		// Discard trailing incomplete line at EOF without a blank-line terminator.
		if eof && len(line) == 0 {
			return io.EOF
		}

		trimmed := bytes.TrimSuffix(line, []byte{'\n'})
		trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})

		// Blank line dispatches the accumulated event block.
		if len(trimmed) == 0 {
			if eventBuf.Len() > 0 {
				eventBuf.WriteByte('\n')
				if _, wErr := dst.Write(eventBuf.Bytes()); wErr != nil {
					return wErr
				}
				flusher.Flush()
				eventBuf.Reset()
			}
			if eof {
				return io.EOF
			}
			continue
		}

		// Comment / heartbeat line when outside a buffered event: forward & flush immediately.
		if trimmed[0] == ':' && eventBuf.Len() == 0 {
			if _, wErr := dst.Write(trimmed); wErr != nil {
				return wErr
			}
			if _, wErr := dst.Write([]byte{'\n'}); wErr != nil {
				return wErr
			}
			flusher.Flush()
			if eof {
				return io.EOF
			}
			continue
		}

		// Accumulate SSE field line into bounded event buffer (normalized to \n).
		if eventBuf.Len()+len(trimmed)+2 > maxEventBytes {
			return errSSEEventTooLarge
		}
		eventBuf.Write(trimmed)
		eventBuf.WriteByte('\n')

		if eof {
			// Upstream closed mid-event without blank line terminator; discard partial frame cleanly.
			return io.EOF
		}
	}
}

// readBoundedSSELine reads a single \n-terminated line (or final bytes before EOF)
// without ever allocating more than maxLineBytes+1 bytes.
func readBoundedSSELine(br *bufio.Reader, maxLineBytes int) (line []byte, eof bool, err error) {
	var acc []byte
	for {
		frag, rErr := br.ReadSlice('\n')
		if len(frag) > 0 {
			if len(acc)+len(frag) > maxLineBytes+1 {
				return nil, false, errSSELineTooLarge
			}
			if acc == nil && rErr == nil {
				// Fast path: single slice fits inside bufio internal buffer and ended with '\n'.
				if len(frag) > maxLineBytes {
					return nil, false, errSSELineTooLarge
				}
				return frag, false, nil
			}
			acc = append(acc, frag...)
		}

		if rErr == nil {
			if len(acc) > maxLineBytes {
				return nil, false, errSSELineTooLarge
			}
			return acc, false, nil
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			if len(acc) > maxLineBytes {
				return nil, false, errSSELineTooLarge
			}
			continue
		}
		if errors.Is(rErr, io.EOF) {
			if len(acc) > maxLineBytes {
				return nil, false, errSSELineTooLarge
			}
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
