package provider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/glebenator/cvkeharness/internal/httputil"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// maxErrorMessage bounds how much of an API error body is kept in an error.
const maxErrorMessage = 2048

// APIError is a non-2xx response or an in-stream error event from a
// provider. Message is untrusted server text with the API key removed.
type APIError struct {
	Provider string
	// Status is the HTTP status, or 0 for an error event inside a stream.
	Status  int
	Message string
}

func (e *APIError) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("%s stream error: %s", e.Provider, e.Message)
	}
	return fmt.Sprintf("%s API error (HTTP %d): %s", e.Provider, e.Status, e.Message)
}

// endpoint is the transport shared by the concrete providers.
type endpoint struct {
	name    string
	url     string
	apiKey  string
	headers map[string]string
	client  *httputil.Client
}

// newClient is the default client for chat requests. A chat completion is
// read-only from the operator's point of view (it changes nothing but the
// provider's usage counter), so replaying it after an ambiguous failure is
// safe and the default opts in; redirects stay refused so the API key and
// prompt never leave the configured endpoint.
func newClient() *httputil.Client {
	return httputil.New(httputil.Options{ReplaySafe: true})
}

// post sends body as JSON and returns the response body. Every byte of the
// (decompressed) response is read through one reader capped at
// httputil.MaxProviderResponseBytes, so callers must read to EOF (JSON) or
// stop at the protocol terminator (SSE). A non-2xx status becomes an
// *APIError, joined with httputil.ErrResponseTooLarge when the error body
// overflowed the cap.
func (e endpoint) post(ctx context.Context, body any) (io.ReadCloser, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%s: encode request: %w", e.name, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("%s: build request: %w", e.name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: request failed: %w", e.name, err)
	}
	body2 := struct {
		io.Reader
		io.Closer
	}{httputil.LimitReader(resp.Body, httputil.MaxProviderResponseBytes), resp.Body}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		defer resp.Body.Close()
		raw, rerr := io.ReadAll(body2)
		apiErr := &APIError{Provider: e.name, Status: resp.StatusCode, Message: e.errorMessage(raw)}
		if rerr != nil {
			return nil, fmt.Errorf("%w: reading error body: %w", apiErr, rerr)
		}
		return nil, apiErr
	}
	return body2, nil
}

// decodeJSON reads the whole capped body before decoding, so a valid
// document followed by over-cap padding fails with ErrResponseTooLarge
// instead of succeeding on the prefix.
func (e endpoint) decodeJSON(body io.Reader, v any) error {
	raw, err := io.ReadAll(body)
	if err != nil {
		return fmt.Errorf("%s: read response: %w", e.name, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: decode response: %w", e.name, err)
	}
	return nil
}

// errorMessage extracts {"error":{"message":...}} (both wire formats use it)
// or falls back to the raw body, then redacts and bounds it.
func (e endpoint) errorMessage(raw []byte) string {
	var env struct {
		Error json.RawMessage `json:"error"`
	}
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &env) == nil && len(env.Error) > 0 {
		var obj struct {
			Message string `json:"message"`
		}
		var str string
		switch {
		case json.Unmarshal(env.Error, &obj) == nil && obj.Message != "":
			msg = obj.Message
		case json.Unmarshal(env.Error, &str) == nil && str != "":
			msg = str
		}
	}
	return e.redact(msg)
}

func (e endpoint) redact(msg string) string {
	if e.apiKey != "" {
		msg = strings.ReplaceAll(msg, e.apiKey, "[REDACTED]")
	}
	msg = secrets.Mask(msg)
	if len(msg) > maxErrorMessage {
		msg = truncateUTF8(msg, maxErrorMessage) + "…"
	}
	if msg == "" {
		msg = "empty response body"
	}
	return msg
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// errStopSSE lets a handler end the stream early without an error.
var errStopSSE = errors.New("stop sse")

// readSSE parses a text/event-stream and calls fn once per dispatched event
// with its event name (possibly empty) and joined data lines. Lines end in
// CR, LF or CRLF; an event is dispatched only by a blank line, so a partial
// event at EOF is discarded (per the SSE spec) rather than acted on.
// Comment lines are ignored. The reader must already be size-capped; fn
// returning errStopSSE ends parsing without reading further.
func readSSE(r io.Reader, fn func(event, data string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), httputil.MaxProviderResponseBytes+2)
	sc.Split(scanSSELines)
	var event string
	var data []string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if len(data) > 0 {
				if err := fn(event, strings.Join(data, "\n")); err != nil {
					return err
				}
			}
			event, data = "", data[:0]
		case strings.HasPrefix(line, ":"):
		default:
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "event":
				event = value
			case "data":
				data = append(data, value)
			}
		}
	}
	return sc.Err()
}

// scanSSELines splits on CRLF, LF or a lone CR. A CR at the end of the
// buffer waits for one more byte so a CRLF split across reads is one break.
func scanSSELines(buf []byte, atEOF bool) (int, []byte, error) {
	i := bytes.IndexAny(buf, "\r\n")
	switch {
	case i < 0:
		if atEOF && len(buf) > 0 {
			return len(buf), buf, nil // final unterminated line
		}
		return 0, nil, nil
	case buf[i] == '\n':
		return i + 1, buf[:i], nil
	case i+1 < len(buf):
		if buf[i+1] == '\n' {
			return i + 2, buf[:i], nil
		}
		return i + 1, buf[:i], nil
	case atEOF:
		return i + 1, buf[:i], nil
	}
	return 0, nil, nil // lone CR at buffer end: need the next byte
}

// toolArguments normalises model-produced argument text into valid JSON.
// Empty arguments become {}; text that is not valid JSON is kept as a JSON
// string so the message stays serialisable and the tool fails closed when it
// decodes its arguments.
func toolArguments(s string) json.RawMessage {
	s = strings.TrimSpace(s)
	if s == "" {
		return json.RawMessage(`{}`)
	}
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	quoted, _ := json.Marshal(s)
	return quoted
}

// argumentsText is the inverse of toolArguments for re-sending a call.
func argumentsText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "{}"
	}
	return string(raw)
}

func emit(onEvent func(Event), ev Event) {
	if onEvent != nil {
		onEvent(ev)
	}
}
