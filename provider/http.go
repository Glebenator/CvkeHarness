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

// post sends body as JSON and returns the response body capped at
// httputil.MaxProviderResponseBytes. A non-2xx status becomes an *APIError.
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
		raw, _ := io.ReadAll(body2)
		return nil, &APIError{Provider: e.name, Status: resp.StatusCode, Message: e.errorMessage(raw)}
	}
	return body2, nil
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
// with its event name (possibly empty) and joined data lines. Comment lines
// are ignored. The reader must already be size-capped.
func readSSE(r io.Reader, fn func(event, data string) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var event string
	var data []string
	dispatch := func() error {
		defer func() { event, data = "", data[:0] }()
		if len(data) == 0 {
			return nil
		}
		return fn(event, strings.Join(data, "\n"))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if line == "" && errors.Is(err, io.EOF) {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "":
			if derr := dispatch(); derr != nil {
				return derr
			}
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
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return dispatch()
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
