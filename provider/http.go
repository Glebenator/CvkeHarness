// Shares HTTP requests, API error handling, and event stream decoding across model clients.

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

const maxErrorMessage = 2048

type APIError struct {
	Provider string
	Status   int
	Message  string
}

func (e *APIError) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("%s stream error: %s", e.Provider, e.Message)
	}
	return fmt.Sprintf("%s API error (HTTP %d): %s", e.Provider, e.Status, e.Message)
}

type endpoint struct {
	name    string
	url     string
	apiKey  string
	headers map[string]string
	client  *httputil.Client
}

func newClient() *httputil.Client {
	return httputil.New(httputil.Options{ReplaySafe: true})
}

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

func (e endpoint) errorMessage(raw []byte) string {
	var env struct {
		Error  json.RawMessage `json:"error"`
		Detail json.RawMessage `json:"detail"`
	}
	msg := strings.TrimSpace(string(raw))
	if json.Unmarshal(raw, &env) == nil && len(env.Error) == 0 && len(env.Detail) > 0 {
		var detail string
		if json.Unmarshal(env.Detail, &detail) == nil && detail != "" {
			msg = detail
		}
	}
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

var errStopSSE = errors.New("stop sse")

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

func scanSSELines(buf []byte, atEOF bool) (int, []byte, error) {
	i := bytes.IndexAny(buf, "\r\n")
	switch {
	case i < 0:
		if atEOF && len(buf) > 0 {
			return len(buf), buf, nil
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
	return 0, nil, nil
}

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
