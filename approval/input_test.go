// Tests how the asynchronous reader handles pending input between approval prompts.

package approval

import (
	"context"
	"errors"
	"testing"
	"time"
)

type blockingInput struct {
	started chan struct{}
	keys    chan byte
}

func (r blockingInput) Read(p []byte) (int, error) {
	r.started <- struct{}{}
	key, ok := <-r.keys
	if !ok {
		return 0, context.Canceled
	}
	p[0] = key
	return 1, nil
}

func TestAsyncPortTransfersPendingReadToNextPrompt(t *testing.T) {
	r := blockingInput{started: make(chan struct{}, 2), keys: make(chan byte, 1)}
	defer close(r.keys)
	port := &asyncPort{r: r}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		var p [1]byte
		_, err := port.read(ctx, p[:])
		result <- err
	}()
	<-r.started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("first read: %v", err)
	}

	port.begin()
	r.keys <- 'a'
	next, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	var p [1]byte
	if n, err := port.read(next, p[:]); err != nil || n != 1 || p[0] != 'a' {
		t.Fatalf("next prompt read %d bytes %q, err = %v", n, p[:], err)
	}
}

func TestAsyncPortDiscardsInputCompletedBeforeNextPrompt(t *testing.T) {
	pending := make(chan asyncResult, 1)
	pending <- asyncResult{data: []byte{'x'}}
	r := blockingInput{started: make(chan struct{}, 1), keys: make(chan byte, 1)}
	port := &asyncPort{r: r, pending: pending}
	r.keys <- 'a'
	defer close(r.keys)
	port.begin()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	var p [1]byte
	if n, err := port.read(ctx, p[:]); err != nil || n != 1 || p[0] != 'a' {
		t.Fatalf("next prompt read %d bytes %q, err = %v", n, p[:], err)
	}
}
