package approval

import (
	"context"
	"io"
)

// inputPort is the broker's view of operator input. Callers hold the
// broker's prompt turn, so implementations need no locking of their own.
type inputPort interface {
	// begin marks the start of a new prompt. Bytes from reads issued by an
	// earlier prompt must never be delivered to this one.
	begin()
	// read reads up to len(p) bytes, returning early with ctx.Err() when ctx
	// is done.
	read(ctx context.Context, p []byte) (int, error)
}

// asyncPort serves any io.Reader. A blocking Read cannot be interrupted, so
// a read abandoned by a cancelled prompt stays in flight; begin marks it
// stale and its result (the operator's late key) is discarded instead of
// being delivered to the next prompt.
type asyncPort struct {
	r       io.Reader
	pending chan asyncResult
	stale   bool
}

type asyncResult struct {
	data []byte
	err  error
}

func (a *asyncPort) begin() {
	if a.pending != nil {
		a.stale = true
	}
}

func (a *asyncPort) read(ctx context.Context, p []byte) (int, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if a.pending == nil {
			ch := make(chan asyncResult, 1)
			r, size := a.r, len(p)
			go func() {
				buf := make([]byte, size)
				n, err := r.Read(buf)
				ch <- asyncResult{data: buf[:n], err: err}
			}()
			a.pending, a.stale = ch, false
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case res := <-a.pending:
			a.pending = nil
			if a.stale {
				a.stale = false
				if res.err != nil {
					return 0, res.err
				}
				continue
			}
			return copy(p, res.data), res.err
		}
	}
}
