package approval

import (
	"context"
	"io"
)

// inputPort is the broker's view of operator input. Callers hold the
// broker's prompt turn, so implementations need no locking of their own.
type inputPort interface {
	begin()
	// read reads up to len(p) bytes, returning early with ctx.Err() when ctx
	// is done.
	read(ctx context.Context, p []byte) (int, error)
}

type asyncPort struct {
	r       io.Reader
	pending chan asyncResult
}

type asyncResult struct {
	data []byte
	err  error
}

func (a *asyncPort) begin() {
	select {
	case <-a.pending:
		a.pending = nil
	default:
	}
}

func (a *asyncPort) read(ctx context.Context, p []byte) (int, error) {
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
		a.pending = ch
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case res := <-a.pending:
		a.pending = nil
		return copy(p, res.data), res.err
	}
}
