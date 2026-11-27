// Adapts a blocking input reader to support cancellation between approval prompts.

package approval

import (
	"context"
	"io"
)

type inputPort interface {
	begin()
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
