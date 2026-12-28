package templates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const MaxMJMLSize = 256 << 10

var ErrMJML = errors.New("invalid or unavailable MJML compiler")
var compilerSlots = make(chan struct{}, 4)

type limitedBuffer struct {
	buf       bytes.Buffer
	remaining int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, ErrMJML
	}
	n, e := b.buf.Write(p)
	b.remaining -= n
	return n, e
}
func (b *limitedBuffer) WriteString(s string) (int, error) { return b.Write([]byte(s)) }
func (b *limitedBuffer) Bytes() []byte                     { return b.buf.Bytes() }
func (b *limitedBuffer) String() string                    { return b.buf.String() }
func compilerPath() string {
	if p := os.Getenv("FLENOQ_MJML_COMPILER"); p != "" {
		return p
	}
	const installed = "/opt/flenoq-mjml/compile.cjs"
	if _, err := os.Stat(installed); err == nil {
		return installed
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return ""
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "../../../mjml-compiler/compile.cjs"))
}

// CompileMJML runs the pinned compiler without a shell or caller-controlled options.
func CompileMJML(ctx context.Context, source string) (Rendered, error) {
	if len(source) == 0 || len(source) > MaxMJMLSize {
		return Rendered{}, ErrMJML
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case compilerSlots <- struct{}{}:
		defer func() { <-compilerSlots }()
	case <-ctx.Done():
		return Rendered{}, ErrMJML
	}
	input, err := json.Marshal(map[string]string{"source": source})
	if err != nil {
		return Rendered{}, ErrMJML
	}
	cmd := exec.CommandContext(ctx, "node", "--max-old-space-size=128", compilerPath())
	cmd.Stdin = bytes.NewReader(input)
	out := &limitedBuffer{remaining: 8 << 20}
	cmd.Stdout = out
	cmd.Stderr = io.Discard
	runErr := cmd.Run()
	var r Rendered
	var failed struct {
		Errors []string `json:"errors"`
	}
	_ = json.Unmarshal(out.Bytes(), &failed)
	if runErr != nil || json.Unmarshal(out.Bytes(), &r) != nil || r.HTML == "" {
		if len(failed.Errors) > 0 {
			return Rendered{}, &CompileError{Errors: failed.Errors}
		}
		return Rendered{}, ErrMJML
	}
	return r, nil
}

// CompileError carries compiler diagnostics without exposing process internals.
type CompileError struct {
	Errors []string
}

func (e *CompileError) Error() string { return ErrMJML.Error() }
func (e *CompileError) Unwrap() error { return ErrMJML }
