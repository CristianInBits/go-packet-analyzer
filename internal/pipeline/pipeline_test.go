package pipeline

import (
	"bytes"
	"context"
	"flag"
	"os"
	"testing"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/capture"
	"github.com/CristianInBits/go-packet-analyzer/internal/filter"
	"github.com/CristianInBits/go-packet-analyzer/internal/output"
)

// Run `go test ./internal/pipeline -update` to rewrite the golden file after
// an intentional change to the output format.
var update = flag.Bool("update", false, "rewrite testdata/sample.golden.txt")

const samplePcap = "../../testdata/sample.pcap"

func runFile(t *testing.T, f filter.Filter, count uint64) (string, uint64, uint64) {
	t.Helper()
	src, err := capture.OpenPcap(samplePcap)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	var out bytes.Buffer
	cfg := Config{Filter: f, Count: count, Printer: output.NewPrinter(&out, false)}
	c, err := Run(context.Background(), src, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), c.Seen, c.Shown
}

func TestFilters(t *testing.T) {
	tests := []struct {
		name      string
		proto     string
		host      string
		port      int
		wantShown uint64
	}{
		{"everything", "", "", 0, 18},
		{"tcp", "tcp", "", 0, 5},
		{"udp", "udp", "", 0, 6},
		{"icmp", "icmp", "", 0, 3},
		{"https", "tcp", "", 443, 4},
		{"dns", "", "", 53, 3},
		{"one host, fragments included", "", "198.51.100.1", 0, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := filter.New(tt.proto, tt.host, tt.port)
			if err != nil {
				t.Fatal(err)
			}
			_, seen, shown := runFile(t, f, 0)
			if seen != 18 {
				t.Errorf("seen = %d, want 18 (every frame is counted)", seen)
			}
			if shown != tt.wantShown {
				t.Errorf("shown = %d, want %d", shown, tt.wantShown)
			}
		})
	}
}

func TestCountStopsEarly(t *testing.T) {
	_, _, shown := runFile(t, filter.Filter{}, 4)
	if shown != 4 {
		t.Errorf("shown = %d, want 4", shown)
	}
}

// TestGoldenOutput compares the full text output with a reviewed copy.
func TestGoldenOutput(t *testing.T) {
	got, _, _ := runFile(t, filter.Filter{}, 0)
	const golden = "../../testdata/sample.golden.txt"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("output differs from %s (run with -update if the change is intended)\n--- got ---\n%s", golden, got)
	}
}

// endlessSource behaves like a live interface: it never runs out of frames
// and only stops when the context is cancelled.
type endlessSource struct{ frame []byte }

func (s endlessSource) ReadFrame(ctx context.Context) (capture.Frame, error) {
	if err := ctx.Err(); err != nil {
		return capture.Frame{}, err
	}
	data := append([]byte(nil), s.frame...)
	return capture.Frame{Data: data, Timestamp: time.Now(), WireLen: len(data)}, nil
}

func (endlessSource) Close() error { return nil }

func firstFrame(t *testing.T) []byte {
	t.Helper()
	src, err := capture.OpenPcap(samplePcap)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	f, err := src.ReadFrame(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return f.Data
}

// Cancelling the context (what Ctrl+C does) must make Run return promptly,
// after draining what was already captured.
func TestCancelStopsLiveSource(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	src := endlessSource{frame: firstFrame(t)}
	done := make(chan struct{})
	var shown uint64
	go func() {
		defer close(done)
		cfg := Config{Live: true, Quiet: true, Printer: output.NewPrinter(&bytes.Buffer{}, false)}
		c, err := Run(ctx, src, cfg)
		if err != nil {
			t.Error(err)
			return
		}
		shown = c.Shown
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
	if shown == 0 {
		t.Error("no packets were processed before cancellation")
	}
}

// With -c, Run must stop the source itself, even if it never ends.
func TestCountStopsLiveSource(t *testing.T) {
	src := endlessSource{frame: firstFrame(t)}
	done := make(chan uint64)
	go func() {
		cfg := Config{Live: true, Count: 100, Quiet: true, Printer: output.NewPrinter(&bytes.Buffer{}, false)}
		c, err := Run(context.Background(), src, cfg)
		if err != nil {
			t.Error(err)
		}
		done <- c.Shown
	}()
	select {
	case shown := <-done:
		if shown != 100 {
			t.Errorf("shown = %d, want 100", shown)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop after reaching the packet count")
	}
}
