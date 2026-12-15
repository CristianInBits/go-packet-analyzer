// Package pipeline wires the stages of the analyzer together with goroutines
// and channels:
//
//	source ──frames──▶ decode ──results──▶ filter ──results──▶ stats + output
//	(goroutine)        (goroutine)         (goroutine)         (Run's goroutine)
//
// Each stage reads from one channel and writes to the next, so capturing,
// decoding and printing overlap in time: while one packet is being printed,
// the next ones are already being decoded and captured.
//
// Shutdown works by closing channels, from the source downstream:
//
//  1. Ctrl+C (or reaching -c N) cancels the context.
//  2. Only the source stage watches the context: it stops reading and closes
//     its output channel.
//  3. Each later stage finishes its `for range` loop when its input channel
//     is closed, then closes its own output channel.
//  4. The last stage drains everything that was already captured, prints the
//     final statistics and returns.
//
// No packet that was already captured is lost, and no goroutine is leaked.
package pipeline

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/CristianInBits/go-packet-analyzer/internal/capture"
	"github.com/CristianInBits/go-packet-analyzer/internal/decode"
	"github.com/CristianInBits/go-packet-analyzer/internal/filter"
	"github.com/CristianInBits/go-packet-analyzer/internal/output"
	"github.com/CristianInBits/go-packet-analyzer/internal/stats"
)

// bufferSize is the capacity of each channel. A buffer absorbs short bursts
// of traffic while the terminal is busy printing; if the consumer is slower
// for a long time, the buffers fill up, the source blocks and the kernel
// starts dropping packets (as tcpdump does).
const bufferSize = 1024

// Config controls a run of the pipeline.
type Config struct {
	Filter filter.Filter
	// Count stops after this many shown packets (0 = no limit).
	Count uint64
	// Quiet hides the per-packet lines and shows only the statistics.
	Quiet bool
	// StatsEvery prints live statistics with this period (live capture only;
	// 0 = only at the end).
	StatsEvery time.Duration
	// Live is true when capturing from an interface rather than a file.
	Live bool
	// Save, if not nil, receives a copy of every shown packet.
	Save *capture.PcapWriter

	Printer *output.Printer
}

// result is what travels between the decode, filter and output stages.
type result struct {
	pkt     *decode.Packet
	err     error // decode error; pkt still holds the layers decoded so far
	matched bool  // set by the filter stage
}

// Run processes packets from src until it is exhausted or ctx is cancelled,
// and returns the final statistics.
func Run(ctx context.Context, src capture.Source, cfg Config) (*stats.Collector, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	frames := make(chan capture.Frame, bufferSize)
	decoded := make(chan result, bufferSize)
	filtered := make(chan result, bufferSize)
	sourceErr := make(chan error, 1)

	go func() { sourceErr <- readStage(ctx, src, frames) }()
	go decodeStage(frames, decoded)
	go filterStage(cfg.Filter, decoded, filtered)

	c, err := outputStage(cancel, cfg, filtered)
	if err != nil {
		return c, err
	}
	// filtered is closed, so the source goroutine has already returned.
	return c, <-sourceErr
}

// readStage reads frames until the source ends or ctx is cancelled.
func readStage(ctx context.Context, src capture.Source, out chan<- capture.Frame) error {
	defer close(out)
	for {
		f, err := src.ReadFrame(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil // normal end: file finished, Ctrl+C or -c reached
			}
			return err
		}
		out <- f
	}
}

// decodeStage turns raw frames into decoded packets.
func decodeStage(in <-chan capture.Frame, out chan<- result) {
	defer close(out)
	for f := range in {
		p, err := decode.Decode(f.Data, f.Timestamp, f.WireLen)
		out <- result{pkt: p, err: err}
	}
}

// filterStage marks which packets match the filter. Non-matching packets are
// still forwarded so that the statistics can count every packet seen.
func filterStage(f filter.Filter, in <-chan result, out chan<- result) {
	defer close(out)
	for r := range in {
		r.matched = f.Match(r.pkt)
		out <- r
	}
}

// outputStage owns the statistics: it is the only goroutine that touches
// them, so they need no locks.
func outputStage(cancel context.CancelFunc, cfg Config, in <-chan result) (*stats.Collector, error) {
	c := stats.New()
	pr := cfg.Printer
	start := time.Now()
	c.Tick(start) // the first live interval starts now

	// A nil channel blocks forever, so when there is no ticker the `case`
	// below is simply never chosen.
	var tick <-chan time.Time
	if cfg.Live && cfg.StatsEvery > 0 {
		t := time.NewTicker(cfg.StatsEvery)
		defer t.Stop()
		tick = t.C
	}

	if !cfg.Quiet {
		pr.Header()
	}

	limitReached := false
	for {
		select {
		case r, ok := <-in:
			if !ok {
				finish(c, cfg, start)
				return c, nil
			}
			c.AddSeen()
			if r.err != nil {
				c.AddDecodeError()
			}
			if !r.matched || limitReached {
				continue // keep draining, but show nothing more
			}

			c.Add(r.pkt)
			if !cfg.Quiet {
				pr.Packet(c.Shown, r.pkt, r.err)
			}
			if cfg.Save != nil {
				f := capture.Frame{Data: r.pkt.Raw, Timestamp: r.pkt.Timestamp, WireLen: r.pkt.WireLen}
				if err := cfg.Save.WriteFrame(f); err != nil {
					cancel()
					go func() { // let the upstream stages finish
						for range in {
						}
					}()
					return c, err
				}
			}
			if cfg.Count > 0 && c.Shown >= cfg.Count {
				limitReached = true
				cancel() // tell the source to stop; we keep draining
			}

		case now := <-tick:
			if cfg.Quiet {
				pr.Clear()
			}
			pr.Stats(c, now.Sub(start), c.Tick(now))
		}
	}
}

// finish prints the final statistics.
func finish(c *stats.Collector, cfg Config, start time.Time) {
	if !cfg.Live {
		// File: what matters is the span of the packets' own timestamps.
		cfg.Printer.Stats(c, c.Last.Sub(c.First), c.Average())
		return
	}
	// Live: how long we listened, including quiet periods.
	elapsed := time.Since(start)
	if cfg.Quiet && cfg.StatsEvery > 0 {
		cfg.Printer.Clear()
	}
	cfg.Printer.Stats(c, elapsed, c.Over(elapsed))
}
