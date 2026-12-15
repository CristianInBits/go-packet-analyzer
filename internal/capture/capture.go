// Package capture provides packet sources: a live AF_PACKET socket (Linux)
// and a reader for classic .pcap files (any OS). It also writes .pcap files.
package capture

import (
	"context"
	"time"
)

// Frame is one raw link-layer frame as it came from the source.
type Frame struct {
	Data      []byte    // captured bytes (a fresh slice per frame)
	Timestamp time.Time // when it was captured
	WireLen   int       // original length on the wire (>= len(Data))
}

// Source is anything that produces Ethernet frames.
//
// ReadFrame blocks until a frame is available. It returns io.EOF when there
// are no more frames, or ctx.Err() once ctx is cancelled.
type Source interface {
	ReadFrame(ctx context.Context) (Frame, error)
	Close() error
}
