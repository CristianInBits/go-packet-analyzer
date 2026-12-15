//go:build !linux

package capture

import (
	"context"
	"errors"
	"runtime"
)

// ErrLiveUnsupported is returned by OpenLive on systems other than Linux.
var ErrLiveUnsupported = errors.New("live capture is only implemented on Linux (AF_PACKET); on " +
	runtime.GOOS + " read a file with -r capture.pcap, or run the Linux build inside WSL")

// LiveSource is not available on this platform.
type LiveSource struct{}

// OpenLive always fails outside Linux.
func OpenLive(string) (*LiveSource, error) { return nil, ErrLiveUnsupported }

// ReadFrame is never reached, because OpenLive cannot succeed.
func (*LiveSource) ReadFrame(context.Context) (Frame, error) { return Frame{}, ErrLiveUnsupported }

// Close does nothing.
func (*LiveSource) Close() error { return nil }
