package decode

import "errors"

// Sentinel errors. Decoders wrap them with context (which layer, how many
// bytes), so callers can still test for them with errors.Is.
var (
	// ErrTruncated means the buffer is shorter than the header says it is.
	ErrTruncated = errors.New("truncated")
	// ErrMalformed means a field holds a value the protocol does not allow.
	ErrMalformed = errors.New("malformed")
)
