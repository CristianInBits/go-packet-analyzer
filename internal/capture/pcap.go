package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// The classic libpcap file format (what tcpdump -w writes) is simple:
//
//	global header (24 bytes), then for each packet:
//	record header (16 bytes) + captured bytes
//
// Global header:
//
//	magic(4) version_major(2) version_minor(2) thiszone(4) sigfigs(4)
//	snaplen(4) linktype(4)
//
// Record header:
//
//	ts_sec(4) ts_frac(4) incl_len(4) orig_len(4)
//
// The magic number tells both the byte order the file was written in and
// the timestamp resolution (microseconds or nanoseconds).

const (
	magicMicro = 0xA1B2C3D4
	magicNano  = 0xA1B23C4D

	// LinkTypeEthernet is the only link type this tool decodes.
	LinkTypeEthernet = 1

	globalHeaderLen = 24
	recordHeaderLen = 16

	// maxFrameLen protects against corrupt files that claim huge records.
	maxFrameLen = 256 * 1024
)

// ErrNotPcap is returned when a file does not start with a pcap magic number.
// (pcapng files, the default in recent Wireshark, are a different format.)
var ErrNotPcap = errors.New("not a classic pcap file (pcapng is not supported; in Wireshark use \"Save As > pcap\")")

// PcapReader reads frames from a classic pcap stream.
type PcapReader struct {
	r        *bufio.Reader
	closer   io.Closer
	order    binary.ByteOrder
	nanos    bool
	SnapLen  uint32
	LinkType uint32
}

// OpenPcap opens a .pcap file.
func OpenPcap(path string) (*PcapReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	pr, err := NewPcapReader(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pr.closer = f
	return pr, nil
}

// NewPcapReader reads the global header from r.
func NewPcapReader(r io.Reader) (*PcapReader, error) {
	pr := &PcapReader{r: bufio.NewReaderSize(r, 64*1024)}

	var hdr [globalHeaderLen]byte
	if _, err := io.ReadFull(pr.r, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading pcap header: %w", err)
	}

	// Try both byte orders: the writer used its own CPU's order.
	switch {
	case binary.LittleEndian.Uint32(hdr[0:4]) == magicMicro:
		pr.order = binary.LittleEndian
	case binary.LittleEndian.Uint32(hdr[0:4]) == magicNano:
		pr.order, pr.nanos = binary.LittleEndian, true
	case binary.BigEndian.Uint32(hdr[0:4]) == magicMicro:
		pr.order = binary.BigEndian
	case binary.BigEndian.Uint32(hdr[0:4]) == magicNano:
		pr.order, pr.nanos = binary.BigEndian, true
	default:
		return nil, ErrNotPcap
	}

	pr.SnapLen = pr.order.Uint32(hdr[16:20])
	pr.LinkType = pr.order.Uint32(hdr[20:24])
	if pr.LinkType != LinkTypeEthernet {
		return nil, fmt.Errorf("unsupported link type %d (only Ethernet, 1, is supported)", pr.LinkType)
	}
	return pr, nil
}

// ReadFrame returns the next frame, or io.EOF at the end of the file.
func (pr *PcapReader) ReadFrame(ctx context.Context) (Frame, error) {
	if err := ctx.Err(); err != nil {
		return Frame{}, err
	}

	var rec [recordHeaderLen]byte
	if _, err := io.ReadFull(pr.r, rec[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, fmt.Errorf("pcap: truncated record header: %w", err)
		}
		return Frame{}, err // io.EOF: clean end of file
	}
	sec := pr.order.Uint32(rec[0:4])
	frac := pr.order.Uint32(rec[4:8])
	inclLen := pr.order.Uint32(rec[8:12])
	origLen := pr.order.Uint32(rec[12:16])

	if inclLen > maxFrameLen {
		return Frame{}, fmt.Errorf("pcap: record of %d bytes is too large, file is probably corrupt", inclLen)
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(pr.r, data); err != nil {
		return Frame{}, fmt.Errorf("pcap: truncated record: %w", err)
	}

	nsec := int64(frac) * 1000 // microseconds -> nanoseconds
	if pr.nanos {
		nsec = int64(frac)
	}
	return Frame{
		Data:      data,
		Timestamp: time.Unix(int64(sec), nsec),
		WireLen:   int(origLen),
	}, nil
}

// Close closes the underlying file, if the reader opened one.
func (pr *PcapReader) Close() error {
	if pr.closer != nil {
		return pr.closer.Close()
	}
	return nil
}

// PcapWriter writes frames as a classic, little-endian, microsecond pcap
// file that tcpdump and Wireshark can open.
type PcapWriter struct {
	w      *bufio.Writer
	closer io.Closer
}

// CreatePcap creates (or truncates) a .pcap file and writes its header.
func CreatePcap(path string) (*PcapWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	pw, err := NewPcapWriter(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	pw.closer = f
	return pw, nil
}

// NewPcapWriter writes the global header to w.
func NewPcapWriter(w io.Writer) (*PcapWriter, error) {
	pw := &PcapWriter{w: bufio.NewWriter(w)}
	var hdr [globalHeaderLen]byte
	le := binary.LittleEndian
	le.PutUint32(hdr[0:4], magicMicro)
	le.PutUint16(hdr[4:6], 2) // version 2.4
	le.PutUint16(hdr[6:8], 4)
	le.PutUint32(hdr[16:20], 65535) // snap length
	le.PutUint32(hdr[20:24], LinkTypeEthernet)
	if _, err := pw.w.Write(hdr[:]); err != nil {
		return nil, err
	}
	return pw, nil
}

// WriteFrame appends one frame.
func (pw *PcapWriter) WriteFrame(f Frame) error {
	var rec [recordHeaderLen]byte
	le := binary.LittleEndian
	le.PutUint32(rec[0:4], uint32(f.Timestamp.Unix()))
	le.PutUint32(rec[4:8], uint32(f.Timestamp.Nanosecond()/1000))
	le.PutUint32(rec[8:12], uint32(len(f.Data)))
	wire := f.WireLen
	if wire < len(f.Data) {
		wire = len(f.Data)
	}
	le.PutUint32(rec[12:16], uint32(wire))
	if _, err := pw.w.Write(rec[:]); err != nil {
		return err
	}
	_, err := pw.w.Write(f.Data)
	return err
}

// Close flushes buffered data and closes the file, if the writer created it.
func (pw *PcapWriter) Close() error {
	err := pw.w.Flush()
	if pw.closer != nil {
		if cerr := pw.closer.Close(); err == nil {
			err = cerr
		}
	}
	return err
}
