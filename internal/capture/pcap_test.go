package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func TestPcapRoundTrip(t *testing.T) {
	frames := []Frame{
		{Data: []byte{1, 2, 3, 4}, Timestamp: time.Unix(1_700_000_000, 123_456_000), WireLen: 4},
		{Data: bytes.Repeat([]byte{0xAB}, 60), Timestamp: time.Unix(1_700_000_001, 0), WireLen: 1514},
	}

	var buf bytes.Buffer
	w, err := NewPcapWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range frames {
		if err := w.WriteFrame(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := NewPcapReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range frames {
		got, err := r.ReadFrame(context.Background())
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if !bytes.Equal(got.Data, want.Data) {
			t.Errorf("frame %d: data = %x, want %x", i, got.Data, want.Data)
		}
		if !got.Timestamp.Equal(want.Timestamp) {
			t.Errorf("frame %d: timestamp = %v, want %v", i, got.Timestamp, want.Timestamp)
		}
		if got.WireLen != want.WireLen {
			t.Errorf("frame %d: wire length = %d, want %d", i, got.WireLen, want.WireLen)
		}
	}
	if _, err := r.ReadFrame(context.Background()); !errors.Is(err, io.EOF) {
		t.Errorf("after last frame: err = %v, want io.EOF", err)
	}
}

// pcapBytes builds a pcap stream by hand with the given byte order and magic.
func pcapBytes(order binary.ByteOrder, magic, linkType uint32, records ...[]byte) []byte {
	hdr := make([]byte, globalHeaderLen)
	order.PutUint32(hdr[0:4], magic)
	order.PutUint16(hdr[4:6], 2)
	order.PutUint16(hdr[6:8], 4)
	order.PutUint32(hdr[16:20], 65535)
	order.PutUint32(hdr[20:24], linkType)
	out := hdr
	for _, data := range records {
		rec := make([]byte, recordHeaderLen)
		order.PutUint32(rec[0:4], 10)  // seconds
		order.PutUint32(rec[4:8], 500) // micro- or nanoseconds
		order.PutUint32(rec[8:12], uint32(len(data)))
		order.PutUint32(rec[12:16], uint32(len(data)))
		out = append(out, rec...)
		out = append(out, data...)
	}
	return out
}

func TestPcapHeaderVariants(t *testing.T) {
	tests := []struct {
		name     string
		order    binary.ByteOrder
		magic    uint32
		wantNsec int
	}{
		{"little endian, microseconds", binary.LittleEndian, magicMicro, 500_000},
		{"big endian, microseconds", binary.BigEndian, magicMicro, 500_000},
		{"little endian, nanoseconds", binary.LittleEndian, magicNano, 500},
		{"big endian, nanoseconds", binary.BigEndian, magicNano, 500},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := pcapBytes(tt.order, tt.magic, LinkTypeEthernet, []byte{0xCA, 0xFE})
			r, err := NewPcapReader(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			f, err := r.ReadFrame(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(f.Data, []byte{0xCA, 0xFE}) {
				t.Errorf("data = %x", f.Data)
			}
			if f.Timestamp.Unix() != 10 || f.Timestamp.Nanosecond() != tt.wantNsec {
				t.Errorf("timestamp = %d.%09d, want 10.%09d", f.Timestamp.Unix(), f.Timestamp.Nanosecond(), tt.wantNsec)
			}
		})
	}
}

func TestPcapErrors(t *testing.T) {
	good := pcapBytes(binary.LittleEndian, magicMicro, LinkTypeEthernet, []byte{1, 2, 3, 4})

	t.Run("not a pcap", func(t *testing.T) {
		_, err := NewPcapReader(bytes.NewReader([]byte("this is not a capture file!")))
		if !errors.Is(err, ErrNotPcap) {
			t.Errorf("err = %v, want ErrNotPcap", err)
		}
	})
	t.Run("pcapng", func(t *testing.T) {
		ng := append([]byte{0x0A, 0x0D, 0x0D, 0x0A}, make([]byte, 28)...)
		if _, err := NewPcapReader(bytes.NewReader(ng)); !errors.Is(err, ErrNotPcap) {
			t.Errorf("err = %v, want ErrNotPcap", err)
		}
	})
	t.Run("short header", func(t *testing.T) {
		if _, err := NewPcapReader(bytes.NewReader(good[:10])); err == nil {
			t.Error("expected an error")
		}
	})
	t.Run("unsupported link type", func(t *testing.T) {
		data := pcapBytes(binary.LittleEndian, magicMicro, 113) // Linux "cooked" capture
		if _, err := NewPcapReader(bytes.NewReader(data)); err == nil {
			t.Error("expected an error")
		}
	})
	t.Run("truncated record", func(t *testing.T) {
		r, err := NewPcapReader(bytes.NewReader(good[:len(good)-2]))
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.ReadFrame(context.Background())
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("err = %v, want a truncation error", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		r, err := NewPcapReader(bytes.NewReader(good))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.ReadFrame(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}
