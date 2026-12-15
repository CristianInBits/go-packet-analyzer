package decode

import "testing"

func TestChecksum(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want uint16
	}{
		{
			// A classic IPv4 header with its checksum field set to zero.
			// The correct checksum is 0xB861.
			name: "ipv4 header",
			data: []byte{
				0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
				0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01,
				0xc0, 0xa8, 0x00, 0xc7,
			},
			want: 0xB861,
		},
		{
			// The same header including its checksum must verify to zero.
			name: "ipv4 header verifies",
			data: []byte{
				0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
				0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01,
				0xc0, 0xa8, 0x00, 0xc7,
			},
			want: 0x0000,
		},
		{
			// RFC 1071 section 3 example: the sum is 0x2DDF0, which folds to
			// 0xDDF2, whose complement is 0x220D.
			name: "rfc 1071 example",
			data: []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7},
			want: 0x220D,
		},
		{
			// An odd final byte is padded with zero: 0x0102 + 0x0300.
			name: "odd length",
			data: []byte{0x01, 0x02, 0x03},
			want: ^uint16(0x0402),
		},
		{
			name: "empty",
			data: nil,
			want: 0xFFFF,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Checksum(tt.data); got != tt.want {
				t.Errorf("Checksum() = %#04x, want %#04x", got, tt.want)
			}
		})
	}
}

// Splitting the data into several parts must not change the result, as long
// as every part but the last has an even length (pseudo-header + segment).
func TestChecksumParts(t *testing.T) {
	data := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
	whole := Checksum(data)
	if got := Checksum(data[:4], data[4:]); got != whole {
		t.Errorf("Checksum(parts) = %#04x, want %#04x", got, whole)
	}
}
