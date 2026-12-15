package decode

// The Internet checksum (RFC 1071) is used by IPv4, TCP, UDP and ICMP.
//
// It is the 16-bit one's complement of the one's complement sum of all the
// 16-bit words being protected. In practice:
//
//  1. add every 16-bit big-endian word into a 32-bit accumulator,
//  2. fold the carries above bit 15 back into the low 16 bits,
//  3. invert the bits.
//
// A nice property is that a receiver can verify a header by summing it
// *including* the checksum field: a correct header folds to 0xFFFF, so the
// final inverted value is 0.

// sum adds b to acc as a sequence of big-endian 16-bit words.
// An odd trailing byte is treated as if it were padded with a zero byte.
func sum(acc uint32, b []byte) uint32 {
	n := len(b)
	for i := 0; i+1 < n; i += 2 {
		acc += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if n%2 == 1 {
		acc += uint32(b[n-1]) << 8
	}
	return acc
}

// fold reduces the 32-bit accumulator to 16 bits and inverts it.
func fold(acc uint32) uint16 {
	for acc>>16 != 0 {
		acc = (acc & 0xFFFF) + (acc >> 16)
	}
	return ^uint16(acc)
}

// Checksum computes the Internet checksum of the concatenation of parts.
// Every part except the last must have an even length (true for all the
// headers this package uses).
func Checksum(parts ...[]byte) uint16 {
	var acc uint32
	for _, p := range parts {
		acc = sum(acc, p)
	}
	return fold(acc)
}

// pseudoHeader builds the 12-byte IPv4 pseudo-header that TCP and UDP include
// in their checksum. It ties the transport segment to the IP addresses, so a
// segment delivered to the wrong host fails verification.
//
//	+--------+--------+--------+--------+
//	|          Source Address           |
//	+--------+--------+--------+--------+
//	|        Destination Address        |
//	+--------+--------+--------+--------+
//	|  zero  |protocol|  TCP/UDP length |
//	+--------+--------+--------+--------+
func pseudoHeader(ip *IPv4, length int) []byte {
	var ph [12]byte
	src, dst := ip.Src.As4(), ip.Dst.As4()
	copy(ph[0:4], src[:])
	copy(ph[4:8], dst[:])
	ph[9] = ip.Protocol
	ph[10] = byte(length >> 8)
	ph[11] = byte(length)
	return ph[:]
}
