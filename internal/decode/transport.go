package decode

// ChecksumStatus is the result of verifying a TCP, UDP or ICMP checksum.
type ChecksumStatus uint8

const (
	// ChecksumUnknown: it could not be verified (fragment or truncated capture).
	ChecksumUnknown ChecksumStatus = iota
	// ChecksumOK: the checksum verifies.
	ChecksumOK
	// ChecksumBad: the checksum does not verify.
	ChecksumBad
	// ChecksumNotPresent: UDP over IPv4 with a checksum field of 0.
	ChecksumNotPresent
)

func (s ChecksumStatus) String() string {
	switch s {
	case ChecksumOK:
		return "ok"
	case ChecksumBad:
		return "bad"
	case ChecksumNotPresent:
		return "none"
	default:
		return "unknown"
	}
}

// complete reports whether segment is the whole transport segment described
// by ip, which is required to verify its checksum.
func complete(segment []byte, ip *IPv4) bool {
	if ip.IsFragment() {
		return false // the rest of the data is in other packets
	}
	return len(segment) == int(ip.TotalLength)-ip.HeaderLen()
}

// verifyTransport checks a TCP or UDP checksum, which covers the IPv4
// pseudo-header plus the whole segment (header and payload).
func verifyTransport(segment []byte, ip *IPv4) ChecksumStatus {
	if ip == nil || !complete(segment, ip) {
		return ChecksumUnknown
	}
	if Checksum(pseudoHeader(ip, len(segment)), segment) == 0 {
		return ChecksumOK
	}
	return ChecksumBad
}
