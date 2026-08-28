// Package deeplink builds the TrustTunnel tt:// deep link.
//
// The wire format is a flat sequence of TLV entries — varint(tag) ‖ varint(len)
// ‖ value — where the varints are QUIC/RFC 9000 §16 variable-length integers, and
// the whole payload is unpadded base64url behind a "tt://?" prefix. The encoding
// is verified byte-for-byte against the real endpoint's own `-f deeplink` output
// (see the golden test), which is a stronger oracle than the HTML reference.
//
// The panel emits the field set the endpoint's deep-link decoder expects
// (version, hostname, addresses, optional custom_sni, username, password,
// upstream_protocol, optional client_random_prefix, optional name). It
// deliberately does NOT embed the server certificate (tag 0x08) the endpoint
// includes: the panel serves ACME
// certificates the client verifies through the public CA set, and a ~800-byte
// cert would bloat the QR for no benefit.
package deeplink

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// TLV tags (full set mirrored from the HTML decoder reference).
const (
	TagVersion            uint64 = 0x00
	TagHostname           uint64 = 0x01
	TagAddresses          uint64 = 0x02 // repeatable
	TagCustomSNI          uint64 = 0x03
	TagHasIPv6            uint64 = 0x04
	TagUsername           uint64 = 0x05
	TagPassword           uint64 = 0x06
	TagSkipVerification   uint64 = 0x07
	TagCertificate        uint64 = 0x08
	TagUpstreamProtocol   uint64 = 0x09
	TagAntiDPI            uint64 = 0x0A
	TagClientRandomPrefix uint64 = 0x0B
	TagName               uint64 = 0x0C
	TagDNSUpstreams       uint64 = 0x0D
)

// upstream_protocol values.
const (
	ProtocolHTTP2 byte = 0x01
	ProtocolHTTP3 byte = 0x02
)

// Version is the only version this encoder speaks.
const Version byte = 0x01

// URIPrefix precedes the base64url payload.
const URIPrefix = "tt://?"

// Config is the per-user connection profile a deep link carries.
type Config struct {
	Hostname           string
	Addresses          []string // host:port list; at least one expected
	CustomSNI          string   // optional: SNI to present instead of Hostname
	Username           string
	Password           string
	QUIC               bool   // true → HTTP/3 upstream, else HTTP/2
	ClientRandomPrefix string // optional
	Name               string // optional display name
}

// Encode renders the TLV payload (no prefix, no base64).
func (c Config) Encode() []byte {
	var b []byte
	b = appendTLV(b, TagVersion, []byte{Version})
	b = appendTLV(b, TagHostname, []byte(c.Hostname))
	for _, a := range c.Addresses {
		b = appendTLV(b, TagAddresses, []byte(a))
	}
	if c.CustomSNI != "" {
		b = appendTLV(b, TagCustomSNI, []byte(c.CustomSNI))
	}
	b = appendTLV(b, TagUsername, []byte(c.Username))
	b = appendTLV(b, TagPassword, []byte(c.Password))
	proto := ProtocolHTTP2
	if c.QUIC {
		proto = ProtocolHTTP3
	}
	b = appendTLV(b, TagUpstreamProtocol, []byte{proto})
	if c.ClientRandomPrefix != "" {
		b = appendTLV(b, TagClientRandomPrefix, []byte(c.ClientRandomPrefix))
	}
	if c.Name != "" {
		b = appendTLV(b, TagName, []byte(c.Name))
	}
	return b
}

// URI renders the full tt:// deep link.
func (c Config) URI() string {
	return URIPrefix + base64.RawURLEncoding.EncodeToString(c.Encode())
}

// Entry is one decoded TLV field. Value aliases the input buffer.
type Entry struct {
	Tag   uint64
	Value []byte
}

// Decode parses a payload into its TLV entries, preserving order and repeats.
func Decode(payload []byte) ([]Entry, error) {
	var out []Entry
	for o := 0; o < len(payload); {
		tag, n, err := readVarint(payload, o)
		if err != nil {
			return nil, fmt.Errorf("tag: %w", err)
		}
		o += n
		length, n, err := readVarint(payload, o)
		if err != nil {
			return nil, fmt.Errorf("length: %w", err)
		}
		o += n
		if o+int(length) > len(payload) {
			return nil, fmt.Errorf("value of tag 0x%02x runs past end of buffer", tag)
		}
		out = append(out, Entry{Tag: tag, Value: payload[o : o+int(length)]})
		o += int(length)
	}
	return out, nil
}

// DecodeURI parses a tt:// deep link into its entries.
func DecodeURI(uri string) ([]Entry, error) {
	if len(uri) < len(URIPrefix) || uri[:len(URIPrefix)] != URIPrefix {
		return nil, errors.New("not a tt:// deep link")
	}
	raw, err := base64.RawURLEncoding.DecodeString(uri[len(URIPrefix):])
	if err != nil {
		return nil, fmt.Errorf("base64url: %w", err)
	}
	return Decode(raw)
}

// --- QUIC varints (RFC 9000 §16) ---

// appendTLV writes one entry: varint(tag) ‖ varint(len) ‖ value.
func appendTLV(b []byte, tag uint64, value []byte) []byte {
	b = appendVarint(b, tag)
	b = appendVarint(b, uint64(len(value)))
	return append(b, value...)
}

// appendVarint writes v in the shortest of the four QUIC encodings. The two
// high bits of the first byte select the length: 00→1, 01→2, 10→4, 11→8 bytes.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(0x40|v>>8), byte(v))
	case v < 1<<30:
		return append(b, byte(0x80|v>>24), byte(v>>16), byte(v>>8), byte(v))
	case v < 1<<62:
		return append(b,
			byte(0xc0|v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	default:
		panic("deeplink: varint value exceeds 2^62")
	}
}

func readVarint(buf []byte, off int) (value uint64, n int, err error) {
	if off >= len(buf) {
		return 0, 0, errors.New("unexpected end of buffer")
	}
	n = 1 << (buf[off] >> 6)
	if off+n > len(buf) {
		return 0, 0, errors.New("varint runs past end of buffer")
	}
	value = uint64(buf[off] & 0x3f)
	for i := 1; i < n; i++ {
		value = value<<8 | uint64(buf[off+i])
	}
	return value, n, nil
}
