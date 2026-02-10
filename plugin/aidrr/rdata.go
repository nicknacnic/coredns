package aidrr

import (
    "encoding/hex"
    "errors"
    "fmt"
    "strconv"
    "strings"

    "github.com/miekg/dns"
)

// Private-use RR type code (IANA range 65280-65534). We keep your existing 65400.
const TypeAID uint16 = 65400

// AIDRdata implements dns.PrivateRdata.
// Wire layout (v1) matches your earlier demo blob:
//
// version(1)
// flags(2)
// hash_algo(1)           1 = sha256
// agentid_len(1)         must be 32
// agentid(32)            sha256(canonical-json)
//
// uri_count(1)           currently 1
// uri_hash_algo(1)       1 = sha256
// uri_hash_len(1)        32
// uri_hash(32)           same as agentid (commit to JSON)
// uri_len(1)
// uri(uri_len bytes)
type AIDRdata struct {
    Version  uint8
    Flags    uint16
    HashAlgo uint8 // 1=sha256

    AgentID [32]byte

    URI string
}

// Register the mnemonic "AID" so zone files can use AID instead of TYPE65400.
// PrivateHandle wires type<->string mappings and the RR factory. [1](https://rfc-annotations.research.icann.org/rfc3597.html)[2](https://www.pentan.info/doc/rfc/3597.html)
func init() {
    dns.PrivateHandle("AID", TypeAID, func() dns.PrivateRdata { return new(AIDRdata) })
}

// String returns the zonefile presentation.
func (a *AIDRdata) String() string {
    return fmt.Sprintf("v=%d flags=%d hash=sha256:%x uri=%q",
        a.Version, a.Flags, a.AgentID[:], a.URI)
}

// Parse parses the RDATA tokens from the zonefile.
// We accept key=value tokens:
//   v=1 flags=0 hash=sha256:<64hex> uri="https://..."
// Also accept the URI as a trailing bare token if uri= isn't used.
func (a *AIDRdata) Parse(tokens []string) error {
    // Defaults
    a.Version = 1
    a.Flags = 0
    a.HashAlgo = 1

    var haveHash bool
    var haveURI bool

    for _, t := range tokens {
        if strings.Contains(t, "=") {
            kv := strings.SplitN(t, "=", 2)
            k := strings.ToLower(strings.TrimSpace(kv[0]))
            v := strings.TrimSpace(kv[1])

            switch k {
            case "v", "ver", "version":
                n, err := strconv.ParseUint(v, 10, 8)
                if err != nil {
                    return fmt.Errorf("AID: invalid version %q: %w", v, err)
                }
                a.Version = uint8(n)

            case "flags":
                n, err := strconv.ParseUint(v, 10, 16)
                if err != nil {
                    return fmt.Errorf("AID: invalid flags %q: %w", v, err)
                }
                a.Flags = uint16(n)

            case "hash":
                // Expect sha256:<hex>
                if !strings.HasPrefix(strings.ToLower(v), "sha256:") {
                    return fmt.Errorf("AID: unsupported hash format %q (want sha256:<hex>)", v)
                }
                h := v[len("sha256:"):]
                raw, err := hex.DecodeString(h)
                if err != nil || len(raw) != 32 {
                    return fmt.Errorf("AID: invalid sha256 hex (need 32 bytes): %q", h)
                }
                copy(a.AgentID[:], raw)
                haveHash = true

            case "uri":
                // lexer may already strip quotes; if not, trim them.
                a.URI = strings.Trim(v, "\"")
                haveURI = true
            }
        } else {
            // If it's not key=value, treat as URI if we haven't seen one.
            if !haveURI {
                a.URI = strings.Trim(t, "\"")
                haveURI = true
            }
        }
    }

    if !haveHash {
        return errors.New("AID: missing required hash=sha256:<hex>")
    }
    if !haveURI || a.URI == "" {
        return errors.New("AID: missing required uri=...")
    }
    return nil
}

// Len returns RDATA length in octets.
func (a *AIDRdata) Len() int {
    uriLen := len([]byte(a.URI))
    // fixed part: 1+2+1+1+32 + 1 + 1+1+32 +1 = 73 bytes, plus uri bytes
    return 73 + uriLen
}

// Copy copies receiver into dst.
func (a *AIDRdata) Copy(dst dns.PrivateRdata) error {
    o, ok := dst.(*AIDRdata)
    if !ok {
        return fmt.Errorf("AID: Copy dst has wrong type %T", dst)
    }
    *o = *a
    return nil
}

// Pack encodes RDATA into buf and returns bytes written.
func (a *AIDRdata) Pack(buf []byte) (int, error) {
    uriBytes := []byte(a.URI)
    if len(uriBytes) > 255 {
        return 0, fmt.Errorf("AID: URI too long (%d), must be <=255", len(uriBytes))
    }
    if a.Len() > len(buf) {
        return 0, errors.New("AID: buffer too small")
    }

    off := 0
    buf[off] = a.Version
    off++

    buf[off] = byte(a.Flags >> 8)
    buf[off+1] = byte(a.Flags)
    off += 2

    buf[off] = a.HashAlgo
    off++

    buf[off] = 32 // agentid_len
    off++

    copy(buf[off:off+32], a.AgentID[:])
    off += 32

    // uri_count
    buf[off] = 1
    off++

    // uri_hash_algo + uri_hash_len + uri_hash
    buf[off] = a.HashAlgo
    off++
    buf[off] = 32
    off++
    copy(buf[off:off+32], a.AgentID[:])
    off += 32

    // uri_len + uri
    buf[off] = byte(len(uriBytes))
    off++
    copy(buf[off:off+len(uriBytes)], uriBytes)
    off += len(uriBytes)

    return off, nil
}

// Unpack decodes RDATA from buf and returns bytes consumed.
func (a *AIDRdata) Unpack(buf []byte) (int, error) {
    if len(buf) < 73 {
        return 0, errors.New("AID: rdata too short")
    }
    off := 0

    a.Version = buf[off]
    off++

    a.Flags = uint16(buf[off])<<8 | uint16(buf[off+1])
    off += 2

    a.HashAlgo = buf[off]
    off++

    aidLen := int(buf[off])
    off++
    if aidLen != 32 || len(buf) < off+32 {
        return 0, errors.New("AID: invalid agentid length")
    }
    copy(a.AgentID[:], buf[off:off+32])
    off += 32

    uriCount := int(buf[off])
    off++
    if uriCount < 1 {
        return 0, errors.New("AID: uri_count must be >= 1")
    }

    // Read first URI entry only (v1)
    if len(buf) < off+1+1+32+1 {
        return 0, errors.New("AID: rdata too short for uri entry")
    }
    _ = buf[off] // uri_hash_algo
    off++
    uHashLen := int(buf[off])
    off++
    if uHashLen != 32 || len(buf) < off+32 {
        return 0, errors.New("AID: invalid uri_hash_len")
    }
    off += 32 // skip uri_hash

    uriLen := int(buf[off])
    off++
    if len(buf) < off+uriLen {
        return 0, errors.New("AID: uri_len beyond buffer")
    }
    a.URI = string(buf[off : off+uriLen])
    off += uriLen

    return off, nil
}
