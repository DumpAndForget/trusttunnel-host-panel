package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// PHC string format for Argon2id, the same layout the reference implementation
// and most libraries emit:
//
//	$argon2id$v=19$m=<KiB>,t=<time>,p=<threads>$<b64 salt>$<b64 hash>
//
// Storing the parameters inline is what lets VerifyPassphrase validate a hash
// made under older settings and flag it for rehash.

const argon2Version = 19 // 0x13, the only version x/crypto/argon2 implements

var b64 = base64.RawStdEncoding // PHC uses unpadded standard base64

func encodeArgon2(hash, salt []byte, p Argon2Params) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Version, p.MemoryK, p.Time, p.Threads,
		b64.EncodeToString(salt), b64.EncodeToString(hash))
}

func decodeArgon2(s string) (hash, salt []byte, p Argon2Params, err error) {
	parts := strings.Split(s, "$")
	// ["", "argon2id", "v=19", "m=..,t=..,p=..", "<salt>", "<hash>"]
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, nil, p, fmt.Errorf("not an argon2id verifier")
	}

	var ver int
	if _, err = fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2Version {
		return nil, nil, p, fmt.Errorf("unsupported argon2 version %q", parts[2])
	}
	if _, err = fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryK, &p.Time, &p.Threads); err != nil {
		return nil, nil, p, fmt.Errorf("bad argon2 parameters %q: %w", parts[3], err)
	}
	if salt, err = b64.DecodeString(parts[4]); err != nil {
		return nil, nil, p, fmt.Errorf("bad salt encoding: %w", err)
	}
	if hash, err = b64.DecodeString(parts[5]); err != nil {
		return nil, nil, p, fmt.Errorf("bad hash encoding: %w", err)
	}
	p.KeyLen = uint32(len(hash))
	if p.KeyLen == 0 || len(salt) == 0 {
		return nil, nil, p, fmt.Errorf("empty salt or hash")
	}
	return hash, salt, p, nil
}

func randRead(b []byte) error {
	_, err := rand.Read(b)
	return err
}
