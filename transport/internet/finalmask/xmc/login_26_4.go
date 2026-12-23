package xmc

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"time"
)

// Login protocol changes introduced by Minecraft 26.4 (protocol 778):
//
//   - the RSA encrypted shared secret and challenge are gone. The server sends
//     a per-connection salt and an X.509 X25519 public key, the client answers
//     with its own X.509 key and a 32-byte HMAC-SHA256 integrity tag over the
//     handshake transcript;
//   - HKDF-SHA256 derives two AES-128 CFB8 keys (one per direction) used with
//     IVs generated from the integrity tag;
//   - encryption and compression are enabled through apply_options /
//     options_applied and the options byte on Login Finished, instead of
//     taking effect as soon as the packet is sent.
//
// The password mode keeps the vanilla wire layout and signature formula: both
// X25519 key pairs are derived from a cached PBKDF2 master key plus the
// per-connection salt, so the client and server each check the other's public
// key. The transcript
// signature remains HMAC-SHA256(integrityKey(ECDH), transcript), which means
// any peer that completes the ECDH can verify it exactly like vanilla. The
// public keys are password verifiers, which is intentionally weaker than a
// PAKE: a captured handshake allows offline password guessing, so a strong
// password is required.

const (
	passwordKDFIterations = 100000
	passwordKDFKeyLength  = 32

	passwordMasterSaltLabel    = "xray.xmc.26.4.master.v1"
	passwordKeypairServerLabel = "xray.xmc.26.4.keypair.server.v1"
	passwordKeypairClientLabel = "xray.xmc.26.4.keypair.client.v1"

	loginTranscriptSeparator = 0x2b

	// connectionSaltSuffix is the fixed 24-byte constant Minecraft appends to
	// the per-connection salt before HKDF-Extract.
	connectionSaltSuffix = "\x2c\x57\xd3\x11\xd9\xda\xf2\x87\x73\x38\x2f\x89\x2c\x0a\x48\xfc\x5e\x4a\xc3\x55\x53\x3c\x9a\x90"

	// maxX25519PublicKeyLength is the bytearray limit of
	// ByteBufCodecs.X509_XDH_PUBLIC_KEY (256 + 128).
	maxX25519PublicKeyLength = 384

	connectionOptionEncryption  = 0x01
	connectionOptionCompression = 0x02

	// serverKeyRotationPeriod matches vanilla's default
	// key-rotation-period-seconds: the X25519 server key is reused across
	// connections and regenerated once it is older than this.
	serverKeyRotationPeriod = 60 * time.Second
)

// FixedBytes32 is the fixed-size 32-byte signature of ServerboundKeyPacket.
// Unlike Bytes it has no VarInt length prefix.
type FixedBytes32 [32]byte

func (v *FixedBytes32) readFrom(r io.Reader) error {
	if _, err := io.ReadFull(r, v[:]); err != nil {
		return fmt.Errorf("read fixed bytes: %w", err)
	}
	return nil
}

func (v *FixedBytes32) writeTo(w io.Writer) error {
	if _, err := w.Write(v[:]); err != nil {
		return fmt.Errorf("write fixed bytes: %w", err)
	}
	return nil
}

// Byte is one raw unsigned byte, such as the connection options flags.
type Byte byte

func (v *Byte) readFrom(r io.Reader) error {
	b, err := readByte(r)
	if err != nil {
		return err
	}
	*v = Byte(b)
	return nil
}

func (v *Byte) writeTo(w io.Writer) error {
	if _, err := w.Write([]byte{byte(*v)}); err != nil {
		return fmt.Errorf("write byte: %w", err)
	}
	return nil
}

// sessionKeys are the four HKDF outputs of one 26.4 login. streamAToB is
// server-to-client and streamBToA is client-to-server; the names follow
// Minecraft's side A (server) and side B (client).
type sessionKeys struct {
	streamAToB         []byte
	streamBToA         []byte
	authSignature      []byte
	integritySignature []byte
}

func hmacSHA256(key, first, second []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(first)
	if second != nil {
		_, _ = mac.Write(second)
	}
	return mac.Sum(nil)
}

// derivedPasswordKeys holds both X25519 key pairs of one password-mode
// connection. Both sides derive both pairs from the password's master key,
// protocol version and salt: the server checks the client public key and the
// client checks the server public key, while the signature stays the vanilla
// ECDH/HMAC one.
type derivedPasswordKeys struct {
	serverPrivate   *ecdh.PrivateKey
	clientPrivate   *ecdh.PrivateKey
	serverPublicDER []byte
	clientPublicDER []byte
}

var (
	passwordMasterMu    sync.Mutex
	passwordMasterCache = make(map[[32]byte][]byte)
)

// passwordMasterKey returns the PBKDF2-HMAC-SHA256 master key of a password.
// The derivation costs 100k iterations, so the result is cached per password
// for the lifetime of the process. Without the cache every unauthenticated
// Login Start could force one full PBKDF2 run, turning a cheap probe into a
// CPU amplification vector on the server.
func passwordMasterKey(password string) ([]byte, error) {
	key := sha256.Sum256([]byte(password))

	passwordMasterMu.Lock()
	defer passwordMasterMu.Unlock()
	if master, ok := passwordMasterCache[key]; ok {
		return master, nil
	}
	master, err := pbkdf2.Key(sha256.New, password, []byte(passwordMasterSaltLabel), passwordKDFIterations, passwordKDFKeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive password key: %w", err)
	}
	passwordMasterCache[key] = master
	return master, nil
}

// derivePasswordLoginKeys derives the per-connection key pairs from the cached
// master key. The per-connection salt and protocol version are bound into the
// HKDF info, so each connection still gets its own key pairs while PBKDF2 runs
// only once per password rather than once per connection.
func derivePasswordLoginKeys(password string, salt int64, protocolVersion int) (*derivedPasswordKeys, error) {
	master, err := passwordMasterKey(password)
	if err != nil {
		return nil, err
	}
	connectionInfo := make([]byte, 0, 4+8)
	connectionInfo = binary.BigEndian.AppendUint32(connectionInfo, uint32(int32(protocolVersion)))
	connectionInfo = binary.BigEndian.AppendUint64(connectionInfo, uint64(salt))

	serverSeed, err := hkdf.Expand(sha256.New, master, passwordKeypairServerLabel+string(connectionInfo), 32)
	if err != nil {
		return nil, fmt.Errorf("derive server password key: %w", err)
	}
	clientSeed, err := hkdf.Expand(sha256.New, master, passwordKeypairClientLabel+string(connectionInfo), 32)
	if err != nil {
		return nil, fmt.Errorf("derive client password key: %w", err)
	}
	serverPrivate, err := ecdh.X25519().NewPrivateKey(serverSeed)
	if err != nil {
		return nil, fmt.Errorf("derive server X25519 key: %w", err)
	}
	clientPrivate, err := ecdh.X25519().NewPrivateKey(clientSeed)
	if err != nil {
		return nil, fmt.Errorf("derive client X25519 key: %w", err)
	}
	serverPublicDER, err := marshalX25519PublicKey(serverPrivate.PublicKey())
	if err != nil {
		return nil, err
	}
	clientPublicDER, err := marshalX25519PublicKey(clientPrivate.PublicKey())
	if err != nil {
		return nil, err
	}
	return &derivedPasswordKeys{
		serverPrivate:   serverPrivate,
		clientPrivate:   clientPrivate,
		serverPublicDER: serverPublicDER,
		clientPublicDER: clientPublicDER,
	}, nil
}

// deriveSessionKeys performs the 26.4 HKDF derivation.
func deriveSessionKeys(sharedSecret []byte, salt int64, protocolVersion int, serverName, clientName string) (*sessionKeys, error) {
	ikm := sharedSecret

	saltInput := make([]byte, 8+len(connectionSaltSuffix))
	binary.BigEndian.PutUint64(saltInput, uint64(salt))
	copy(saltInput[8:], connectionSaltSuffix)

	prk, err := hkdf.Extract(sha256.New, ikm, saltInput)
	if err != nil {
		return nil, fmt.Errorf("extract session key: %w", err)
	}
	expand := func(info string, length int) ([]byte, error) {
		key, err := hkdf.Expand(sha256.New, prk, info, length)
		if err != nil {
			return nil, fmt.Errorf("expand session key: %w", err)
		}
		return key, nil
	}

	connectionParams := "a=" + serverName + ";b=" + clientName + ";protocol=" + fmt.Sprintf("%d", protocolVersion)
	authParams := "a=" + serverName + ";b=" + clientName

	keys := &sessionKeys{}
	if keys.streamAToB, err = expand("a_to_b;"+connectionParams, 16); err != nil {
		return nil, err
	}
	if keys.streamBToA, err = expand("b_to_a;"+connectionParams, 16); err != nil {
		return nil, err
	}
	if keys.authSignature, err = expand("authenticate;"+authParams, 32); err != nil {
		return nil, err
	}
	if keys.integritySignature, err = expand("verify;"+authParams, 32); err != nil {
		return nil, err
	}
	return keys, nil
}

// loginTranscript builds the exact byte string Minecraft hashes with the
// integrity key:
//
//	Int(protocolVersion) || 0x2b || Long(salt) || 0x2b ||
//	byte(shouldAuthenticate ? 1 : 2) || 0x2b ||
//	serverName || 0x2b || serverPublicKey || 0x2b ||
//	clientName || 0x2b || clientPublicKey
//
// The public keys are the X.509 DER bytes exactly as sent in the key packets.
func loginTranscript(protocolVersion int, salt int64, shouldAuthenticate bool, serverName string, serverPublicKey []byte, clientName string, clientPublicKey []byte) []byte {
	flag := byte(1)
	if !shouldAuthenticate {
		flag = 2
	}

	transcript := make([]byte, 0, 4+1+8+1+1+1+len(serverName)+1+len(serverPublicKey)+1+len(clientName)+1+len(clientPublicKey))
	transcript = binary.BigEndian.AppendUint32(transcript, uint32(int32(protocolVersion)))
	transcript = append(transcript, loginTranscriptSeparator)
	transcript = binary.BigEndian.AppendUint64(transcript, uint64(salt))
	transcript = append(transcript, loginTranscriptSeparator, flag, loginTranscriptSeparator)
	transcript = append(transcript, serverName...)
	transcript = append(transcript, loginTranscriptSeparator)
	transcript = append(transcript, serverPublicKey...)
	transcript = append(transcript, loginTranscriptSeparator)
	transcript = append(transcript, clientName...)
	transcript = append(transcript, loginTranscriptSeparator)
	transcript = append(transcript, clientPublicKey...)
	return transcript
}

// integrityDigest computes the vanilla 26.4 signature over the transcript.
func integrityDigest(key []byte, transcript []byte) []byte {
	return hmacSHA256(key, transcript, nil)
}

// computeAuthDigest computes the session server hash of 26.4:
// Base32Hex(HMAC-SHA256(authSignature, serverPublicKey || 0x2b ||
// clientPublicKey)[:25]). The hex alphabet is 0-9A-V and 25 bytes encode to
// exactly 40 characters without padding.
func computeAuthDigest(authSignature, serverPublicKey, clientPublicKey []byte) string {
	mac := hmac.New(sha256.New, authSignature)
	_, _ = mac.Write(serverPublicKey)
	_, _ = mac.Write([]byte{loginTranscriptSeparator})
	_, _ = mac.Write(clientPublicKey)
	digest := mac.Sum(nil)
	return base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:25])
}

// javaByteArrayHashCode mirrors java.util.Arrays.hashCode(byte[]): signed
// bytes accumulated with the 31 multiplier in Java int arithmetic.
func javaByteArrayHashCode(value []byte) int32 {
	var hash int32 = 1
	for _, b := range value {
		hash = 31*hash + int32(int8(b))
	}
	return hash
}

// javaRandom mirrors the 48-bit LCG of java.util.Random. Minecraft seeds one
// Random with Arrays.hashCode(signature), then calls nextBytes(16) twice (once
// for server-to-client and once for client-to-server) on the same instance.
type javaRandom struct {
	state uint64
}

func newJavaRandom(seed int64) *javaRandom {
	return &javaRandom{state: (uint64(seed) ^ 0x5deece66d) & ((1 << 48) - 1)}
}

func (r *javaRandom) nextInt() int32 {
	r.state = (r.state*0x5deece66d + 0xb) & ((1 << 48) - 1)
	return int32(r.state >> 16)
}

func (r *javaRandom) nextBytes(length int) []byte {
	out := make([]byte, length)
	for i := 0; i < length; {
		rnd := r.nextInt()
		for n := min(length-i, 4); n > 0; n-- {
			out[i] = byte(rnd)
			i++
			rnd >>= 8
		}
	}
	return out
}

// javaIVPair derives the two CFB8 IVs exactly like Minecraft's
// StreamCryptoUtils.IVGenerator.
func javaIVPair(signature []byte) (serverToClient, clientToServer []byte) {
	generator := newJavaRandom(int64(javaByteArrayHashCode(signature)))
	return generator.nextBytes(16), generator.nextBytes(16)
}

// parseX25519PublicKey decodes an X.509 SubjectPublicKeyInfo X25519 key and
// enforces the same size limit as ByteBufCodecs.X509_XDH_PUBLIC_KEY.
func parseX25519PublicKey(der []byte) (*ecdh.PublicKey, error) {
	if len(der) == 0 || len(der) > maxX25519PublicKeyLength {
		return nil, fmt.Errorf("bad X25519 public key length: %d", len(der))
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse X25519 public key: %w", err)
	}
	key, ok := parsed.(*ecdh.PublicKey)
	if !ok || key.Curve() != ecdh.X25519() {
		return nil, fmt.Errorf("public key is not X25519")
	}
	return key, nil
}

// marshalX25519PublicKey returns the X.509 DER encoding Minecraft sends and
// hashes in the transcript.
func marshalX25519PublicKey(key *ecdh.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal X25519 public key: %w", err)
	}
	if len(der) > maxX25519PublicKeyLength {
		return nil, fmt.Errorf("X25519 public key is too long: %d", len(der))
	}
	return der, nil
}

func newX25519Key() (*ecdh.PrivateKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 key: %w", err)
	}
	return key, nil
}

func generateConnectionSalt() (int64, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0, fmt.Errorf("generate connection salt: %w", err)
	}
	return int64(binary.BigEndian.Uint64(raw[:])), nil
}

var serverX25519KeyCache struct {
	mu        sync.Mutex
	key       *ecdh.PrivateKey
	generated time.Time
}

// currentServerX25519Key returns the process-wide server key, rotating it like
// a vanilla server does. A failed generation leaves the previous key in place.
func currentServerX25519Key() (*ecdh.PrivateKey, error) {
	serverX25519KeyCache.mu.Lock()
	defer serverX25519KeyCache.mu.Unlock()
	if serverX25519KeyCache.key == nil || time.Since(serverX25519KeyCache.generated) > serverKeyRotationPeriod {
		key, err := newX25519Key()
		if err != nil {
			if serverX25519KeyCache.key != nil {
				return serverX25519KeyCache.key, nil
			}
			return nil, err
		}
		serverX25519KeyCache.key = key
		serverX25519KeyCache.generated = time.Now()
	}
	return serverX25519KeyCache.key, nil
}

// signaturesEqual compares 32-byte tags in constant time. Length mismatches
// are folded in rather than returned early.
func signaturesEqual(a, b []byte) bool {
	if len(a) != 32 || len(b) != 32 {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// connectionOptions is the subset of the options bitfield this mask implements.
func connectionOptions(flags Byte) (encryption, compression bool) {
	return flags&connectionOptionEncryption != 0, flags&connectionOptionCompression != 0
}
