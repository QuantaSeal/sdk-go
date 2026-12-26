package quantaseal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strconv"
	"strings"
)

const (
	vaultContext = "quantaseal-private-vault-v2"
	vaultFormat  = 2
	vaultBlock   = 256
)

var (
	ErrPrivateVault    = errors.New("quantaseal: the private entry was changed, is damaged or needs a different vault key")
	ErrVaultKeyText    = errors.New("quantaseal: not a complete vault key or access code, or it contains a typing error")
	ErrVaultServer     = errors.New("quantaseal: the server returned something the sealed list of this vault does not allow")
	ErrVaultKeyMissing = errors.New("quantaseal: this account has a private vault; set Client.VaultKey first")
	// ErrConnectionReadable stops a login from being sent before the caller accepts who can read it.
	ErrConnectionReadable = errors.New("quantaseal: QuantaSeal can read the login and traffic of a connection it runs; nothing was sent; use the connector you run yourself, or set ReadableByQuantaseal")

	vaultSecretText = regexp.MustCompile(`^(qsvk1|qsvi1)_([0-9a-f]{64})_([0-9a-f]{8})$`)
)

type SealedPart struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type deviceEncrypted struct {
	V     int    `json:"v"`
	Alg   string `json:"alg"`
	KDF   string `json:"kdf"`
	KeyID string `json:"key_id"`
	Salt  string `json:"salt"`
}

type PrivateLabel struct {
	deviceEncrypted
	ItemID   string     `json:"item_id"`
	Revision int        `json:"revision"`
	Label    SealedPart `json:"label"`
}

type PrivatePayload struct {
	PrivateLabel
	Secret SealedPart `json:"secret"`
}

type SealedManifest struct {
	deviceEncrypted
	Version int        `json:"version"`
	Content SealedPart `json:"content"`
}

type EntryLabel struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Metadata Json   `json:"metadata"`
}

type VaultManifest struct {
	Version int            `json:"-"`
	Items   map[string]int `json:"items"`
	Deleted map[string]int `json:"deleted"`
}

func NewVaultManifest() *VaultManifest {
	return &VaultManifest{Version: 1, Items: map[string]int{}, Deleted: map[string]int{}}
}

func (m *VaultManifest) after(itemID string, revision int, deleted bool) *VaultManifest {
	next := &VaultManifest{Version: m.Version + 1, Items: maps.Clone(m.Items), Deleted: maps.Clone(m.Deleted)}
	delete(next.Items, itemID)
	delete(next.Deleted, itemID)
	if deleted {
		next.Deleted[itemID] = revision
	} else {
		next.Items[itemID] = revision
	}
	return next
}

func (m *VaultManifest) problem(entryID string, entry *PrivateLabel) string {
	if entry.ItemID != itemID(entryID) {
		return "the server returned a different entry than the one asked for"
	}
	if m == nil {
		return "the server did not return the sealed list of this vault"
	}
	if _, gone := m.Deleted[entry.ItemID]; gone {
		return "this entry was deleted, but the server still returns it"
	}
	if entry.Revision < m.Items[entry.ItemID] {
		return "the server returned an older copy of this entry"
	}
	return ""
}

func itemID(entryID string) string {
	return strings.ToLower(strings.ReplaceAll(entryID, "-", ""))
}

type WrappedVaultKey struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type AccessCodeRequest struct {
	InviteID   string          `json:"invite_id"`
	KeyID      string          `json:"key_id"`
	WrappedKey WrappedVaultKey `json:"wrapped_key"`
}

type VaultKey struct {
	raw   []byte
	keyID string
}

func randomBytes(length int) ([]byte, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	return b, err
}

func hkdfSHA512(key []byte, purpose string, length int, salt []byte) []byte {
	return hkdf(key, vaultContext+" "+purpose, length, salt)
}

func hkdf(key []byte, info string, length int, salt []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha512.Size)
	}
	extract := hmac.New(sha512.New, salt)
	extract.Write(key)
	expand := hmac.New(sha512.New, extract.Sum(nil))
	expand.Write([]byte(info))
	expand.Write([]byte{1})
	return expand.Sum(nil)[:length]
}

func vaultCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func vaultBinding(purpose string, parts ...string) []byte {
	return []byte(strings.Join(append([]string{vaultContext + " " + purpose}, parts...), "\x00"))
}

func secretToText(prefix string, raw []byte) string {
	sum := sha256.Sum256(raw)
	return prefix + "_" + hex.EncodeToString(raw) + "_" + hex.EncodeToString(sum[:4])
}

func secretFromText(prefix, text string) ([]byte, error) {
	match := vaultSecretText.FindStringSubmatch(strings.TrimSpace(text))
	if match == nil || match[1] != prefix {
		return nil, ErrVaultKeyText
	}
	raw, err := hex.DecodeString(match[2])
	if err != nil {
		return nil, ErrVaultKeyText
	}
	if subtle.ConstantTimeCompare([]byte(secretToText(prefix, raw)), []byte(match[0])) != 1 {
		return nil, ErrVaultKeyText
	}
	return raw, nil
}

func newVaultKey(raw []byte) *VaultKey {
	return &VaultKey{raw: raw, keyID: hex.EncodeToString(hkdfSHA512(raw, "key-id", 16, nil))}
}

func GenerateVaultKey() (*VaultKey, error) {
	raw, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	return newVaultKey(raw), nil
}

func ParseVaultKey(text string) (*VaultKey, error) {
	raw, err := secretFromText("qsvk1", text)
	if err != nil {
		return nil, err
	}
	return newVaultKey(raw), nil
}

func (k *VaultKey) KeyID() string { return k.keyID }

func (k *VaultKey) RecoveryText() string { return secretToText("qsvk1", k.raw) }

func (k *VaultKey) String() string { return "VaultKey(" + k.keyID + ")" }

func (k *VaultKey) GoString() string { return k.String() }

func (k *VaultKey) WriteProof() string {
	return hex.EncodeToString(hkdfSHA512(k.raw, "write-proof", 32, nil))
}

func (k *VaultKey) outer() (deviceEncrypted, []byte, error) {
	salt, err := randomBytes(32)
	return deviceEncrypted{
		V: vaultFormat, Alg: "AES-256-GCM", KDF: "HKDF-SHA-512", KeyID: k.keyID,
		Salt: base64.StdEncoding.EncodeToString(salt),
	}, salt, err
}

func (k *VaultKey) sealPart(purpose string, content any, salt []byte, bound ...string) (SealedPart, error) {
	body, err := json.Marshal(content)
	if err != nil {
		return SealedPart{}, err
	}
	framed := make([]byte, (len(body)+4+vaultBlock-1)/vaultBlock*vaultBlock)
	binary.BigEndian.PutUint32(framed, uint32(len(body)))
	copy(framed[4:], body)
	nonce, err := randomBytes(12)
	if err != nil {
		return SealedPart{}, err
	}
	aead, err := vaultCipher(hkdfSHA512(k.raw, purpose, 32, salt))
	if err != nil {
		return SealedPart{}, err
	}
	aad := vaultBinding(purpose, append([]string{k.keyID}, bound...)...)
	return SealedPart{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(aead.Seal(nil, nonce, framed, aad)),
	}, nil
}

func (k *VaultKey) openPart(purpose string, outer deviceEncrypted, part SealedPart, into any, bound ...string) error {
	if outer.V != vaultFormat || outer.Alg != "AES-256-GCM" || outer.KDF != "HKDF-SHA-512" || outer.KeyID != k.keyID {
		return ErrPrivateVault
	}
	salt, err := base64.StdEncoding.DecodeString(outer.Salt)
	if err != nil {
		return ErrPrivateVault
	}
	aad := vaultBinding(purpose, append([]string{k.keyID}, bound...)...)
	framed, err := openGCM(hkdfSHA512(k.raw, purpose, 32, salt), part.Nonce, part.Ciphertext, aad)
	if err != nil {
		return err
	}
	if len(framed) < 4 || uint64(binary.BigEndian.Uint32(framed)) > uint64(len(framed)-4) {
		return ErrPrivateVault
	}
	if json.Unmarshal(framed[4:4+binary.BigEndian.Uint32(framed)], into) != nil {
		return ErrPrivateVault
	}
	return nil
}

func (k *VaultKey) Seal(label EntryLabel, secret Json) (*PrivatePayload, error) {
	id, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	return k.sealAt(label, secret, hex.EncodeToString(id), 1)
}

func (k *VaultKey) sealAt(label EntryLabel, secret Json, itemID string, revision int) (*PrivatePayload, error) {
	outer, salt, err := k.outer()
	if err != nil {
		return nil, err
	}
	if label.Metadata == nil {
		label.Metadata = Json{}
	}
	payload := &PrivatePayload{PrivateLabel: PrivateLabel{deviceEncrypted: outer, ItemID: itemID, Revision: revision}}
	if payload.Label, err = k.sealPart("label", label, salt, itemID, strconv.Itoa(revision)); err != nil {
		return nil, err
	}
	payload.Secret, err = k.sealPart("secret", secret, salt, itemID, strconv.Itoa(revision))
	return payload, err
}

func (k *VaultKey) OpenLabel(entry *PrivateLabel) (*EntryLabel, error) {
	if entry == nil {
		return nil, ErrPrivateVault
	}
	label := &EntryLabel{}
	if err := k.openPart("label", entry.deviceEncrypted, entry.Label, label, entry.ItemID, strconv.Itoa(entry.Revision)); err != nil {
		return nil, err
	}
	return label, nil
}

func (k *VaultKey) Open(entry *PrivatePayload) (Json, error) {
	if entry == nil {
		return nil, ErrPrivateVault
	}
	var secret Json
	err := k.openPart("secret", entry.deviceEncrypted, entry.Secret, &secret, entry.ItemID, strconv.Itoa(entry.Revision))
	if err != nil || secret == nil {
		return nil, ErrPrivateVault
	}
	return secret, nil
}

func (k *VaultKey) SealManifest(manifest *VaultManifest) (*SealedManifest, error) {
	outer, salt, err := k.outer()
	if err != nil {
		return nil, err
	}
	content, err := k.sealPart("manifest", manifest, salt, strconv.Itoa(manifest.Version))
	return &SealedManifest{deviceEncrypted: outer, Version: manifest.Version, Content: content}, err
}

func (k *VaultKey) OpenManifest(sealed *SealedManifest) (*VaultManifest, error) {
	manifest := NewVaultManifest()
	manifest.Version = sealed.Version
	err := k.openPart("manifest", sealed.deviceEncrypted, sealed.Content, manifest, strconv.Itoa(sealed.Version))
	if err != nil || manifest.Items == nil || manifest.Deleted == nil {
		return nil, ErrPrivateVault
	}
	return manifest, nil
}

func (k *VaultKey) manifestWrite(manifest *VaultManifest) (Json, error) {
	sealed, err := k.SealManifest(manifest)
	return Json{"write_proof": k.WriteProof(), "manifest": sealed}, err
}

func serverProblem(problem string) error {
	return fmt.Errorf("%w: %s", ErrVaultServer, problem)
}

func openGCM(key []byte, nonceText, sealedText string, binding []byte) ([]byte, error) {
	nonce, nonceErr := base64.StdEncoding.DecodeString(nonceText)
	sealed, sealedErr := base64.StdEncoding.DecodeString(sealedText)
	if nonceErr != nil || sealedErr != nil || len(nonce) != 12 {
		return nil, ErrPrivateVault
	}
	aead, err := vaultCipher(key)
	if err != nil {
		return nil, err
	}
	opened, err := aead.Open(nil, nonce, sealed, binding)
	if err != nil {
		return nil, ErrPrivateVault
	}
	return opened, nil
}

func (k *VaultKey) CreateAccessCode() (string, *AccessCodeRequest, error) {
	random, err := randomBytes(32 + 12)
	if err != nil {
		return "", nil, err
	}
	code, nonce := random[:32], random[32:]
	inviteID := hex.EncodeToString(hkdfSHA512(code, "invite-id", 16, nil))
	aead, err := vaultCipher(hkdfSHA512(code, "invite-key", 32, nil))
	if err != nil {
		return "", nil, err
	}
	return secretToText("qsvi1", code), &AccessCodeRequest{
		InviteID: inviteID,
		KeyID:    k.keyID,
		WrappedKey: WrappedVaultKey{
			Nonce:      base64.StdEncoding.EncodeToString(nonce),
			Ciphertext: base64.StdEncoding.EncodeToString(aead.Seal(nil, nonce, k.raw, vaultBinding("invite", k.keyID, inviteID))),
		},
	}, nil
}

func AccessCodeID(code string) (string, error) {
	raw, err := secretFromText("qsvi1", code)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(hkdfSHA512(raw, "invite-id", 16, nil)), nil
}

func OpenAccessCode(code, keyID string, wrapped WrappedVaultKey) (*VaultKey, error) {
	rawCode, err := secretFromText("qsvi1", code)
	if err != nil {
		return nil, err
	}
	inviteID := hex.EncodeToString(hkdfSHA512(rawCode, "invite-id", 16, nil))
	raw, err := openGCM(hkdfSHA512(rawCode, "invite-key", 32, nil), wrapped.Nonce, wrapped.Ciphertext, vaultBinding("invite", keyID, inviteID))
	if err != nil {
		return nil, err
	}
	key := newVaultKey(raw)
	if len(raw) != 32 || key.keyID != keyID {
		return nil, ErrPrivateVault
	}
	return key, nil
}
