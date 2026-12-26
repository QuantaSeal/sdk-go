package quantaseal

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

const (
	privateDataFormat = "quantaseal-private-data-v1"
	privateMagic      = "QSPD1"
	privatePrefix     = 57
	privateChunk      = 1024 * 1024
	privateTag        = 16
	sealedFileName    = "private.qspd"
	longestNameHeader = 512
	tokenAttempts     = 5

	partHeader = 1
	partMiddle = 2
	partLast   = 3
)

var (
	// ErrPrivateData means that data was changed, is damaged or belongs to a different vault key.
	ErrPrivateData = errors.New("quantaseal: the private data was changed, is damaged or needs a different vault key")
	// ErrDataReadable stops data from being sent before the caller accepts who can read it.
	ErrDataReadable = errors.New("quantaseal: QuantaSeal can read the data this feature works on; nothing was sent; set ReadableByQuantaseal to accept that")
	// ErrTokenServer means that the server answered with the token or value of something else.
	ErrTokenServer = errors.New("quantaseal: the server returned a token that belongs to another value")
	// ErrTokenShape means that no token of this kind can be made for the value.
	ErrTokenShape = errors.New("quantaseal: unknown token format, or preserve_last does not fit this value")

	digitFormats = []string{"ssn", "credit_card", "tfn", "medicare", "phone"}
	otherFormats = map[string]string{"email": "EML", "custom": "CST"}
)

type privateHeader struct {
	Size    int    `json:"size"`
	Name    string `json:"name,omitempty"`
	Type    string `json:"type,omitempty"`
	Context any    `json:"context,omitempty"`
}

type tokenContext struct {
	Token      string  `json:"token"`
	Format     string  `json:"format"`
	ContextTag *string `json:"context_tag"`
}

func (k *VaultKey) dataKey(purpose string, length int, salt []byte) []byte {
	return hkdf(k.raw, privateDataFormat+" "+purpose, length, salt)
}

func privateNonce(part byte, counter int) []byte {
	nonce := make([]byte, 12)
	nonce[0] = part
	binary.BigEndian.PutUint64(nonce[4:], uint64(counter))
	return nonce
}

func paddedLength(length int) int {
	return max(1, (length+vaultBlock-1)/vaultBlock) * vaultBlock
}

func isSealed(message []byte) bool { return bytes.HasPrefix(message, []byte(privateMagic)) }

func (k *VaultKey) sealData(data []byte, purpose string, header privateHeader) ([]byte, error) {
	salt, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	return k.sealDataWith(data, purpose, header, salt)
}

func (k *VaultKey) sealDataWith(data []byte, purpose string, header privateHeader, salt []byte) ([]byte, error) {
	header.Size = len(data)
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(header); err != nil {
		return nil, err
	}
	inside := bytes.TrimSuffix(body.Bytes(), []byte("\n"))
	framed := make([]byte, paddedLength(len(inside)+4))
	binary.BigEndian.PutUint32(framed, uint32(len(inside)))
	copy(framed[4:], inside)
	if purpose == "file" && len(framed) > longestNameHeader {
		return nil, errors.New("quantaseal: the file name is too long")
	}

	keyID, err := hex.DecodeString(k.keyID)
	if err != nil {
		return nil, err
	}
	prefix := slices.Concat([]byte(privateMagic), keyID, salt)
	prefix = binary.BigEndian.AppendUint32(prefix, uint32(len(framed)+privateTag))
	aead, err := vaultCipher(k.dataKey(purpose, 32, salt))
	if err != nil {
		return nil, err
	}
	content := make([]byte, paddedLength(len(data)))
	copy(content, data)
	last := (len(content) - 1) / privateChunk
	out := make([]byte, 0, len(prefix)+len(framed)+len(content)+(last+2)*privateTag)
	out = aead.Seal(append(out, prefix...), privateNonce(partHeader, 0), framed, prefix)
	for i := 0; i <= last; i++ {
		part := byte(partMiddle)
		if i == last {
			part = partLast
		}
		block := content[i*privateChunk : min((i+1)*privateChunk, len(content))]
		out = aead.Seal(out, privateNonce(part, i), block, prefix)
	}
	return out, nil
}

func (k *VaultKey) openHeader(message []byte, purpose string, context any) (cipher.AEAD, *privateHeader, int, error) {
	if len(message) < privatePrefix || !isSealed(message) || hex.EncodeToString(message[5:21]) != k.keyID {
		return nil, nil, 0, ErrPrivateData
	}
	prefix := message[:privatePrefix]
	end := min(privatePrefix+int(binary.BigEndian.Uint32(prefix[53:])), len(message))
	aead, err := vaultCipher(k.dataKey(purpose, 32, message[21:53]))
	if err != nil {
		return nil, nil, 0, err
	}
	framed, err := aead.Open(nil, privateNonce(partHeader, 0), message[privatePrefix:end], prefix)
	if err != nil {
		return nil, nil, 0, ErrPrivateData
	}
	header := &privateHeader{Context: context}
	if err := json.Unmarshal(framed[4:4+binary.BigEndian.Uint32(framed)], header); err != nil {
		return nil, nil, 0, ErrPrivateData
	}
	return aead, header, end, nil
}

func (k *VaultKey) openData(message []byte, purpose string, context any) ([]byte, *privateHeader, error) {
	aead, header, start, err := k.openHeader(message, purpose, context)
	if err != nil {
		return nil, nil, err
	}
	content := make([]byte, 0, len(message)-start)
	for i := 0; ; i++ {
		end, part := start+privateChunk+privateTag, byte(partMiddle)
		last := end >= len(message)
		if last {
			end, part = len(message), partLast
		}
		content, err = aead.Open(content, privateNonce(part, i), message[start:end], message[:privatePrefix])
		if err != nil {
			return nil, nil, ErrPrivateData
		}
		if last {
			break
		}
		start = end
	}
	if header.Size < 0 || header.Size > len(content) || len(content)-header.Size > vaultBlock {
		return nil, nil, ErrPrivateData
	}
	return content[:header.Size], header, nil
}

func digestToSign(data, salt []byte) []byte {
	digest := sha512.Sum512(slices.Concat(salt, data))
	return append([]byte("quantaseal-private-digest-v1\x00"), digest[:]...)
}

func onlyDigits(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, value)
}

func normalisedValue(value, format string) string {
	if slices.Contains(digitFormats, format) {
		return onlyDigits(value)
	}
	value = strings.Trim(value, " \t\r\n")
	if format != "email" {
		return value
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, value)
}

func (k *VaultKey) tokenIndex(value, format, contextTag string) string {
	mac := hmac.New(sha512.New, k.dataKey("token-index", 64, nil))
	mac.Write([]byte(format + "\x1f" + contextTag + "\x1f" + normalisedValue(value, format)))
	return hex.EncodeToString(mac.Sum(nil)[:32])
}

func luhnValid(digits []byte) bool {
	sum := 0
	for i := range digits {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

func randomDigit() (byte, error) {
	b := make([]byte, 1)
	for {
		if _, err := rand.Read(b); err != nil {
			return 0, err
		}
		if b[0] < 250 {
			return '0' + b[0]%10, nil
		}
	}
}

func newToken(value, format string, preserveLast int) (string, error) {
	if prefix, ok := otherFormats[format]; ok && preserveLast == 0 {
		raw, err := randomBytes(16)
		return prefix + "-" + hex.EncodeToString(raw), err
	}
	original := []byte(onlyDigits(value))
	count := len(original)
	if !slices.Contains(digitFormats, format) || preserveLast < 0 || preserveLast > 4 || preserveLast >= count {
		return "", ErrTokenShape
	}
	keepFrom := count - preserveLast
	digits := slices.Clone(original)
	for bytes.Equal(digits, original) {
		for i := range keepFrom {
			digit, err := randomDigit()
			if err != nil {
				return "", err
			}
			digits[i] = digit
		}
		if format == "ssn" && count == 9 {
			digits[0] = '9'
		}
		if format == "credit_card" && count >= 13 && count <= 19 {
			for !luhnValid(digits) {
				digits[keepFrom-1] = '0' + (digits[keepFrom-1]-'0'+1)%10
			}
		}
	}
	next := 0
	return strings.Map(func(r rune) rune {
		if r < '0' || r > '9' {
			return r
		}
		next++
		return rune(digits[next-1])
	}, value), nil
}

func (k *VaultKey) dataDetails() Json {
	return Json{"algorithm": "AES-256-GCM", "key_id": k.keyID, "format": privateDataFormat}
}

func (c *Client) mayReadData(accepted bool) error {
	if c.VaultKey != nil && !accepted {
		return ErrDataReadable
	}
	return nil
}

func (k *VaultKey) encrypt(plaintext []byte, encryptionContext Json) (*EncryptResult, error) {
	var header privateHeader
	if len(encryptionContext) > 0 {
		header.Context = encryptionContext
	}
	sealed, err := k.sealData(plaintext, "data", header)
	if err != nil {
		return nil, err
	}
	data := base64.StdEncoding.EncodeToString(sealed)
	return &EncryptResult{
		Ciphertext:         data,
		EncryptionMetadata: k.dataDetails(),
		Envelope:           Json{"format": privateDataFormat, "key_id": k.keyID, "data": data},
		EncryptedLocally:   true,
	}, nil
}

func (k *VaultKey) decrypt(envelope Json) (*DecryptResult, error) {
	if k == nil {
		return nil, ErrVaultKeyMissing
	}
	text, _ := envelope["data"].(string)
	sealed, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, ErrPrivateData
	}
	encryptionContext := Json{}
	data, _, err := k.openData(sealed, "data", &encryptionContext)
	if err != nil {
		return nil, err
	}
	details := k.dataDetails()
	details["encryption_context"] = encryptionContext
	return &DecryptResult{
		Plaintext:          base64.StdEncoding.EncodeToString(data),
		SignatureValid:     true,
		EncryptionMetadata: details,
		DecryptedLocally:   true,
	}, nil
}

func (k *VaultKey) encryptFile(filename string, data []byte) (Json, error) {
	sealed, err := k.sealData(data, "file", privateHeader{Name: filename})
	if err != nil {
		return nil, err
	}
	return Json{
		"encrypted_data": base64.StdEncoding.EncodeToString(sealed),
		"original_size":  len(data),
		"encrypted_size": len(sealed),
		"algorithm":      "AES-256-GCM",
		"metadata":       k.dataDetails(),
	}, nil
}

func (k *VaultKey) decryptFile(sealed []byte) (Json, error) {
	if k == nil {
		return nil, ErrVaultKeyMissing
	}
	data, header, err := k.openData(sealed, "file", nil)
	if err != nil {
		return nil, err
	}
	return Json{
		"data":          base64.StdEncoding.EncodeToString(data),
		"original_size": len(data),
		"filename":      header.Name,
		"metadata":      k.dataDetails(),
	}, nil
}

func (k *VaultKey) nameFiles(files []Json) {
	for _, file := range files {
		text, _ := file["filename"].(string)
		label, err := base64.StdEncoding.DecodeString(text)
		if err == nil {
			var header *privateHeader
			if _, header, _, err = k.openHeader(label, "file", nil); err == nil {
				file["filename"] = header.Name
			}
		}
		file["is_private"] = err == nil
	}
}

type storedToken struct {
	Token   string `json:"token"`
	Payload []byte `json:"payload"`
	Reused  bool   `json:"reused"`
}

func (k *VaultKey) openToken(token string, sealed []byte) (string, *tokenContext, error) {
	var bound tokenContext
	value, _, err := k.openData(sealed, "token", &bound)
	if err != nil {
		return "", nil, err
	}
	if bound.Token != token {
		return "", nil, ErrTokenServer
	}
	return string(value), &bound, nil
}

func (c *Client) tokenizeHere(ctx context.Context, value, format string, opts TokenizeTokenizeOptions) (Json, error) {
	k, bound := c.VaultKey, tokenContext{Format: format}
	if opts.ContextTag != "" {
		bound.ContextTag = &opts.ContextTag
	}
	deterministic := opts.Deterministic != nil && *opts.Deterministic
	body := Json{}
	if deterministic {
		body["lookup"] = k.tokenIndex(value, format, opts.ContextTag)
	}
	for range tokenAttempts {
		token, err := newToken(value, format, opts.PreserveLast)
		if err != nil {
			return nil, err
		}
		bound.Token = token
		sealed, err := k.sealData([]byte(value), "token", privateHeader{Context: bound})
		if err != nil {
			return nil, err
		}
		body["token"], body["payload"] = token, sealed
		raw, err := c.call(ctx, http.MethodPost, "/api/v2/tokenize/private", nil, body)
		if isStatus(err, http.StatusConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		stored, err := decodeData[storedToken](raw)
		if err != nil {
			return nil, err
		}
		known, was, err := k.openToken(stored.Token, stored.Payload)
		if err != nil {
			return nil, err
		}
		if normalisedValue(known, format) != normalisedValue(value, format) ||
			was.Format != format || tagOf(was) != opts.ContextTag {
			return nil, ErrTokenServer
		}
		return Json{
			"token": stored.Token, "format": format, "context_tag": tagValue(&bound),
			"deterministic": deterministic, "reused": stored.Reused,
		}, nil
	}
	return nil, errors.New("quantaseal: no free token was found for this value; try again")
}

func tagOf(bound *tokenContext) string {
	if bound.ContextTag == nil {
		return ""
	}
	return *bound.ContextTag
}

func tagValue(bound *tokenContext) any {
	if bound.ContextTag == nil {
		return nil
	}
	return *bound.ContextTag
}

func (c *Client) detokenizeHere(ctx context.Context, token string) (Json, error) {
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/tokenize/private/open", nil, Json{"token": token})
	if err != nil {
		return nil, err
	}
	stored, err := decodeData[storedToken](raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPrivateData, err)
	}
	value, bound, err := c.VaultKey.openToken(token, stored.Payload)
	if err != nil {
		return nil, err
	}
	return Json{"value": value, "format": bound.Format, "context_tag": tagValue(bound)}, nil
}

func isStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}
