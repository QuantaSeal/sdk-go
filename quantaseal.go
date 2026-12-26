package quantaseal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTimeout = 30 * time.Second
	UserAgent      = "quantaseal-go-sdk/0.6.0"
)

type Json = map[string]any

type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
	VaultKey   *VaultKey

	vaultMu   sync.Mutex
	vaultSeen map[string]int
}

func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     apiKey,
		HTTPClient: &http.Client{Timeout: DefaultTimeout},
	}
}

type APIResponse[T any] struct {
	Success bool         `json:"success"`
	Data    T            `json:"data"`
	Error   *APIError    `json:"error,omitempty"`
	Meta    *APIMetadata `json:"meta,omitempty"`
}

type APIMetadata struct {
	RequestID string `json:"request_id"`
	Timestamp string `json:"timestamp"`
	Version   string `json:"version"`
}

type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RequestID  string `json:"-"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("quantaseal: HTTP %d: %s", e.StatusCode, e.Message)
}

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("quantaseal: no secure random source: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func pathf(format string, args ...string) string {
	escaped := make([]any, len(args))
	for i, a := range args {
		escaped[i] = url.PathEscape(a)
	}
	return fmt.Sprintf(format, escaped...)
}

func (c *Client) call(ctx context.Context, method, path string, query url.Values, body Json) ([]byte, error) {
	var reader io.Reader
	contentType := ""
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		reader, contentType = bytes.NewReader(data), "application/json"
	}
	return c.send(ctx, method, path, query, reader, contentType)
}

func (c *Client) send(ctx context.Context, method, path string, query url.Values, body io.Reader, contentType string) ([]byte, error) {
	target := c.BaseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("X-API-Key", c.APIKey)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-Nonce", newNonce())
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, parseError(resp.StatusCode, raw)
	}
	return raw, nil
}

func parseError(status int, raw []byte) error {
	var body struct {
		Error  *APIError    `json:"error"`
		Detail any          `json:"detail"`
		Meta   *APIMetadata `json:"meta"`
	}
	apiErr := &APIError{StatusCode: status, Message: http.StatusText(status)}
	if json.Unmarshal(raw, &body) == nil {
		if body.Error != nil && body.Error.Message != "" {
			apiErr.Code, apiErr.Message = body.Error.Code, body.Error.Message
		} else if text, ok := body.Detail.(string); ok && text != "" {
			apiErr.Message = text
		}
		if body.Meta != nil {
			apiErr.RequestID = body.Meta.RequestID
		}
	}
	return apiErr
}

func decodeData[T any](raw []byte) (T, error) {
	var envelope struct {
		Data T `json:"data"`
	}
	err := json.Unmarshal(raw, &envelope)
	return envelope.Data, err
}

func decodeJSON(raw []byte) (Json, error) {
	var out Json
	err := json.Unmarshal(raw, &out)
	return out, err
}

func mergeOptions(body Json, opts any) error {
	data, err := json.Marshal(opts)
	if err != nil {
		return err
	}
	var extra Json
	if err := json.Unmarshal(data, &extra); err != nil {
		return err
	}
	for k, v := range extra {
		body[k] = v
	}
	return nil
}

func queryFrom(opts any) (url.Values, error) {
	extra := Json{}
	if err := mergeOptions(extra, opts); err != nil {
		return nil, err
	}
	values := url.Values{}
	for k, v := range extra {
		switch n := v.(type) {
		case float64:
			values.Set(k, strconv.FormatFloat(n, 'f', -1, 64))
		default:
			values.Set(k, fmt.Sprint(v))
		}
	}
	return values, nil
}

func (c *Client) Health(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, http.MethodGet, "/health", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

type EncryptOptions struct {
	Algorithm         string `json:"algorithm,omitempty"`
	EncryptionContext Json   `json:"encryption_context,omitempty"`
	// ReadableByQuantaseal lets the server encrypt, and see the data, although a VaultKey is set.
	ReadableByQuantaseal bool `json:"-"`
}

type EncryptResult struct {
	Ciphertext         string `json:"ciphertext"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
	Signature          string `json:"signature"`
	Envelope           Json   `json:"envelope"`
	// EncryptedLocally means that the VaultKey was used here and nothing was sent. Signature is then empty.
	EncryptedLocally bool `json:"-"`
}

// Encrypt works on this machine when the client has a VaultKey, and on the server otherwise.
func (c *Client) Encrypt(ctx context.Context, plaintext []byte, opts *EncryptOptions) (*EncryptResult, error) {
	if opts == nil {
		opts = &EncryptOptions{}
	}
	if c.VaultKey != nil && !opts.ReadableByQuantaseal {
		return c.VaultKey.encrypt(plaintext, opts.EncryptionContext)
	}
	body := Json{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/encrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[EncryptResult](raw)
}

type DecryptResult struct {
	Plaintext          string `json:"plaintext"`
	SignatureValid     bool   `json:"signature_valid"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
	DecryptedLocally   bool   `json:"-"`
}

// Decrypt opens data that a VaultKey encrypted on this machine; the encryption context is then in
// EncryptionMetadata["encryption_context"]. The server opens everything else.
func (c *Client) Decrypt(ctx context.Context, envelope Json) (*DecryptResult, error) {
	if envelope["format"] == privateDataFormat {
		return c.VaultKey.decrypt(envelope)
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/decrypt", nil, Json{"envelope": envelope})
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[DecryptResult](raw)
}

type SignOptions struct {
	Algorithm string `json:"algorithm,omitempty"`
	// ReadableByQuantaseal sends the data itself and not a salted digest, although a VaultKey is set.
	ReadableByQuantaseal bool `json:"-"`
}

type SignResult struct {
	Signature     string `json:"signature"`
	HMACSignature string `json:"hmac_signature"`
	PublicKey     string `json:"public_key"`
	Algorithm     string `json:"algorithm"`
	// Salt is set when a client with a VaultKey signed a digest of the data. VerifySigned needs it.
	Salt []byte `json:"salt,omitempty"`
}

// Sign shows QuantaSeal only a salted digest of the data when the client has a VaultKey.
func (c *Client) Sign(ctx context.Context, data []byte, opts *SignOptions) (*SignResult, error) {
	if opts == nil {
		opts = &SignOptions{}
	}
	var salt []byte
	if c.VaultKey != nil && !opts.ReadableByQuantaseal {
		var err error
		if salt, err = randomBytes(32); err != nil {
			return nil, err
		}
		data = digestToSign(data, salt)
	}
	body := Json{"data": base64.StdEncoding.EncodeToString(data)}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/sign", nil, body)
	if err != nil {
		return nil, err
	}
	signed, err := decodeDataPtr[SignResult](raw)
	if err != nil {
		return nil, err
	}
	signed.Salt = salt
	return signed, nil
}

type VerifyResult struct {
	Valid                bool   `json:"valid"`
	PQCValid             *bool  `json:"pqc_valid"`
	HMACValid            *bool  `json:"hmac_valid"`
	Algorithm            string `json:"algorithm"`
	VerificationMetadata Json   `json:"verification_metadata"`
}

func (c *Client) Verify(ctx context.Context, data []byte, signature, hmacSignature, publicKey string) (*VerifyResult, error) {
	body := Json{
		"data":           base64.StdEncoding.EncodeToString(data),
		"signature":      signature,
		"hmac_signature": hmacSignature,
		"public_key":     publicKey,
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/verify", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[VerifyResult](raw)
}

// VerifySigned checks the result of Sign, also when it was made over a digest.
func (c *Client) VerifySigned(ctx context.Context, data []byte, signed *SignResult) (*VerifyResult, error) {
	if len(signed.Salt) > 0 {
		data = digestToSign(data, signed.Salt)
	}
	return c.Verify(ctx, data, signed.Signature, signed.HMACSignature, signed.PublicKey)
}

func decodeDataPtr[T any](raw []byte) (*T, error) {
	data, err := decodeData[T](raw)
	if err != nil {
		return nil, err
	}
	return &data, nil
}

type VaultSealOptions struct {
	TTLDays  int  `json:"ttl_days,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

type PrivateVaultStatus struct {
	Mode            string  `json:"mode"`
	KeyID           *string `json:"key_id"`
	ConfiguredAt    *string `json:"configured_at"`
	PrivateEntries  int     `json:"private_entries"`
	ReadableEntries int     `json:"readable_entries"`
}

func (c *Client) PrivateVaultStatus(ctx context.Context) (*PrivateVaultStatus, error) {
	raw, err := c.call(ctx, http.MethodGet, "/api/v2/vault/private", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[PrivateVaultStatus](raw)
}

func (c *Client) UseVaultAccessCode(ctx context.Context, code string) (*VaultKey, error) {
	inviteID, err := AccessCodeID(code)
	if err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/vault/private/invites/claim", nil, Json{"invite_id": inviteID})
	if err != nil {
		return nil, err
	}
	claimed, err := decodeData[struct {
		KeyID      string          `json:"key_id"`
		WrappedKey WrappedVaultKey `json:"wrapped_key"`
	}](raw)
	if err != nil {
		return nil, err
	}
	key, err := OpenAccessCode(code, claimed.KeyID, claimed.WrappedKey)
	if err != nil {
		return nil, err
	}
	c.VaultKey = key
	return key, nil
}

const manifestPath = "/api/v2/vault/private/manifest"

func (c *Client) sawManifest(keyID string, version int) bool {
	c.vaultMu.Lock()
	defer c.vaultMu.Unlock()
	if version < c.vaultSeen[keyID] {
		return false
	}
	if c.vaultSeen == nil {
		c.vaultSeen = map[string]int{}
	}
	c.vaultSeen[keyID] = version
	return true
}

func (c *Client) vaultManifest(ctx context.Context) (*VaultManifest, error) {
	if c.VaultKey == nil {
		return nil, nil
	}
	raw, err := c.call(ctx, http.MethodGet, manifestPath, nil, nil)
	if err != nil {
		return nil, err
	}
	sealed, err := decodeData[*SealedManifest](raw)
	if err != nil {
		return nil, err
	}
	if sealed == nil {
		if !c.sawManifest(c.VaultKey.keyID, 0) {
			return nil, serverProblem("it no longer returns the sealed vault list")
		}
		return nil, nil
	}
	manifest, err := c.VaultKey.OpenManifest(sealed)
	if err != nil {
		return nil, err
	}
	if !c.sawManifest(c.VaultKey.keyID, manifest.Version) {
		return nil, serverProblem("it returned an older list of this vault")
	}
	return manifest, nil
}

func (c *Client) recordVaultChange(ctx context.Context, entry *PrivateLabel, deleted bool) error {
	for attempt := 1; ; attempt++ {
		current, err := c.vaultManifest(ctx)
		if err != nil {
			return err
		}
		if current == nil {
			return serverProblem("it did not return the sealed list of this vault")
		}
		next := current.after(entry.ItemID, entry.Revision, deleted)
		body, err := c.VaultKey.manifestWrite(next)
		if err != nil {
			return err
		}
		_, err = c.call(ctx, http.MethodPut, manifestPath, nil, body)
		var conflict *APIError
		if errors.As(err, &conflict) && conflict.StatusCode == http.StatusConflict && attempt < 5 {
			continue
		}
		if err == nil {
			c.sawManifest(c.VaultKey.keyID, next.Version)
		}
		return err
	}
}

func (c *Client) readableAllowed(ctx context.Context) error {
	status, err := c.PrivateVaultStatus(ctx)
	if err == nil && status.Mode == "private" {
		return ErrVaultKeyMissing
	}
	return err
}

func (c *Client) VaultSeal(ctx context.Context, name, credentialType string, plaintext Json, opts *VaultSealOptions) (string, error) {
	body := Json{}
	var payload *PrivatePayload
	if c.VaultKey != nil {
		label := EntryLabel{Name: name, Type: credentialType}
		if opts != nil {
			label.Metadata = opts.Metadata
			opts = &VaultSealOptions{TTLDays: opts.TTLDays}
		}
		var err error
		if payload, err = c.VaultKey.Seal(label, plaintext); err != nil {
			return "", err
		}
		body["private_payload"], body["write_proof"] = payload, c.VaultKey.WriteProof()
	} else {
		if err := c.readableAllowed(ctx); err != nil {
			return "", err
		}
		body["name"], body["credential_type"], body["plaintext"] = name, credentialType, plaintext
	}
	if err := mergeOptions(body, opts); err != nil {
		return "", err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/vault/seal", nil, body)
	if err != nil {
		return "", err
	}
	sealed, err := decodeData[struct {
		EntryID string `json:"entry_id"`
	}](raw)
	if err == nil && payload != nil {
		err = c.recordVaultChange(ctx, &payload.PrivateLabel, false)
	}
	return sealed.EntryID, err
}

type VaultUnsealResult struct {
	Plaintext      Json            `json:"plaintext"`
	LastAccessedAt *string         `json:"last_accessed_at"`
	Name           string          `json:"name"`
	PrivatePayload *PrivatePayload `json:"private_payload"`
	CredentialType string          `json:"-"`
	Metadata       Json            `json:"-"`
}

func (c *Client) VaultUnseal(ctx context.Context, entryID string) (*VaultUnsealResult, error) {
	manifest, err := c.vaultManifest(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/unseal/%s", entryID), nil, nil)
	if err != nil {
		return nil, err
	}
	result, err := decodeDataPtr[VaultUnsealResult](raw)
	if err != nil || result.PrivatePayload == nil {
		return result, err
	}
	if c.VaultKey == nil {
		return nil, ErrVaultKeyMissing
	}
	label, err := c.VaultKey.OpenLabel(&result.PrivatePayload.PrivateLabel)
	if err != nil {
		return nil, err
	}
	secret, err := c.VaultKey.Open(result.PrivatePayload)
	if err != nil {
		return nil, err
	}
	if problem := manifest.problem(entryID, &result.PrivatePayload.PrivateLabel); problem != "" {
		return nil, serverProblem(problem)
	}
	result.Plaintext, result.Name, result.CredentialType, result.Metadata = secret, label.Name, label.Type, label.Metadata
	return result, nil
}

type VaultRotateResult struct {
	NewEntryID string `json:"new_entry_id"`
	OldEntryID string `json:"old_entry_id"`
}

func (c *Client) VaultRotate(ctx context.Context, entryID string) (*VaultRotateResult, error) {
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/rotate/%s", entryID), nil, Json{})
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[VaultRotateResult](raw)
}

func (c *Client) vaultEntry(ctx context.Context, entryID string) (*VaultEntry, error) {
	entries, err := c.VaultList(ctx, false)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		if entries[i].ID == entryID {
			return &entries[i], nil
		}
	}
	return nil, fmt.Errorf("quantaseal: there is no active vault entry %s", entryID)
}

func (c *Client) sealReplacement(ctx context.Context, entryID string, plaintext Json) (*PrivatePayload, error) {
	entry, err := c.vaultEntry(ctx, entryID)
	if err != nil {
		return nil, err
	}
	label := EntryLabel{Name: entry.Name, Type: entry.CredentialType, Metadata: entry.Metadata}
	if !entry.IsPrivate {
		return c.VaultKey.Seal(label, plaintext)
	}
	if entry.Problem != "" {
		return nil, serverProblem(entry.Problem)
	}
	return c.VaultKey.sealAt(label, plaintext, entry.PrivateLabel.ItemID, entry.PrivateLabel.Revision+1)
}

func (c *Client) VaultReplace(ctx context.Context, entryID string, plaintext Json) (*VaultRotateResult, error) {
	body := Json{"plaintext": plaintext}
	var payload *PrivatePayload
	var err error
	if c.VaultKey == nil {
		err = c.readableAllowed(ctx)
	} else if payload, err = c.sealReplacement(ctx, entryID, plaintext); err == nil {
		body = Json{"private_payload": payload, "write_proof": c.VaultKey.WriteProof()}
	}
	if err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/rotate/%s", entryID), nil, body)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		if err := c.recordVaultChange(ctx, &payload.PrivateLabel, false); err != nil {
			return nil, err
		}
	}
	return decodeDataPtr[VaultRotateResult](raw)
}

func (c *Client) VaultMakePrivate(ctx context.Context, entryID string) (*VaultRotateResult, error) {
	if c.VaultKey == nil {
		return nil, ErrVaultKeyMissing
	}
	secret, err := c.VaultUnseal(ctx, entryID)
	if err != nil {
		return nil, err
	}
	return c.VaultReplace(ctx, entryID, secret.Plaintext)
}

type VaultEntry struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	CredentialType string  `json:"credential_type"`
	Algorithm      string  `json:"algorithm"`
	IsActive       bool    `json:"is_active"`
	CreatedAt      string  `json:"created_at"`
	LastAccessedAt *string `json:"last_accessed_at"`
	TTLExpiresAt   *string `json:"ttl_expires_at"`
	IsPrivate      bool    `json:"is_private"`

	PrivateLabel *PrivateLabel `json:"private_label"`
	Metadata     Json          `json:"metadata"`
	Problem      string        `json:"-"`
}

type VaultCheck struct {
	Missing  []string
	Problems []VaultEntry
}

func (c *Client) VaultList(ctx context.Context, includeInactive bool) ([]VaultEntry, error) {
	query := url.Values{}
	if includeInactive {
		query.Set("include_inactive", "true")
	}
	manifest, err := c.vaultManifest(ctx)
	if err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodGet, "/api/v2/vault/entries", query, nil)
	if err != nil {
		return nil, err
	}
	entries, err := decodeData[[]VaultEntry](raw)
	if err != nil || c.VaultKey == nil {
		return entries, err
	}
	for i := range entries {
		if entries[i].IsPrivate {
			c.openVaultLabel(&entries[i], manifest)
		}
	}
	return entries, nil
}

func (c *Client) openVaultLabel(entry *VaultEntry, manifest *VaultManifest) {
	label, err := c.VaultKey.OpenLabel(entry.PrivateLabel)
	if err != nil {
		entry.Problem = err.Error()
		return
	}
	entry.Name, entry.CredentialType, entry.Metadata = label.Name, label.Type, label.Metadata
	if entry.IsActive {
		entry.Problem = manifest.problem(entry.ID, entry.PrivateLabel)
	}
}

func (c *Client) VaultCheck(ctx context.Context) (*VaultCheck, error) {
	if c.VaultKey == nil {
		return nil, ErrVaultKeyMissing
	}
	before, err := c.vaultManifest(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := c.VaultList(ctx, false)
	if err != nil {
		return nil, err
	}
	after, err := c.vaultManifest(ctx)
	if err != nil {
		return nil, err
	}
	result, returned := &VaultCheck{}, map[string]bool{}
	for _, entry := range entries {
		returned[itemID(entry.ID)] = true
		if entry.Problem != "" {
			result.Problems = append(result.Problems, entry)
		}
	}
	if before == nil || after == nil {
		return result, nil
	}
	for id := range before.Items {
		if _, listed := after.Items[id]; listed && !returned[id] {
			result.Missing = append(result.Missing, id)
		}
	}
	slices.Sort(result.Missing)
	return result, nil
}

func (c *Client) VaultDelete(ctx context.Context, entryID string) error {
	var label *PrivateLabel
	if c.VaultKey != nil {
		entry, err := c.vaultEntry(ctx, entryID)
		if err != nil {
			return err
		}
		label = entry.PrivateLabel
	}
	_, err := c.call(ctx, http.MethodDelete, pathf("/api/v2/vault/entries/%s", entryID), nil, nil)
	if err != nil || label == nil {
		return err
	}
	return c.recordVaultChange(ctx, label, true)
}

type ProxyCreateIntegrationOptions struct {
	EndpointURL       string   `json:"endpoint_url,omitempty"`
	Config            Json     `json:"config,omitempty"`
	AllowedOperations []string `json:"allowed_operations,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal can read the login and traffic. An account
	// with a private vault needs it to save a Config.
	ReadableByQuantaseal bool `json:"readable_by_quantaseal,omitempty"`
}

func (c *Client) mayBeRead(config Json, accepted bool) error {
	if config != nil && c.VaultKey != nil && !accepted {
		return ErrConnectionReadable
	}
	return nil
}

func (c *Client) ProxyCreateIntegration(ctx context.Context, name string, systemType string, opts *ProxyCreateIntegrationOptions) (Json, error) {
	if opts != nil {
		if err := c.mayBeRead(opts.Config, opts.ReadableByQuantaseal); err != nil {
			return nil, err
		}
	}
	body := Json{"name": name, "system_type": systemType}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/proxy/integrations", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type ProxyListIntegrationsOptions struct {
	Page       int    `json:"page,omitempty"`
	PageSize   int    `json:"page_size,omitempty"`
	SystemType string `json:"system_type,omitempty"`
}

func (c *Client) ProxyListIntegrations(ctx context.Context, opts *ProxyListIntegrationsOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/proxy/integrations", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

func (c *Client) ProxyGetIntegration(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/proxy/integrations/%s", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type ProxyUpdateIntegrationOptions struct {
	Name        string `json:"name,omitempty"`
	SystemType  string `json:"system_type,omitempty"`
	EndpointURL string `json:"endpoint_url,omitempty"`
	Config      Json   `json:"config,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal can read the login and traffic. An account
	// with a private vault needs it to save a Config.
	ReadableByQuantaseal bool `json:"readable_by_quantaseal,omitempty"`
}

func (c *Client) ProxyUpdateIntegration(ctx context.Context, integrationID string, opts *ProxyUpdateIntegrationOptions) (Json, error) {
	if opts != nil {
		if err := c.mayBeRead(opts.Config, opts.ReadableByQuantaseal); err != nil {
			return nil, err
		}
	}
	body := Json{}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "PUT", pathf("/api/v2/proxy/integrations/%s", integrationID), nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) ProxyDeleteIntegration(ctx context.Context, integrationID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/proxy/integrations/%s", integrationID), nil, nil)
	return err
}

func (c *Client) ProxyTestConnectivity(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/proxy/integrations/%s/test", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) ProxySigningCertificate(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/proxy/integrations/%s/signing-certificate", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type ProxyExecuteOptions struct {
	Payload  Json `json:"payload,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

func (c *Client) ProxyExecute(ctx context.Context, integrationID string, operation string, opts *ProxyExecuteOptions) (Json, error) {
	body := Json{"integration_id": integrationID, "operation": operation}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/proxy/execute", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type ProxyOutboundOptions struct {
	Headers  Json `json:"headers,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

func (c *Client) ProxyOutbound(ctx context.Context, integrationID string, method string, endpoint string, payload []byte, opts *ProxyOutboundOptions) (Json, error) {
	body := Json{"integration_id": integrationID, "method": method, "endpoint": endpoint, "payload": base64.StdEncoding.EncodeToString(payload)}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/proxy/outbound", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type SecurityListEventsOptions struct {
	Page      int    `json:"page,omitempty"`
	PageSize  int    `json:"page_size,omitempty"`
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
	Search    string `json:"search,omitempty"`
	ActorID   string `json:"actor_id,omitempty"`
}

func (c *Client) SecurityListEvents(ctx context.Context, opts *SecurityListEventsOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/security/events", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

func (c *Client) SecurityGetEvent(ctx context.Context, eventID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/security/events/%s", eventID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type SecurityExportEventsJsonOptions struct {
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
}

func (c *Client) SecurityExportEventsJson(ctx context.Context, opts *SecurityExportEventsJsonOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/security/export/json", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeJSON(raw)
}

type SecurityExportEventsCsvOptions struct {
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
}

func (c *Client) SecurityExportEventsCsv(ctx context.Context, opts *SecurityExportEventsCsvOptions) (string, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return "", err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/security/export/csv", query, nil)
	if err2 != nil {
		return "", err2
	}
	return string(raw), nil
}

type ComplianceGetScoreOptions struct {
	Days int `json:"days,omitempty"`
}

func (c *Client) ComplianceGetScore(ctx context.Context, framework string, opts *ComplianceGetScoreOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", pathf("/api/v2/compliance/score/%s", framework), query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

type ComplianceGetHistoryOptions struct {
	Days int `json:"days,omitempty"`
}

func (c *Client) ComplianceGetHistory(ctx context.Context, framework string, opts *ComplianceGetHistoryOptions) ([]any, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", pathf("/api/v2/compliance/history/%s", framework), query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[[]any](raw)
}

func (c *Client) ComplianceGetRecommendations(ctx context.Context, framework string) ([]any, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/compliance/recommendations/%s", framework), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

type ComplianceGetEvidenceOptions struct {
	Days int `json:"days,omitempty"`
}

func (c *Client) ComplianceGetEvidence(ctx context.Context, framework string, opts *ComplianceGetEvidenceOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", pathf("/api/v2/compliance/evidence/%s", framework), query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

type ComplianceGenerateReportOptions struct {
	Days   int    `json:"days,omitempty"`
	Format string `json:"format,omitempty"`
}

func (c *Client) ComplianceGenerateReport(ctx context.Context, framework string, opts *ComplianceGenerateReportOptions) ([]byte, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "POST", pathf("/api/v2/compliance/report/%s", framework), query, nil)
	if err2 != nil {
		return nil, err2
	}
	return raw, nil
}

func (c *Client) BillingGetSubscription(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/subscription", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) BillingGetStatus(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/status", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) BillingListPlans(ctx context.Context) ([]any, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/plans", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

type BillingListInvoicesOptions struct {
	Limit int `json:"limit,omitempty"`
}

func (c *Client) BillingListInvoices(ctx context.Context, opts *BillingListInvoicesOptions) ([]any, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/billing/invoices", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[[]any](raw)
}

type DiscoveryDiscoverOptions struct {
	ObjectFilter []string `json:"object_filter,omitempty"`
	ForceRefresh *bool    `json:"force_refresh,omitempty"`
}

func (c *Client) DiscoveryDiscover(ctx context.Context, integrationID string, opts *DiscoveryDiscoverOptions) (Json, error) {
	body := Json{"integration_id": integrationID}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/discovery/discover", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) DiscoveryListObjects(ctx context.Context, integrationID string) ([]any, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/discovery/integrations/%s/objects", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

// FilesEncrypt works on this machine when the client has a VaultKey, and on the server otherwise.
func (c *Client) FilesEncrypt(ctx context.Context, filename string, data []byte) (Json, error) {
	if c.VaultKey != nil {
		return c.VaultKey.encryptFile(filename, data)
	}
	body := Json{"filename": filename, "data": base64.StdEncoding.EncodeToString(data)}
	raw, err := c.call(ctx, "POST", "/api/v2/files/encrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

func (c *Client) FilesDecrypt(ctx context.Context, encryptedData string) (Json, error) {
	if sealed, err := base64.StdEncoding.DecodeString(encryptedData); err == nil && isSealed(sealed) {
		return c.VaultKey.decryptFile(sealed)
	}
	body := Json{"encrypted_data": encryptedData}
	raw, err := c.call(ctx, "POST", "/api/v2/files/decrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

type MappingsCreateOptions struct {
	SourceIntegrationID string `json:"source_integration_id,omitempty"`
	TargetIntegrationID string `json:"target_integration_id,omitempty"`
}

func (c *Client) MappingsCreate(ctx context.Context, name string, sourceObject string, targetObject string, mappingRules []any, opts *MappingsCreateOptions) (Json, error) {
	body := Json{"name": name, "source_object": sourceObject, "target_object": targetObject, "mapping_rules": mappingRules}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/mappings/", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type MappingsListOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

func (c *Client) MappingsList(ctx context.Context, opts *MappingsListOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/mappings/", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

func (c *Client) MappingsGet(ctx context.Context, mappingID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mappings/%s", mappingID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type MappingsUpdateOptions struct {
	Name         string `json:"name,omitempty"`
	SourceObject string `json:"source_object,omitempty"`
	TargetObject string `json:"target_object,omitempty"`
	MappingRules []any  `json:"mapping_rules,omitempty"`
	IsActive     *bool  `json:"is_active,omitempty"`
}

func (c *Client) MappingsUpdate(ctx context.Context, mappingID string, opts *MappingsUpdateOptions) (Json, error) {
	body := Json{}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "PATCH", pathf("/api/v2/mappings/%s", mappingID), nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) MappingsDelete(ctx context.Context, mappingID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/mappings/%s", mappingID), nil, nil)
	return err
}

type SyncCreateJobOptions struct {
	FieldMappingID   string `json:"field_mapping_id,omitempty"`
	Mode             string `json:"mode,omitempty"`
	ConflictStrategy string `json:"conflict_strategy,omitempty"`
	BatchSize        int    `json:"batch_size,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) SyncCreateJob(ctx context.Context, sourceIntegrationID string, targetIntegrationID string, sourceObject string, targetObject string, opts *SyncCreateJobOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{"source_integration_id": sourceIntegrationID, "target_integration_id": targetIntegrationID, "source_object": sourceObject, "target_object": targetObject}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/sync/jobs", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type SyncListJobsOptions struct {
	Page     int    `json:"page,omitempty"`
	PageSize int    `json:"page_size,omitempty"`
	Status   string `json:"status,omitempty"`
}

func (c *Client) SyncListJobs(ctx context.Context, opts *SyncListJobsOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/sync/jobs", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

func (c *Client) SyncGetJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/sync/jobs/%s", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SyncGetJobStatus(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/sync/jobs/%s/status", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SyncStartJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/start", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SyncPauseJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/pause", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SyncCancelJob(ctx context.Context, jobID string) error {
	_, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/cancel", jobID), nil, nil)
	return err
}

type WorkflowsCreateOptions struct {
	Description string `json:"description,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) WorkflowsCreate(ctx context.Context, name string, triggerConfig Json, steps []any, opts *WorkflowsCreateOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{"name": name, "trigger_config": triggerConfig, "steps": steps}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/workflows/", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type WorkflowsListOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

func (c *Client) WorkflowsList(ctx context.Context, opts *WorkflowsListOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", "/api/v2/workflows/", query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

func (c *Client) WorkflowsGet(ctx context.Context, workflowID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/workflows/%s", workflowID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type WorkflowsUpdateOptions struct {
	Name          string `json:"name,omitempty"`
	Description   string `json:"description,omitempty"`
	TriggerConfig Json   `json:"trigger_config,omitempty"`
	Steps         []any  `json:"steps,omitempty"`
	IsActive      *bool  `json:"is_active,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) WorkflowsUpdate(ctx context.Context, workflowID string, opts *WorkflowsUpdateOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "PATCH", pathf("/api/v2/workflows/%s", workflowID), nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) WorkflowsDelete(ctx context.Context, workflowID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/workflows/%s", workflowID), nil, nil)
	return err
}

type WorkflowsExecuteOptions struct {
	Payload Json `json:"payload,omitempty"`
	Context Json `json:"context,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) WorkflowsExecute(ctx context.Context, workflowID string, opts *WorkflowsExecuteOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", pathf("/api/v2/workflows/%s/execute", workflowID), nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type WorkflowsGetExecutionsOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

func (c *Client) WorkflowsGetExecutions(ctx context.Context, workflowID string, opts *WorkflowsGetExecutionsOptions) (Json, error) {
	query, err := queryFrom(opts)
	if err != nil {
		return nil, err
	}
	raw, err2 := c.call(ctx, "GET", pathf("/api/v2/workflows/%s/executions", workflowID), query, nil)
	if err2 != nil {
		return nil, err2
	}
	return decodeData[Json](raw)
}

type TokenizeTokenizeOptions struct {
	ContextTag    string `json:"context_tag,omitempty"`
	Deterministic *bool  `json:"deterministic,omitempty"`
	PreserveLast  int    `json:"preserve_last,omitempty"`
	// ReadableByQuantaseal lets the server see the value and encrypt it, although a VaultKey is set.
	ReadableByQuantaseal bool `json:"-"`
}

// TokenizeTokenize encrypts the value on this machine when the client has a VaultKey. With
// Deterministic, QuantaSeal can tell that two requests were about the same value, but not which one.
func (c *Client) TokenizeTokenize(ctx context.Context, value string, format string, opts *TokenizeTokenizeOptions) (Json, error) {
	if opts == nil {
		opts = &TokenizeTokenizeOptions{}
	}
	if c.VaultKey != nil && !opts.ReadableByQuantaseal {
		return c.tokenizeHere(ctx, value, format, *opts)
	}
	body := Json{"value": value, "format": format}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/tokenize", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) TokenizeDetokenize(ctx context.Context, token string) (Json, error) {
	if c.VaultKey != nil {
		opened, err := c.detokenizeHere(ctx, token)
		if !isStatus(err, http.StatusNotFound) {
			return opened, err
		}
	}
	body := Json{"token": token}
	raw, err := c.call(ctx, "POST", "/api/v2/tokenize/detokenize", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) TokenizeListFormats(ctx context.Context) ([]Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/tokenize/formats", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]Json](raw)
}

type WebhooksSignOptions struct {
	IncludePQCSignature *bool `json:"include_pqc_signature,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) WebhooksSign(ctx context.Context, integrationID string, payload Json, targetSystem string, opts *WebhooksSignOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{"integration_id": integrationID, "payload": payload, "target_system": targetSystem}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/webhooks/sign", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type WebhooksVerifyOptions struct {
	RequirePQCSignature *bool `json:"require_pqc_signature,omitempty"`
	// ReadableByQuantaseal accepts that QuantaSeal sees the data. A client with a VaultKey needs it.
	ReadableByQuantaseal bool `json:"-"`
}

func (c *Client) WebhooksVerify(ctx context.Context, integrationID string, payload string, headers Json, sourceSystem string, opts *WebhooksVerifyOptions) (Json, error) {
	if err := c.mayReadData(opts != nil && opts.ReadableByQuantaseal); err != nil {
		return nil, err
	}
	body := Json{"integration_id": integrationID, "payload": payload, "headers": headers, "source_system": sourceSystem}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, "POST", "/api/v2/webhooks/verify", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) MFTListFiles(ctx context.Context) ([]Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/mft/files", nil, nil)
	if err != nil {
		return nil, err
	}
	files, err := decodeData[[]Json](raw)
	if err == nil && c.VaultKey != nil {
		c.VaultKey.nameFiles(files)
	}
	return files, err
}

func (c *Client) MFTDownload(ctx context.Context, fileID string) ([]byte, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/download", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	if c.VaultKey == nil || !isSealed(raw) {
		return raw, nil
	}
	content, _, err := c.VaultKey.openData(raw, "file", nil)
	return content, err
}

func (c *Client) MFTReceipt(ctx context.Context, fileID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/receipt", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MFTUpload encrypts the file and its name on this machine when the client has a VaultKey.
func (c *Client) MFTUpload(ctx context.Context, filename string, content []byte, ttlDays int) (Json, error) {
	sentName := filename
	if c.VaultKey != nil {
		var err error
		if content, err = c.VaultKey.sealData(content, "file", privateHeader{Name: filename}); err != nil {
			return nil, err
		}
		sentName = sealedFileName
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", sentName)
	if err != nil {
		return nil, err
	}
	if _, err := part.Write(content); err != nil {
		return nil, err
	}
	if ttlDays > 0 {
		if err := w.WriteField("ttl_days", strconv.Itoa(ttlDays)); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	raw, err := c.send(ctx, http.MethodPost, "/api/v2/mft/upload", nil, &buf, w.FormDataContentType())
	if err != nil {
		return nil, err
	}
	stored, err := decodeData[Json](raw)
	if err == nil && c.VaultKey != nil {
		stored["filename"], stored["is_private"] = filename, true
	}
	return stored, err
}

func (c *Client) MetricsApiUsage(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/api-usage", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) MetricsLatency(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/latency", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) MetricsThroughput(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/throughput", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SettingsGetTenant(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/settings/tenant", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) SettingsGetKeys(ctx context.Context) ([]any, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/settings/keys", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}
