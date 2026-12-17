// Package quantaseal is the Go client for the QuantaSeal API.
//
//	client := quantaseal.New("https://api.quantaseal.io", os.Getenv("QUANTASEAL_API_KEY"))
//	sealed, err := client.Encrypt(ctx, []byte("sensitive data"), nil)
//
// Methods return the API's own JSON (field names as the API spells them) except encryption, signing and the
// vault, which have typed results. Every call sends the key in X-API-Key.
//
// Code generated from the API's route table, then edited by hand where noted; the contract test in the
// backend (test_client_contract.py) fails if a route here stops existing.
package quantaseal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTimeout is how long one request may take.
	DefaultTimeout = 30 * time.Second
	// UserAgent identifies this SDK.
	UserAgent = "quantaseal-go-sdk/0.2.0"
)

// Json is a JSON object as the API returns it.
type Json = map[string]any

// Client talks to the QuantaSeal API.
type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
}

// New creates a client for the API at baseURL using apiKey.
func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		APIKey:     apiKey,
		HTTPClient: &http.Client{Timeout: DefaultTimeout},
	}
}

// APIResponse is the envelope most answers come in.
type APIResponse[T any] struct {
	Success bool         `json:"success"`
	Data    T            `json:"data"`
	Error   *APIError    `json:"error,omitempty"`
	Meta    *APIMetadata `json:"meta,omitempty"`
}

// APIMetadata describes a request.
type APIMetadata struct {
	RequestID string `json:"request_id"`
	Timestamp string `json:"timestamp"`
	Version   string `json:"version"`
}

// APIError is an error answer from the API.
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

// call sends a JSON request (or none) and returns the raw answer.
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
		// The server rejects a repeated nonce, so every attempt gets its own.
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

// mergeOptions adds the set fields of opts (a struct pointer, or nil) to body.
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

// Health reports whether the API is up.
func (c *Client) Health(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, http.MethodGet, "/health", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

// ── Encryption ────────────────────────────────────────────────────────────

// EncryptOptions are the optional fields of Encrypt.
type EncryptOptions struct {
	Algorithm         string `json:"algorithm,omitempty"`
	EncryptionContext Json   `json:"encryption_context,omitempty"`
}

// EncryptResult is a sealed, signed envelope; keep Envelope to decrypt later.
type EncryptResult struct {
	Ciphertext         string `json:"ciphertext"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
	Signature          string `json:"signature"`
	Envelope           Json   `json:"envelope"`
}

// Encrypt seals plaintext with the tenant's post-quantum keys.
func (c *Client) Encrypt(ctx context.Context, plaintext []byte, opts *EncryptOptions) (*EncryptResult, error) {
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

// DecryptResult is the plaintext (base64) and whether the signature held.
type DecryptResult struct {
	Plaintext          string `json:"plaintext"`
	SignatureValid     bool   `json:"signature_valid"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
}

// Decrypt opens an envelope from Encrypt, checking its signature first.
func (c *Client) Decrypt(ctx context.Context, envelope Json) (*DecryptResult, error) {
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/decrypt", nil, Json{"envelope": envelope})
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[DecryptResult](raw)
}

// SignOptions are the optional fields of Sign.
type SignOptions struct {
	Algorithm string `json:"algorithm,omitempty"`
}

// SignResult is a post-quantum signature with its HMAC and the key to check it.
type SignResult struct {
	Signature     string `json:"signature"`
	HMACSignature string `json:"hmac_signature"`
	PublicKey     string `json:"public_key"`
	Algorithm     string `json:"algorithm"`
}

// Sign signs data.
func (c *Client) Sign(ctx context.Context, data []byte, opts *SignOptions) (*SignResult, error) {
	body := Json{"data": base64.StdEncoding.EncodeToString(data)}
	if err := mergeOptions(body, opts); err != nil {
		return nil, err
	}
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/sign", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[SignResult](raw)
}

// VerifyResult says whether a signature holds.
type VerifyResult struct {
	Valid                bool   `json:"valid"`
	PQCValid             *bool  `json:"pqc_valid"`
	HMACValid            *bool  `json:"hmac_valid"`
	Algorithm            string `json:"algorithm"`
	VerificationMetadata Json   `json:"verification_metadata"`
}

// Verify checks a signature from Sign.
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

func decodeDataPtr[T any](raw []byte) (*T, error) {
	data, err := decodeData[T](raw)
	if err != nil {
		return nil, err
	}
	return &data, nil
}

// ── Vault ─────────────────────────────────────────────────────────────────

// VaultSealOptions are the optional fields of VaultSeal.
type VaultSealOptions struct {
	TTLDays  int  `json:"ttl_days,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

// VaultSeal stores a credential, encrypted, and returns its entry id.
func (c *Client) VaultSeal(ctx context.Context, name, credentialType string, plaintext Json, opts *VaultSealOptions) (string, error) {
	body := Json{"name": name, "credential_type": credentialType, "plaintext": plaintext}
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
	return sealed.EntryID, err
}

// VaultUnsealResult is a credential read back.
type VaultUnsealResult struct {
	Plaintext      Json    `json:"plaintext"`
	LastAccessedAt *string `json:"last_accessed_at"`
}

// VaultUnseal reads a credential.
func (c *Client) VaultUnseal(ctx context.Context, entryID string) (*VaultUnsealResult, error) {
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/unseal/%s", entryID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[VaultUnsealResult](raw)
}

// VaultRotateResult names the entry that replaced the old one.
type VaultRotateResult struct {
	NewEntryID string `json:"new_entry_id"`
	OldEntryID string `json:"old_entry_id"`
}

// VaultRotate re-encrypts a credential under fresh keys.
func (c *Client) VaultRotate(ctx context.Context, entryID string) (*VaultRotateResult, error) {
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/rotate/%s", entryID), nil, Json{})
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[VaultRotateResult](raw)
}

// VaultEntry describes a stored credential (never its secret).
type VaultEntry struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	CredentialType string  `json:"credential_type"`
	Algorithm      string  `json:"algorithm"`
	IsActive       bool    `json:"is_active"`
	CreatedAt      string  `json:"created_at"`
	LastAccessedAt *string `json:"last_accessed_at"`
	TTLExpiresAt   *string `json:"ttl_expires_at"`
}

// VaultList lists credentials.
func (c *Client) VaultList(ctx context.Context, includeInactive bool) ([]VaultEntry, error) {
	query := url.Values{}
	if includeInactive {
		query.Set("include_inactive", "true")
	}
	raw, err := c.call(ctx, http.MethodGet, "/api/v2/vault/entries", query, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]VaultEntry](raw)
}

// VaultDelete removes a credential.
func (c *Client) VaultDelete(ctx context.Context, entryID string) error {
	_, err := c.call(ctx, http.MethodDelete, pathf("/api/v2/vault/entries/%s", entryID), nil, nil)
	return err
}

// ── Proxy: Integrations and the requests sent through them.

// ProxyCreateIntegrationOptions holds the optional fields of ProxyCreateIntegration.
type ProxyCreateIntegrationOptions struct {
	EndpointURL       string   `json:"endpoint_url,omitempty"`
	Config            Json     `json:"config,omitempty"`
	AllowedOperations []string `json:"allowed_operations,omitempty"`
}

// ProxyCreateIntegration: Register a system to send requests to.
func (c *Client) ProxyCreateIntegration(ctx context.Context, name string, systemType string, opts *ProxyCreateIntegrationOptions) (Json, error) {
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

// ProxyListIntegrationsOptions holds the optional fields of ProxyListIntegrations.
type ProxyListIntegrationsOptions struct {
	Page       int    `json:"page,omitempty"`
	PageSize   int    `json:"page_size,omitempty"`
	SystemType string `json:"system_type,omitempty"`
}

// ProxyListIntegrations: A page of integrations: “integrations“ and “total“.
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

// ProxyGetIntegration: One integration.
func (c *Client) ProxyGetIntegration(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/proxy/integrations/%s", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// ProxyUpdateIntegrationOptions holds the optional fields of ProxyUpdateIntegration.
type ProxyUpdateIntegrationOptions struct {
	Name        string `json:"name,omitempty"`
	SystemType  string `json:"system_type,omitempty"`
	EndpointURL string `json:"endpoint_url,omitempty"`
	Config      Json   `json:"config,omitempty"`
}

// ProxyUpdateIntegration: Change an integration.
func (c *Client) ProxyUpdateIntegration(ctx context.Context, integrationID string, opts *ProxyUpdateIntegrationOptions) (Json, error) {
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

// ProxyDeleteIntegration: Remove an integration.
func (c *Client) ProxyDeleteIntegration(ctx context.Context, integrationID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/proxy/integrations/%s", integrationID), nil, nil)
	return err
}

// ProxyTestConnectivity: Check that the system answers.
func (c *Client) ProxyTestConnectivity(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/proxy/integrations/%s/test", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// ProxySigningCertificate: The certificate to register with the system (certificate sign-in, e.g. Salesforce).
func (c *Client) ProxySigningCertificate(ctx context.Context, integrationID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/proxy/integrations/%s/signing-certificate", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// ProxyExecuteOptions holds the optional fields of ProxyExecute.
type ProxyExecuteOptions struct {
	Payload  Json `json:"payload,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

// ProxyExecute: Run an allowed operation (read, create, ...) on an integration.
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

// ProxyOutboundOptions holds the optional fields of ProxyOutbound.
type ProxyOutboundOptions struct {
	Headers  Json `json:"headers,omitempty"`
	Metadata Json `json:"metadata,omitempty"`
}

// ProxyOutbound: Send one HTTP request through an integration.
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

// ── Security: The security event log.

// SecurityListEventsOptions holds the optional fields of SecurityListEvents.
type SecurityListEventsOptions struct {
	Page      int    `json:"page,omitempty"`
	PageSize  int    `json:"page_size,omitempty"`
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
	Search    string `json:"search,omitempty"`
	ActorID   string `json:"actor_id,omitempty"`
}

// SecurityListEvents: A page of events: “events“ and “pagination“.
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

// SecurityGetEvent: One event.
func (c *Client) SecurityGetEvent(ctx context.Context, eventID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/security/events/%s", eventID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SecurityExportEventsJsonOptions holds the optional fields of SecurityExportEventsJson.
type SecurityExportEventsJsonOptions struct {
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
}

// SecurityExportEventsJson: Every matching event as JSON.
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

// SecurityExportEventsCsvOptions holds the optional fields of SecurityExportEventsCsv.
type SecurityExportEventsCsvOptions struct {
	EventType string `json:"event_type,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	TimeRange string `json:"time_range,omitempty"`
}

// SecurityExportEventsCsv: Every matching event as CSV text.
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

// ── Compliance: Evidence coverage for a framework such as ``soc2``.

// ComplianceGetScoreOptions holds the optional fields of ComplianceGetScore.
type ComplianceGetScoreOptions struct {
	Days int `json:"days,omitempty"`
}

// ComplianceGetScore: The current score.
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

// ComplianceGetHistoryOptions holds the optional fields of ComplianceGetHistory.
type ComplianceGetHistoryOptions struct {
	Days int `json:"days,omitempty"`
}

// ComplianceGetHistory: Past scores.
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

// ComplianceGetRecommendations: What to fix first.
func (c *Client) ComplianceGetRecommendations(ctx context.Context, framework string) ([]any, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/compliance/recommendations/%s", framework), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

// ComplianceGetEvidenceOptions holds the optional fields of ComplianceGetEvidence.
type ComplianceGetEvidenceOptions struct {
	Days int `json:"days,omitempty"`
}

// ComplianceGetEvidence: The evidence behind the score.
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

// ComplianceGenerateReportOptions holds the optional fields of ComplianceGenerateReport.
type ComplianceGenerateReportOptions struct {
	Days   int    `json:"days,omitempty"`
	Format string `json:"format,omitempty"`
}

// ComplianceGenerateReport: The report file: PDF by default, or “json“.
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

// ── Billing: The subscription and its invoices (read only).

// BillingGetSubscription: The current subscription.
func (c *Client) BillingGetSubscription(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/subscription", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// BillingGetStatus: Whether the subscription is active.
func (c *Client) BillingGetStatus(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/status", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// BillingListPlans: The plans on offer.
func (c *Client) BillingListPlans(ctx context.Context) ([]any, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/billing/plans", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

// BillingListInvoicesOptions holds the optional fields of BillingListInvoices.
type BillingListInvoicesOptions struct {
	Limit int `json:"limit,omitempty"`
}

// BillingListInvoices: Recent invoices.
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

// ── Discovery: The objects an integration holds.

// DiscoveryDiscoverOptions holds the optional fields of DiscoveryDiscover.
type DiscoveryDiscoverOptions struct {
	ObjectFilter []string `json:"object_filter,omitempty"`
	ForceRefresh *bool    `json:"force_refresh,omitempty"`
}

// DiscoveryDiscover: Read the integration's objects and fields.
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

// DiscoveryListObjects: Object names.
func (c *Client) DiscoveryListObjects(ctx context.Context, integrationID string) ([]any, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/discovery/integrations/%s/objects", integrationID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}

// ── Files: Encrypt and decrypt whole files. File contents travel base64 encoded.

// FilesEncrypt: Encrypt a file; keep “encrypted_data“ to decrypt it later.
func (c *Client) FilesEncrypt(ctx context.Context, filename string, data []byte) (Json, error) {
	body := Json{"filename": filename, "data": base64.StdEncoding.EncodeToString(data)}
	raw, err := c.call(ctx, "POST", "/api/v2/files/encrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

// FilesDecrypt: Decrypt; “data“ in the answer is base64.
func (c *Client) FilesDecrypt(ctx context.Context, encryptedData string) (Json, error) {
	body := Json{"encrypted_data": encryptedData}
	raw, err := c.call(ctx, "POST", "/api/v2/files/decrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

// ── Mappings: Field mappings between two systems.

// MappingsCreateOptions holds the optional fields of MappingsCreate.
type MappingsCreateOptions struct {
	SourceIntegrationID string `json:"source_integration_id,omitempty"`
	TargetIntegrationID string `json:"target_integration_id,omitempty"`
}

// MappingsCreate: Create a mapping.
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

// MappingsListOptions holds the optional fields of MappingsList.
type MappingsListOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

// MappingsList: A page of mappings: “items“ and “total“.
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

// MappingsGet: One mapping.
func (c *Client) MappingsGet(ctx context.Context, mappingID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mappings/%s", mappingID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MappingsUpdateOptions holds the optional fields of MappingsUpdate.
type MappingsUpdateOptions struct {
	Name         string `json:"name,omitempty"`
	SourceObject string `json:"source_object,omitempty"`
	TargetObject string `json:"target_object,omitempty"`
	MappingRules []any  `json:"mapping_rules,omitempty"`
	IsActive     *bool  `json:"is_active,omitempty"`
}

// MappingsUpdate: Change a mapping.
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

// MappingsDelete: Remove a mapping.
func (c *Client) MappingsDelete(ctx context.Context, mappingID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/mappings/%s", mappingID), nil, nil)
	return err
}

// ── Sync: Data sync jobs.

// SyncCreateJobOptions holds the optional fields of SyncCreateJob.
type SyncCreateJobOptions struct {
	FieldMappingID   string `json:"field_mapping_id,omitempty"`
	Mode             string `json:"mode,omitempty"`
	ConflictStrategy string `json:"conflict_strategy,omitempty"`
	BatchSize        int    `json:"batch_size,omitempty"`
}

// SyncCreateJob: Create a job that copies records from one integration to another.
func (c *Client) SyncCreateJob(ctx context.Context, sourceIntegrationID string, targetIntegrationID string, sourceObject string, targetObject string, opts *SyncCreateJobOptions) (Json, error) {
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

// SyncListJobsOptions holds the optional fields of SyncListJobs.
type SyncListJobsOptions struct {
	Page     int    `json:"page,omitempty"`
	PageSize int    `json:"page_size,omitempty"`
	Status   string `json:"status,omitempty"`
}

// SyncListJobs: A page of jobs.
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

// SyncGetJob: One job.
func (c *Client) SyncGetJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/sync/jobs/%s", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SyncGetJobStatus: Progress of a job.
func (c *Client) SyncGetJobStatus(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/sync/jobs/%s/status", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SyncStartJob: Start a job.
func (c *Client) SyncStartJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/start", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SyncPauseJob: Pause a running job.
func (c *Client) SyncPauseJob(ctx context.Context, jobID string) (Json, error) {
	raw, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/pause", jobID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SyncCancelJob: Cancel a job.
func (c *Client) SyncCancelJob(ctx context.Context, jobID string) error {
	_, err := c.call(ctx, "POST", pathf("/api/v2/sync/jobs/%s/cancel", jobID), nil, nil)
	return err
}

// ── Workflows: Multi-step workflows.

// WorkflowsCreateOptions holds the optional fields of WorkflowsCreate.
type WorkflowsCreateOptions struct {
	Description string `json:"description,omitempty"`
}

// WorkflowsCreate: Create a workflow.
func (c *Client) WorkflowsCreate(ctx context.Context, name string, triggerConfig Json, steps []any, opts *WorkflowsCreateOptions) (Json, error) {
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

// WorkflowsListOptions holds the optional fields of WorkflowsList.
type WorkflowsListOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

// WorkflowsList: A page of workflows: “items“ and “total“.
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

// WorkflowsGet: One workflow.
func (c *Client) WorkflowsGet(ctx context.Context, workflowID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/workflows/%s", workflowID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// WorkflowsUpdateOptions holds the optional fields of WorkflowsUpdate.
type WorkflowsUpdateOptions struct {
	Name          string `json:"name,omitempty"`
	Description   string `json:"description,omitempty"`
	TriggerConfig Json   `json:"trigger_config,omitempty"`
	Steps         []any  `json:"steps,omitempty"`
	IsActive      *bool  `json:"is_active,omitempty"`
}

// WorkflowsUpdate: Change a workflow.
func (c *Client) WorkflowsUpdate(ctx context.Context, workflowID string, opts *WorkflowsUpdateOptions) (Json, error) {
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

// WorkflowsDelete: Remove a workflow.
func (c *Client) WorkflowsDelete(ctx context.Context, workflowID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/workflows/%s", workflowID), nil, nil)
	return err
}

// WorkflowsExecuteOptions holds the optional fields of WorkflowsExecute.
type WorkflowsExecuteOptions struct {
	Payload Json `json:"payload,omitempty"`
	Context Json `json:"context,omitempty"`
}

// WorkflowsExecute: Run a workflow now and wait for the result.
func (c *Client) WorkflowsExecute(ctx context.Context, workflowID string, opts *WorkflowsExecuteOptions) (Json, error) {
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

// WorkflowsGetExecutionsOptions holds the optional fields of WorkflowsGetExecutions.
type WorkflowsGetExecutionsOptions struct {
	Page     int `json:"page,omitempty"`
	PageSize int `json:"page_size,omitempty"`
}

// WorkflowsGetExecutions: Past runs.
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

// ── Tokenize: Swap sensitive values for tokens.

// TokenizeTokenizeOptions holds the optional fields of TokenizeTokenize.
type TokenizeTokenizeOptions struct {
	ContextTag    string `json:"context_tag,omitempty"`
	Deterministic *bool  `json:"deterministic,omitempty"`
	PreserveLast  int    `json:"preserve_last,omitempty"`
}

// TokenizeTokenize: Get a token for a value. “format“ is one of :meth:`list_formats`.
func (c *Client) TokenizeTokenize(ctx context.Context, value string, format string, opts *TokenizeTokenizeOptions) (Json, error) {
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

// TokenizeDetokenize: Get the value back.
func (c *Client) TokenizeDetokenize(ctx context.Context, token string) (Json, error) {
	body := Json{"token": token}
	raw, err := c.call(ctx, "POST", "/api/v2/tokenize/detokenize", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// TokenizeListFormats: The token formats.
func (c *Client) TokenizeListFormats(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/tokenize/formats", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// ── Webhooks: Sign outgoing webhooks and check incoming ones.

// WebhooksSignOptions holds the optional fields of WebhooksSign.
type WebhooksSignOptions struct {
	IncludePQCSignature *bool `json:"include_pqc_signature,omitempty"`
}

// WebhooksSign: Signature headers for a payload.
func (c *Client) WebhooksSign(ctx context.Context, integrationID string, payload Json, targetSystem string, opts *WebhooksSignOptions) (Json, error) {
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

// WebhooksVerifyOptions holds the optional fields of WebhooksVerify.
type WebhooksVerifyOptions struct {
	RequirePQCSignature *bool `json:"require_pqc_signature,omitempty"`
}

// WebhooksVerify: Check a received webhook. “payload“ is the raw request body.
func (c *Client) WebhooksVerify(ctx context.Context, integrationID string, payload string, headers Json, sourceSystem string, opts *WebhooksVerifyOptions) (Json, error) {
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

// ── MFT: Managed file transfer.

// MFTListFiles: Stored files.
func (c *Client) MFTListFiles(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/mft/files", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MFTDownload: The decrypted file.
func (c *Client) MFTDownload(ctx context.Context, fileID string) ([]byte, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/download", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// MFTReceipt: The signed delivery receipt.
func (c *Client) MFTReceipt(ctx context.Context, fileID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/receipt", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MFTUpload: store a file, encrypted.
func (c *Client) MFTUpload(ctx context.Context, filename string, content []byte, ttlDays int) (Json, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("file", filename)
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
	return decodeData[Json](raw)
}

// ── Metrics: Usage and performance figures.

// MetricsApiUsage: API calls.
func (c *Client) MetricsApiUsage(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/api-usage", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MetricsLatency: Response times.
func (c *Client) MetricsLatency(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/latency", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// MetricsThroughput: Requests over time.
func (c *Client) MetricsThroughput(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/metrics/throughput", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// ── Settings: Tenant settings (read only).

// SettingsGetTenant: The tenant.
func (c *Client) SettingsGetTenant(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/settings/tenant", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

// SettingsGetKeys: The tenant's public keys and their algorithms.
func (c *Client) SettingsGetKeys(ctx context.Context) ([]any, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/settings/keys", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[[]any](raw)
}
