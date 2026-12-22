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
	DefaultTimeout = 30 * time.Second
	UserAgent      = "quantaseal-go-sdk/0.2.0"
)

type Json = map[string]any

type Client struct {
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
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
}

type EncryptResult struct {
	Ciphertext         string `json:"ciphertext"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
	Signature          string `json:"signature"`
	Envelope           Json   `json:"envelope"`
}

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

type DecryptResult struct {
	Plaintext          string `json:"plaintext"`
	SignatureValid     bool   `json:"signature_valid"`
	EncryptionMetadata Json   `json:"encryption_metadata"`
}

func (c *Client) Decrypt(ctx context.Context, envelope Json) (*DecryptResult, error) {
	raw, err := c.call(ctx, http.MethodPost, "/api/v2/encryption/decrypt", nil, Json{"envelope": envelope})
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[DecryptResult](raw)
}

type SignOptions struct {
	Algorithm string `json:"algorithm,omitempty"`
}

type SignResult struct {
	Signature     string `json:"signature"`
	HMACSignature string `json:"hmac_signature"`
	PublicKey     string `json:"public_key"`
	Algorithm     string `json:"algorithm"`
}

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

type VaultUnsealResult struct {
	Plaintext      Json    `json:"plaintext"`
	LastAccessedAt *string `json:"last_accessed_at"`
}

func (c *Client) VaultUnseal(ctx context.Context, entryID string) (*VaultUnsealResult, error) {
	raw, err := c.call(ctx, http.MethodPost, pathf("/api/v2/vault/unseal/%s", entryID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeDataPtr[VaultUnsealResult](raw)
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

func (c *Client) VaultDelete(ctx context.Context, entryID string) error {
	_, err := c.call(ctx, http.MethodDelete, pathf("/api/v2/vault/entries/%s", entryID), nil, nil)
	return err
}

type ProxyCreateIntegrationOptions struct {
	EndpointURL       string   `json:"endpoint_url,omitempty"`
	Config            Json     `json:"config,omitempty"`
	AllowedOperations []string `json:"allowed_operations,omitempty"`
}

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
}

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

func (c *Client) FilesEncrypt(ctx context.Context, filename string, data []byte) (Json, error) {
	body := Json{"filename": filename, "data": base64.StdEncoding.EncodeToString(data)}
	raw, err := c.call(ctx, "POST", "/api/v2/files/encrypt", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeJSON(raw)
}

func (c *Client) FilesDecrypt(ctx context.Context, encryptedData string) (Json, error) {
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
}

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
}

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
}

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

func (c *Client) WorkflowsDelete(ctx context.Context, workflowID string) error {
	_, err := c.call(ctx, "DELETE", pathf("/api/v2/workflows/%s", workflowID), nil, nil)
	return err
}

type WorkflowsExecuteOptions struct {
	Payload Json `json:"payload,omitempty"`
	Context Json `json:"context,omitempty"`
}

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
}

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

func (c *Client) TokenizeDetokenize(ctx context.Context, token string) (Json, error) {
	body := Json{"token": token}
	raw, err := c.call(ctx, "POST", "/api/v2/tokenize/detokenize", nil, body)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) TokenizeListFormats(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/tokenize/formats", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

type WebhooksSignOptions struct {
	IncludePQCSignature *bool `json:"include_pqc_signature,omitempty"`
}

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

type WebhooksVerifyOptions struct {
	RequirePQCSignature *bool `json:"require_pqc_signature,omitempty"`
}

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

func (c *Client) MFTListFiles(ctx context.Context) (Json, error) {
	raw, err := c.call(ctx, "GET", "/api/v2/mft/files", nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

func (c *Client) MFTDownload(ctx context.Context, fileID string) ([]byte, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/download", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func (c *Client) MFTReceipt(ctx context.Context, fileID string) (Json, error) {
	raw, err := c.call(ctx, "GET", pathf("/api/v2/mft/files/%s/receipt", fileID), nil, nil)
	if err != nil {
		return nil, err
	}
	return decodeData[Json](raw)
}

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
