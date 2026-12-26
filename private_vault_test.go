package quantaseal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

type vaultVectors struct {
	VaultKey   string `json:"vault_key"`
	KeyID      string `json:"key_id"`
	WriteProof string `json:"write_proof"`
	Entries    []struct {
		Label   EntryLabel     `json:"label"`
		Secret  Json           `json:"secret"`
		Payload PrivatePayload `json:"payload"`
	} `json:"entries"`
	Manifest struct {
		Version int            `json:"version"`
		Items   map[string]int `json:"items"`
		Deleted map[string]int `json:"deleted"`
		Payload SealedManifest `json:"payload"`
	} `json:"manifest"`
	AccessCode struct {
		Code    string            `json:"code"`
		Request AccessCodeRequest `json:"request"`
	} `json:"access_code"`
}

func loadVectors(t *testing.T) (vaultVectors, *VaultKey) {
	t.Helper()
	raw, err := os.ReadFile("private_vault_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vaultVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	key, err := ParseVaultKey(v.VaultKey)
	if err != nil {
		t.Fatal(err)
	}
	return v, key
}

func TestSharedVectorsOpen(t *testing.T) {
	v, key := loadVectors(t)
	if key.KeyID() != v.KeyID || key.WriteProof() != v.WriteProof {
		t.Fatalf("key id %s", key.KeyID())
	}
	for _, e := range v.Entries {
		label, err := key.OpenLabel(&e.Payload.PrivateLabel)
		if err != nil || !reflect.DeepEqual(*label, e.Label) {
			t.Fatalf("%s: %v %v", e.Label.Name, label, err)
		}
		secret, err := key.Open(&e.Payload)
		if err != nil || !reflect.DeepEqual(secret, e.Secret) {
			t.Fatalf("%s: %v %v", e.Label.Name, secret, err)
		}
	}
	m, err := key.OpenManifest(&v.Manifest.Payload)
	if err != nil || m.Version != v.Manifest.Version || !reflect.DeepEqual(m.Items, v.Manifest.Items) || !reflect.DeepEqual(m.Deleted, v.Manifest.Deleted) {
		t.Fatalf("manifest: %v %v", m, err)
	}
	r := v.AccessCode.Request
	opened, err := OpenAccessCode(v.AccessCode.Code, r.KeyID, r.WrappedKey)
	if err != nil || opened.RecoveryText() != v.VaultKey {
		t.Fatalf("access code: %v", err)
	}
}

func TestPrivateEntryRefusesAnotherKeyAndEveryChange(t *testing.T) {
	_, key := loadVectors(t)
	other, _ := GenerateVaultKey()
	sealed, err := key.Seal(EntryLabel{Name: "db", Type: "basic_auth"}, Json{"p": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(sealed); !errors.Is(err, ErrPrivateVault) {
		t.Fatalf("other key: %v", err)
	}
	for i, change := range []func(p *PrivatePayload){
		func(p *PrivatePayload) { p.ItemID = strings.Repeat("0", 32) },
		func(p *PrivatePayload) { p.Revision = 2 },
		func(p *PrivatePayload) { p.Secret = p.Label },
		func(p *PrivatePayload) { p.Secret.Ciphertext = "AAAA" + p.Secret.Ciphertext[4:] },
		func(p *PrivatePayload) { p.V = 1 },
	} {
		changed := *sealed
		change(&changed)
		if _, err := key.Open(&changed); !errors.Is(err, ErrPrivateVault) {
			t.Fatalf("case %d: %v", i, err)
		}
	}
	if text := fmt.Sprintf("%v %+v %#v", key, key, key); strings.Contains(text, strings.Split(key.RecoveryText(), "_")[1]) {
		t.Fatal("the key is printed")
	}
}

type fakeVault struct {
	rows      map[string]Json
	manifest  any
	sent      strings.Builder
	conflicts int
}

func (f *fakeVault) store(payload Json) Json {
	hexID := payload["item_id"].(string)
	id := strings.Join([]string{hexID[:8], hexID[8:12], hexID[12:16], hexID[16:20], hexID[20:]}, "-")
	f.rows[id] = Json{"name": hexID, "private_payload": payload}
	return Json{"entry_id": id, "new_entry_id": id, "old_entry_id": id}
}

func (f *fakeVault) list() []Json {
	rows := []Json{}
	for id, row := range f.rows {
		payload, private := row["private_payload"].(Json)
		listed := Json{"id": id, "name": row["name"], "credential_type": "basic_auth", "is_active": true, "is_private": private}
		if private {
			label := maps.Clone(payload)
			delete(label, "secret")
			listed["credential_type"], listed["private_label"] = "private", label
		}
		rows = append(rows, listed)
	}
	return rows
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.sent.Write(raw)
	var body Json
	_ = json.Unmarshal(raw, &body)
	action, id, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v2/vault/"), "/")
	payload, _ := body["private_payload"].(Json)
	var data any
	switch {
	case action == "private" && id == "":
		data = Json{"mode": "private"}
	case action == "private" && r.Method == http.MethodGet:
		data = f.manifest
	case action == "private" && f.conflicts > 0:
		f.conflicts--
		w.WriteHeader(http.StatusConflict)
		return
	case action == "private":
		f.manifest = body["manifest"]
		w.WriteHeader(http.StatusNoContent)
		return
	case action == "seal":
		data = f.store(payload)
	case action == "unseal":
		data = f.rows[id]
	case action == "rotate":
		delete(f.rows, id)
		data = f.store(payload)
	case r.Method == http.MethodDelete:
		delete(f.rows, id)
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		data = f.list()
	}
	_ = json.NewEncoder(w).Encode(Json{"success": true, "data": data})
}

func privateClient(t *testing.T) (*fakeVault, *Client, *VaultKey) {
	t.Helper()
	_, key := loadVectors(t)
	first, err := key.SealManifest(NewVaultManifest())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeVault{rows: map[string]Json{}, manifest: first}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	return fake, New(srv.URL, "qsk_test"), key
}

func TestNothingReadableIsSentDuringTheLifeOfAnEntry(t *testing.T) {
	fake, c, key := privateClient(t)
	ctx, secret := context.Background(), Json{"password": "never-in-the-clear"}
	opts := &VaultSealOptions{Metadata: Json{"owner": "finance"}}
	if _, err := c.VaultSeal(ctx, "payroll", "basic_auth", secret, opts); !errors.Is(err, ErrVaultKeyMissing) || fake.sent.Len() != 0 {
		t.Fatalf("sent %q, %v", fake.sent.String(), err)
	}
	c.VaultKey = key
	fake.conflicts = 2
	id, err := c.VaultSeal(ctx, "payroll", "basic_auth", secret, opts)
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.VaultList(ctx, false)
	if err != nil || len(list) != 1 || list[0].Name != "payroll" || list[0].Metadata["owner"] != "finance" || list[0].Problem != "" {
		t.Fatalf("%v %v", list, err)
	}
	rotated, err := c.VaultReplace(ctx, id, Json{"password": "second"})
	if err != nil || rotated.NewEntryID != id {
		t.Fatalf("%v %v", rotated, err)
	}
	got, err := c.VaultUnseal(ctx, id)
	if err != nil || got.Plaintext["password"] != "second" || got.Name != "payroll" || got.CredentialType != "basic_auth" {
		t.Fatalf("%v %v", got, err)
	}
	if err := c.VaultDelete(ctx, id); err != nil {
		t.Fatal(err)
	}
	check, err := c.VaultCheck(ctx)
	if err != nil || len(check.Missing)+len(check.Problems) != 0 {
		t.Fatalf("%v %v", check, err)
	}
	for _, word := range []string{"payroll", "basic_auth", "finance", "never-in-the-clear", "second", strings.Split(key.RecoveryText(), "_")[1]} {
		if strings.Contains(fake.sent.String(), word) {
			t.Fatalf("the server received %s", word)
		}
	}
}

func TestAServerThatCheatsIsNoticed(t *testing.T) {
	fake, c, key := privateClient(t)
	c.VaultKey = key
	ctx := context.Background()
	oldest := fake.manifest
	first, err := c.VaultSeal(ctx, "first", "api_key", Json{"k": "1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.VaultSeal(ctx, "second", "api_key", Json{"k": "2"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, removed := fake.rows[first], fake.rows[second]
	if _, err := c.VaultReplace(ctx, first, Json{"k": "new"}); err != nil {
		t.Fatal(err)
	}
	refused := func(id, reason string) {
		t.Helper()
		if _, err := c.VaultUnseal(ctx, id); !errors.Is(err, ErrVaultServer) || !strings.Contains(err.Error(), reason) {
			t.Fatalf("%s: %v", reason, err)
		}
	}
	fake.rows[first] = old
	refused(first, "older copy")
	if _, err := c.VaultReplace(ctx, first, Json{"k": "x"}); !errors.Is(err, ErrVaultServer) {
		t.Fatal(err)
	}
	fake.rows[first] = removed
	refused(first, "different entry")
	delete(fake.rows, first)
	check, err := c.VaultCheck(ctx)
	if err != nil || !reflect.DeepEqual(check.Missing, []string{itemID(first)}) {
		t.Fatalf("%v %v", check, err)
	}
	if err := c.VaultDelete(ctx, second); err != nil {
		t.Fatal(err)
	}
	fake.rows[second] = removed
	refused(second, "was deleted")
	fake.manifest = oldest
	refused(second, "older list")
	fake.manifest = nil
	refused(second, "no longer returns")
}

func TestAnOlderEntryBecomesPrivateAndKeepsItsName(t *testing.T) {
	fake, c, key := privateClient(t)
	c.VaultKey = key
	const oldID = "00000000-0000-4000-8000-000000000001"
	fake.rows[oldID] = Json{"name": "db", "plaintext": Json{"p": "x"}}
	moved, err := c.VaultMakePrivate(context.Background(), oldID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.VaultUnseal(context.Background(), moved.NewEntryID)
	if err != nil || got.Name != "db" || got.CredentialType != "basic_auth" || got.Plaintext["p"] != "x" {
		t.Fatalf("%v %v", got, err)
	}
}

func TestAConnectionLoginIsSentOnlyWhenReadingIsAccepted(t *testing.T) {
	fake, c, key := privateClient(t)
	c.VaultKey = key
	ctx, login := context.Background(), Json{"token": "x"}
	_, created := c.ProxyCreateIntegration(ctx, "crm", "generic_rest", &ProxyCreateIntegrationOptions{Config: login})
	_, changed := c.ProxyUpdateIntegration(ctx, "1", &ProxyUpdateIntegrationOptions{Config: login})
	if !errors.Is(created, ErrConnectionReadable) || !errors.Is(changed, ErrConnectionReadable) || fake.sent.Len() != 0 {
		t.Fatalf("%v %v", created, changed)
	}
	accepted := &ProxyCreateIntegrationOptions{Config: login, ReadableByQuantaseal: true}
	_, _ = c.ProxyCreateIntegration(ctx, "crm", "generic_rest", accepted)
	if !strings.Contains(fake.sent.String(), `"readable_by_quantaseal":true`) {
		t.Fatal(fake.sent.String())
	}
}
