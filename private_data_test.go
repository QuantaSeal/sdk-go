package quantaseal

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	testCard   = "4111 1111 1111 1111"
	testSecret = "never-in-the-clear"
)

type dataVectors struct {
	VaultKey string `json:"vault_key"`
	Messages []struct {
		Purpose string          `json:"purpose"`
		Salt    string          `json:"salt"`
		Data    []byte          `json:"data"`
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Context json.RawMessage `json:"context"`
		Sealed  []byte          `json:"sealed"`
	} `json:"messages"`
	Large struct {
		Salt         string `json:"salt"`
		Pattern      string `json:"pattern"`
		Repeat       int    `json:"repeat"`
		Tail         string `json:"tail"`
		SealedSHA512 string `json:"sealed_sha512"`
	} `json:"large"`
	Digests []struct {
		Salt   string `json:"salt"`
		Data   []byte `json:"data"`
		Digest []byte `json:"digest"`
	} `json:"digests"`
	TokenIndexes []struct {
		Value      string `json:"value"`
		Format     string `json:"format"`
		ContextTag string `json:"context_tag"`
		Index      string `json:"index"`
	} `json:"token_indexes"`
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func loadDataVectors() (dataVectors, *VaultKey) {
	var v dataVectors
	if err := json.Unmarshal(must(os.ReadFile("private_data_vectors.json")), &v); err != nil {
		panic(err)
	}
	return v, must(ParseVaultKey(v.VaultKey))
}

func TestPrivateDataMatchesTheOtherClients(t *testing.T) {
	v, key := loadDataVectors()
	for _, m := range v.Messages {
		header := privateHeader{Name: m.Name, Type: m.Type}
		if string(m.Context) != "null" {
			header.Context = m.Context
		}
		made := must(key.sealDataWith(m.Data, m.Purpose, header, must(hex.DecodeString(m.Salt))))
		if !bytes.Equal(made, m.Sealed) {
			t.Errorf("salt %s: different bytes", m.Salt[:2])
		}
		data, opened, err := key.openData(m.Sealed, m.Purpose, nil)
		if err != nil || !bytes.Equal(data, m.Data) || opened.Name != m.Name || opened.Type != m.Type {
			t.Errorf("salt %s: %v %q", m.Salt[:2], err, opened)
		}
	}
	for _, d := range v.Digests {
		if !bytes.Equal(digestToSign(d.Data, must(hex.DecodeString(d.Salt))), d.Digest) {
			t.Error("different digest")
		}
	}
	for _, i := range v.TokenIndexes {
		if key.tokenIndex(i.Value, i.Format, i.ContextTag) != i.Index {
			t.Errorf("different index for %s", i.Format)
		}
	}
}

func TestPrivateDataOfSeveralBlocks(t *testing.T) {
	v, key := loadDataVectors()
	data := []byte(strings.Repeat(v.Large.Pattern, v.Large.Repeat) + v.Large.Tail)
	sealed := must(key.sealDataWith(data, "data", privateHeader{}, must(hex.DecodeString(v.Large.Salt))))
	if sum := sha512.Sum512(sealed); hex.EncodeToString(sum[:]) != v.Large.SealedSHA512 {
		t.Fatal("different bytes")
	}
	if opened, _, err := key.openData(sealed, "data", nil); err != nil || !bytes.Equal(opened, data) {
		t.Fatal(err)
	}
	start := privatePrefix + int(binary.BigEndian.Uint32(sealed[53:]))
	block := privateChunk + privateTag
	first, second := sealed[start:start+block], sealed[start+block:start+2*block]
	for i, damaged := range [][]byte{
		sealed[:start], sealed[:start+block], sealed[:start+2*block],
		slices.Concat(sealed[:start], second, first, sealed[start+2*block:]),
	} {
		if _, _, err := key.openData(damaged, "data", nil); !errors.Is(err, ErrPrivateData) {
			t.Errorf("damage %d was not noticed: %v", i, err)
		}
	}
}

func TestPrivateDataNoticesAnyChange(t *testing.T) {
	_, key := loadDataVectors()
	sealed := must(key.sealData([]byte("pay 10"), "data", privateHeader{}))
	for i := range sealed {
		changed := slices.Clone(sealed)
		changed[i] ^= 1
		if _, _, err := key.openData(changed, "data", nil); !errors.Is(err, ErrPrivateData) {
			t.Fatalf("byte %d: %v", i, err)
		}
	}
	if _, _, err := must(GenerateVaultKey()).openData(sealed, "data", nil); !errors.Is(err, ErrPrivateData) {
		t.Error("another key opened it")
	}
	if _, _, err := key.openData(sealed, "file", nil); !errors.Is(err, ErrPrivateData) {
		t.Error("another purpose opened it")
	}
}

type dataServer struct {
	tokens  map[string]string
	lookups map[string]string
	file    []byte
	sent    []byte
	taken   int
}

func (s *dataServer) label() string {
	return base64.StdEncoding.EncodeToString(s.file[:privatePrefix+int(binary.BigEndian.Uint32(s.file[53:]))])
}

func (s *dataServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, data any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(Json{"success": status < 400, "data": data})
	}
	content := must(io.ReadAll(r.Body))
	s.sent = append(s.sent, content...)
	var body struct {
		Token, Payload, Lookup, Data, Signature string
	}
	_ = json.Unmarshal(content, &body)
	sum := sha512.Sum512([]byte(body.Data))
	digest := hex.EncodeToString(sum[:])
	switch strings.TrimPrefix(r.URL.Path, "/api/v2/") {
	case "tokenize/private":
		if s.taken > 0 {
			s.taken--
			reply(http.StatusConflict, nil)
			return
		}
		token := body.Token
		if known, ok := s.lookups[body.Lookup]; ok && body.Lookup != "" {
			token = known
		}
		_, reused := s.tokens[token]
		if !reused {
			s.tokens[token] = body.Payload
		}
		s.lookups[body.Lookup] = token
		reply(http.StatusOK, Json{"token": token, "payload": s.tokens[token], "reused": reused})
	case "tokenize/private/open":
		payload, ok := s.tokens[body.Token]
		if !ok {
			reply(http.StatusNotFound, nil)
			return
		}
		reply(http.StatusOK, Json{"token": body.Token, "payload": payload})
	case "tokenize/detokenize":
		reply(http.StatusOK, Json{"value": "from before"})
	case "encryption/sign":
		reply(http.StatusOK, Json{"signature": digest})
	case "encryption/verify":
		reply(http.StatusOK, Json{"valid": digest == body.Signature})
	case "encryption/encrypt":
		reply(http.StatusOK, Json{"ciphertext": "c"})
	case "mft/upload":
		start := bytes.Index(content, []byte(privateMagic))
		s.file = slices.Clone(content[start:bytes.LastIndex(content[:len(content)-4], []byte("\r\n--"))])
		if end := bytes.Index(s.file, []byte("\r\n--")); end > 0 && bytes.Contains(s.file[end:], []byte("ttl_days")) {
			s.file = s.file[:end]
		}
		reply(http.StatusCreated, Json{"file_id": "f1", "filename": s.label()})
	case "mft/files":
		reply(http.StatusOK, []Json{{"filename": s.label()}, {"filename": "old.pdf"}})
	case "mft/files/f1/download":
		_, _ = w.Write(s.file)
	default:
		reply(http.StatusTeapot, nil)
	}
}

func dataClient(t *testing.T) (*Client, *dataServer) {
	t.Helper()
	fake := &dataServer{tokens: map[string]string{}, lookups: map[string]string{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	client := New(server.URL, "qsk_test")
	_, client.VaultKey = loadDataVectors()
	return client, fake
}

func TestEncryptingWithAVaultKeySendsNothing(t *testing.T) {
	ctx := context.Background()
	c, server := dataClient(t)
	result := must(c.Encrypt(ctx, []byte(testSecret), &EncryptOptions{EncryptionContext: Json{"record": "7"}}))
	opened := must(c.Decrypt(ctx, result.Envelope))
	if string(must(base64.StdEncoding.DecodeString(opened.Plaintext))) != testSecret || !opened.DecryptedLocally {
		t.Error("not opened here")
	}
	if !reflect.DeepEqual(opened.EncryptionMetadata["encryption_context"], Json{"record": "7"}) {
		t.Errorf("context %v", opened.EncryptionMetadata)
	}
	file := must(c.FilesEncrypt(ctx, "salaries.csv", []byte(testSecret)))
	if back := must(c.FilesDecrypt(ctx, file["encrypted_data"].(string))); back["filename"] != "salaries.csv" {
		t.Errorf("file %v", back)
	}
	c.VaultKey = nil
	if _, err := c.Decrypt(ctx, result.Envelope); !errors.Is(err, ErrVaultKeyMissing) {
		t.Errorf("without the key: %v", err)
	}
	if _, err := c.FilesDecrypt(ctx, file["encrypted_data"].(string)); !errors.Is(err, ErrVaultKeyMissing) {
		t.Errorf("without the key: %v", err)
	}
	if len(server.sent) != 0 {
		t.Error("something was sent")
	}
}

func TestSignerSeesASaltedDigest(t *testing.T) {
	ctx := context.Background()
	c, server := dataClient(t)
	signed, again := must(c.Sign(ctx, []byte(testSecret), nil)), must(c.Sign(ctx, []byte(testSecret), nil))
	if signed.Signature == again.Signature || !must(c.VerifySigned(ctx, []byte(testSecret), signed)).Valid {
		t.Error("the digest is not salted or not verifiable")
	}
	if must(c.VerifySigned(ctx, []byte("other"), signed)).Valid {
		t.Error("other data verified")
	}
	readable := base64.StdEncoding.EncodeToString([]byte(testSecret))
	if bytes.Contains(server.sent, []byte(readable)) {
		t.Error("the data was sent")
	}
	must(c.Encrypt(ctx, []byte(testSecret), &EncryptOptions{ReadableByQuantaseal: true}))
	if !bytes.Contains(server.sent, []byte(readable)) {
		t.Error("accepted, but not sent")
	}
}

func TestTokenValuesStayHere(t *testing.T) {
	ctx := context.Background()
	c, server := dataClient(t)
	server.taken = 1
	made := must(c.TokenizeTokenize(ctx, testCard, "credit_card", &TokenizeTokenizeOptions{ContextTag: "billing", PreserveLast: 4}))
	token := made["token"].(string)
	if !regexp.MustCompile(`^\d{4} \d{4} \d{4} 1111$`).MatchString(token) || token == testCard || !luhnValid([]byte(onlyDigits(token))) {
		t.Errorf("token %s", token)
	}
	want := Json{"value": testCard, "format": "credit_card", "context_tag": "billing"}
	if got := must(c.TokenizeDetokenize(ctx, token)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	if got := must(c.TokenizeDetokenize(ctx, "made-earlier")); got["value"] != "from before" {
		t.Errorf("got %v", got)
	}
	for _, text := range []string{testCard, "billing", "credit_card"} {
		if bytes.Contains(server.sent, []byte(text)) {
			t.Errorf("%s was sent", text)
		}
	}
}

func TestSameValueSameTokenAndSwapsAreNoticed(t *testing.T) {
	ctx, yes := context.Background(), true
	c, server := dataClient(t)
	tokenize := func(value string) (Json, error) {
		return c.TokenizeTokenize(ctx, value, "email", &TokenizeTokenizeOptions{Deterministic: &yes})
	}
	ann, again, bob := must(tokenize("Ann@Example.com")), must(tokenize("ann@example.com ")), must(tokenize("bob@example.com"))
	if ann["token"] != again["token"] || again["reused"] != true || ann["token"] == bob["token"] {
		t.Errorf("%v %v %v", ann, again, bob)
	}
	server.tokens[ann["token"].(string)] = server.tokens[bob["token"].(string)]
	if _, err := c.TokenizeDetokenize(ctx, ann["token"].(string)); !errors.Is(err, ErrTokenServer) {
		t.Errorf("swapped value: %v", err)
	}
	for lookup := range server.lookups {
		server.lookups[lookup] = bob["token"].(string)
	}
	if _, err := tokenize("ann@example.com"); !errors.Is(err, ErrTokenServer) {
		t.Errorf("swapped token: %v", err)
	}
}

func TestTokenShapes(t *testing.T) {
	for _, c := range []struct {
		value, format string
		keep          int
		shape         string
	}{
		{"123-45-6789", "ssn", 0, `^9\d\d-\d\d-\d{4}$`},
		{"+61 400 000 000", "phone", 3, `^\+\d\d \d{3} \d{3} 000$`},
		{"a@b.c", "email", 0, `^EML-[0-9a-f]{32}$`},
	} {
		if token := must(newToken(c.value, c.format, c.keep)); !regexp.MustCompile(c.shape).MatchString(token) {
			t.Errorf("%s: %s", c.format, token)
		}
	}
	for _, c := range []struct {
		value, format string
		keep          int
	}{{"abc", "ssn", 0}, {"123", "phone", 3}, {"a@b.c", "email", 2}, {"1", "iban", 0}} {
		if token, err := newToken(c.value, c.format, c.keep); !errors.Is(err, ErrTokenShape) {
			t.Errorf("%s: %s %v", c.format, token, err)
		}
	}
}

func TestStoredFilesKeepNameAndContentPrivate(t *testing.T) {
	ctx := context.Background()
	c, server := dataClient(t)
	if stored := must(c.MFTUpload(ctx, "salaries.csv", []byte(testSecret), 3)); stored["filename"] != "salaries.csv" {
		t.Errorf("stored %v", stored)
	}
	want := []Json{{"filename": "salaries.csv", "is_private": true}, {"filename": "old.pdf", "is_private": false}}
	if listing := must(c.MFTListFiles(ctx)); !reflect.DeepEqual(listing, want) {
		t.Errorf("listing %v", listing)
	}
	if content := must(c.MFTDownload(ctx, "f1")); string(content) != testSecret {
		t.Errorf("content %q", content)
	}
	if bytes.Contains(server.sent, []byte(testSecret)) || bytes.Contains(server.sent, []byte("salaries")) {
		t.Error("readable text was sent")
	}
}

func TestFeaturesThatReadDataAskFirst(t *testing.T) {
	ctx := context.Background()
	c, server := dataClient(t)
	for name, call := range map[string]func() (Json, error){
		"create":  func() (Json, error) { return c.WorkflowsCreate(ctx, "w", nil, nil, nil) },
		"update":  func() (Json, error) { return c.WorkflowsUpdate(ctx, "w", nil) },
		"execute": func() (Json, error) { return c.WorkflowsExecute(ctx, "w", nil) },
		"sync":    func() (Json, error) { return c.SyncCreateJob(ctx, "a", "b", "c", "d", nil) },
		"sign":    func() (Json, error) { return c.WebhooksSign(ctx, "i", nil, "t", nil) },
		"verify":  func() (Json, error) { return c.WebhooksVerify(ctx, "i", "p", nil, "s", nil) },
	} {
		if _, err := call(); !errors.Is(err, ErrDataReadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(server.sent) != 0 {
		t.Error("something was sent")
	}
}
