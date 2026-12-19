// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package tdx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
)

type fakeKeyGetter struct {
	keys map[string][]byte
}

func (f *fakeKeyGetter) GetKey(req *KeyRequest) ([]byte, error) {
	raw, err := req.MarshalTDKEYREQUEST()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw[:])
	id := hex.EncodeToString(sum[:])
	if f.keys == nil {
		f.keys = make(map[string][]byte)
	}
	if k, ok := f.keys[id]; ok {
		out := make([]byte, len(k))
		copy(out, k)
		return out, nil
	}
	k := make([]byte, rawKeySize)
	copy(k, sum[:rawKeySize])
	f.keys[id] = append([]byte(nil), k...)
	return k, nil
}

type fakeGuestInfo struct {
	attrs  uint64
	cpuSVN [16]byte
	teeTCB [16]byte
	err    error
}

func (f *fakeGuestInfo) Attributes() (uint64, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.attrs, nil
}

func (f *fakeGuestInfo) CurrentSVNs() (cpuSVN, teeTCB [16]byte, err error) {
	if f.err != nil {
		return cpuSVN, teeTCB, f.err
	}
	return f.cpuSVN, f.teeTCB, nil
}

func testWrapper(t *testing.T, guest *fakeGuestInfo) (*Wrapper, *fakeKeyGetter) {
	t.Helper()
	if guest == nil {
		guest = &fakeGuestInfo{
			cpuSVN: [16]byte{1, 2, 3},
			teeTCB: [16]byte{4, 5, 6},
		}
	}
	getter := &fakeKeyGetter{}
	w := NewWrapper()
	w.SetKeyGetter(getter)
	w.SetGuestInfo(guest)
	_, err := w.SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{
		"sw_key_name": "vault-root",
		"device":      "/dev/tdx_guest",
	}))
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	return w, getter
}

func TestWrapper_RoundTrip(t *testing.T) {
	w, _ := testWrapper(t, nil)
	pt := []byte("vault-root-key-material")

	blob, err := w.Encrypt(context.Background(), pt)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if blob.KeyInfo == nil || len(blob.KeyInfo.WrappedKey) != tdKeyRequestSize {
		t.Fatalf("expected TDKEYREQUEST metadata, got %+v", blob.KeyInfo)
	}
	if blob.KeyInfo.KeyId != "tdx/vault-root" {
		t.Fatalf("key id = %q", blob.KeyInfo.KeyId)
	}

	got, err := w.Decrypt(context.Background(), blob)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("plaintext mismatch: %q vs %q", got, pt)
	}
}

func TestWrapper_WrongSaltFails(t *testing.T) {
	w, _ := testWrapper(t, nil)
	blob, err := w.Encrypt(context.Background(), []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	req, err := UnmarshalTDKEYREQUEST(blob.KeyInfo.WrappedKey)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	req.Salt[0] ^= 0xff
	raw, err := req.MarshalTDKEYREQUEST()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	blob.KeyInfo.WrappedKey = raw[:]

	if _, err := w.Decrypt(context.Background(), blob); err == nil {
		t.Fatal("expected decrypt failure with mutated salt")
	}
}

func TestWrapper_MetadataRoundTrip(t *testing.T) {
	salt := bytes.Repeat([]byte{0xab}, 32)
	w, _ := testWrapper(t, &fakeGuestInfo{
		cpuSVN: [16]byte{9},
		teeTCB: [16]byte{8},
	})
	_, err := w.SetConfig(context.Background(), wrapping.WithConfigMap(map[string]string{
		"sw_key_name": "vault-root",
		"salt":        hex.EncodeToString(salt),
	}))
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	blob, err := w.Encrypt(context.Background(), []byte("x"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	req, err := UnmarshalTDKEYREQUEST(blob.KeyInfo.WrappedKey)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !bytes.Equal(req.Salt[:], salt) {
		t.Fatalf("salt not persisted")
	}
	if req.CPUSVN != ([16]byte{9}) || req.TeeTCBSVN != ([16]byte{8}) {
		t.Fatalf("SVNs not pinned: cpu=%v tee=%v", req.CPUSVN, req.TeeTCBSVN)
	}
	if req.KeyPolicy != DefaultPolicy {
		t.Fatalf("policy = %#x, want %#x", req.KeyPolicy, DefaultPolicy)
	}
}

func TestWrapper_RefuseDebugTD(t *testing.T) {
	w, _ := testWrapper(t, &fakeGuestInfo{attrs: attrDebug})
	if _, err := w.Encrypt(context.Background(), []byte("x")); err == nil {
		t.Fatal("expected refuse debug TD")
	}
}

func TestWrapper_RefuseMigratableTD(t *testing.T) {
	w, _ := testWrapper(t, &fakeGuestInfo{attrs: attrMigratable})
	if _, err := w.Encrypt(context.Background(), []byte("x")); err == nil {
		t.Fatal("expected refuse migratable TD")
	}
}

func TestWrapper_TypeAndKeyId(t *testing.T) {
	w, _ := testWrapper(t, nil)
	typ, err := w.Type(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if typ != wrapping.WrapperType(WrapperTypeTdx) {
		t.Fatalf("type = %q", typ)
	}
	kid, err := w.KeyId(context.Background())
	if err != nil || kid != "tdx/vault-root" {
		t.Fatalf("key id = %q err=%v", kid, err)
	}
}

func TestTDKEYREQUEST_Size(t *testing.T) {
	kr := &KeyRequest{
		SWKeyName:      7,
		KeyPolicy:      DefaultPolicy,
		AttributesMask: defaultAttributesMask,
		XFAMMask:       defaultXFAMMask,
		Salt:           [32]byte{1, 2, 3},
	}
	raw, err := kr.MarshalTDKEYREQUEST()
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != tdKeyRequestSize {
		t.Fatalf("size = %d", len(raw))
	}
	got, err := UnmarshalTDKEYREQUEST(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	if got.SWKeyName != 7 || got.KeyPolicy != DefaultPolicy || got.Salt != kr.Salt {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestExpandKey(t *testing.T) {
	raw := bytes.Repeat([]byte{0x11}, rawKeySize)
	k1, err := ExpandKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ExpandKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != aesKeySize || !bytes.Equal(k1, k2) {
		t.Fatalf("hkdf unstable or wrong size")
	}
	if _, err := ExpandKey([]byte{1}); err == nil {
		t.Fatal("expected short key error")
	}
}

func TestDeviceTypesExist(t *testing.T) {
	// Ensures Device* types exist on every GOOS/GOARCH via build tags.
	g := &DeviceKeyGetter{Device: "/dev/null"}
	gi := &DeviceGuestInfo{Device: "/dev/null"}
	if _, err := g.GetKey(&KeyRequest{}); err != nil {
		t.Logf("GetKey error (expected off-TDX): %v", err)
	}
	if _, err := gi.Attributes(); err != nil {
		t.Logf("Attributes error (expected off-TDX): %v", err)
	}
	if _, _, err := gi.CurrentSVNs(); err != nil {
		t.Logf("CurrentSVNs error (expected off-TDX): %v", err)
	}
}

func TestGetterErrorPropagates(t *testing.T) {
	w := NewWrapper()
	w.SetKeyGetter(keyGetterFunc(func(*KeyRequest) ([]byte, error) {
		return nil, errors.New("boom")
	}))
	w.SetGuestInfo(&fakeGuestInfo{})
	if _, err := w.SetConfig(context.Background(), wrapping.WithConfigMap(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Encrypt(context.Background(), []byte("x")); err == nil {
		t.Fatal("expected error")
	}
}

type keyGetterFunc func(*KeyRequest) ([]byte, error)

func (f keyGetterFunc) GetKey(req *KeyRequest) ([]byte, error) { return f(req) }
