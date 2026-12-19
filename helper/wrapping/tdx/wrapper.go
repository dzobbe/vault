// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

// Package tdx implements a go-kms-wrapping Wrapper that seals Vault's
// auto-unseal root key under an AES-256-GCM key derived from Intel TDX
// hardware sealing (TDG.MR.KEY.GET) via /dev/tdx_guest.
//
// Prerequisites:
//   - TDX module with TDX_FEATURES0.HW_SEALING (module 1.5.34+ / 2.0.18+)
//   - Guest kernel exposing TDX_CMD_KEY_GET on /dev/tdx_guest
//   - Non-debug, non-profiled, non-migratable TD
//
// Example Vault config:
//
//	seal "tdx" {
//	  device      = "/dev/tdx_guest"
//	  sw_key_name = "vault-root"
//	  salt        = "" # optional hex; random-per-init if empty
//	}
package tdx

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
)

const (
	cfgDevice    = "device"
	cfgSWKeyName = "sw_key_name"
	cfgSalt      = "salt"
	cfgKeyID     = "key_id"
)

// Wrapper implements wrapping.Wrapper using a TDX-derived sealing key.
type Wrapper struct {
	device    string
	swKeyName uint8
	salt      [32]byte
	saltSet   bool
	keyID     string

	getter KeyGetter
	guest  GuestInfo
	rand   io.Reader
}

var _ wrapping.Wrapper = (*Wrapper)(nil)

// NewWrapper returns an unconfigured TDX wrapper.
func NewWrapper() *Wrapper {
	return &Wrapper{
		device:    DefaultDevice,
		swKeyName: swKeyNameFromString(DefaultSWKeyName),
		rand:      rand.Reader,
	}
}

// SetKeyGetter overrides the KEY.GET backend (tests).
func (w *Wrapper) SetKeyGetter(g KeyGetter) {
	w.getter = g
}

// SetGuestInfo overrides the TDREPORT backend (tests).
func (w *Wrapper) SetGuestInfo(g GuestInfo) {
	w.guest = g
}

// SetConfig configures the wrapper from wrapping options / config map.
//
// Supported config map keys:
//   - device: path to tdx guest device (default /dev/tdx_guest)
//   - sw_key_name: software key name string (hashed to SWKEYNAME byte)
//   - salt: optional 32-byte hex salt; random if empty
//   - key_id: optional key id reported on blobs
func (w *Wrapper) SetConfig(_ context.Context, opt ...wrapping.Option) (*wrapping.WrapperConfig, error) {
	opts, err := wrapping.GetOpts(opt...)
	if err != nil {
		return nil, err
	}

	if opts.WithKeyId != "" {
		w.keyID = opts.WithKeyId
	}

	cfg := opts.WithConfigMap
	if cfg == nil {
		cfg = map[string]string{}
	}

	if v, ok := cfg[cfgDevice]; ok && v != "" {
		w.device = v
	}
	if v, ok := cfg[cfgSWKeyName]; ok && v != "" {
		w.swKeyName = swKeyNameFromString(v)
		if w.keyID == "" {
			w.keyID = "tdx/" + v
		}
	}
	if w.keyID == "" {
		if kid, ok := cfg[cfgKeyID]; ok && kid != "" {
			w.keyID = kid
		} else {
			w.keyID = "tdx/" + DefaultSWKeyName
		}
	}

	if v, ok := cfg[cfgSalt]; ok && v != "" {
		raw, err := hex.DecodeString(strings.TrimPrefix(v, "0x"))
		if err != nil {
			return nil, fmt.Errorf("tdx: invalid salt hex: %w", err)
		}
		if len(raw) != 32 {
			return nil, fmt.Errorf("tdx: salt must be 32 bytes (64 hex chars), got %d", len(raw))
		}
		copy(w.salt[:], raw)
		w.saltSet = true
	}

	if w.getter == nil {
		w.getter = &DeviceKeyGetter{Device: w.device}
	}
	if w.guest == nil {
		w.guest = &DeviceGuestInfo{Device: w.device}
	}
	if w.rand == nil {
		w.rand = rand.Reader
	}

	wc := &wrapping.WrapperConfig{Metadata: map[string]string{
		"device":      w.device,
		"sw_key_name": fmt.Sprintf("%d", w.swKeyName),
		"key_id":      w.keyID,
	}}
	return wc, nil
}

// Type returns the wrapper type "tdx".
func (w *Wrapper) Type(_ context.Context) (wrapping.WrapperType, error) {
	return wrapping.WrapperType(WrapperTypeTdx), nil
}

// KeyId returns the configured key id.
func (w *Wrapper) KeyId(_ context.Context) (string, error) {
	return w.keyID, nil
}

// Encrypt seals plaintext under an AES-256-GCM key derived via TDG.MR.KEY.GET.
func (w *Wrapper) Encrypt(_ context.Context, plaintext []byte, _ ...wrapping.Option) (*wrapping.BlobInfo, error) {
	if plaintext == nil {
		return nil, errors.New("tdx: plaintext is nil")
	}
	if w.getter == nil {
		return nil, errors.New("tdx: wrapper is not configured")
	}

	if err := w.checkGuestSafe(); err != nil {
		return nil, err
	}

	req, err := w.buildEncryptRequest()
	if err != nil {
		return nil, err
	}

	raw, err := w.getter.GetKey(req)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)

	aesKey, err := ExpandKey(raw)
	if err != nil {
		return nil, err
	}
	defer wipe(aesKey)

	aead, err := aesGCM(aesKey)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(w.rand, iv); err != nil {
		return nil, fmt.Errorf("tdx: generate IV: %w", err)
	}
	ciphertext := aead.Seal(nil, iv, plaintext, []byte(w.keyID))

	tdReq, err := req.MarshalTDKEYREQUEST()
	if err != nil {
		return nil, err
	}

	return &wrapping.BlobInfo{
		Ciphertext: append(iv, ciphertext...),
		KeyInfo: &wrapping.KeyInfo{
			KeyId:      w.keyID,
			WrappedKey: tdReq[:], // persisted TDKEYREQUEST for decrypt re-derivation
		},
	}, nil
}

// Decrypt opens ciphertext previously produced by Encrypt.
func (w *Wrapper) Decrypt(_ context.Context, in *wrapping.BlobInfo, _ ...wrapping.Option) ([]byte, error) {
	if in == nil {
		return nil, errors.New("tdx: blob is nil")
	}
	if w.getter == nil {
		return nil, errors.New("tdx: wrapper is not configured")
	}
	if in.KeyInfo == nil || len(in.KeyInfo.WrappedKey) == 0 {
		return nil, errors.New("tdx: missing TDKEYREQUEST metadata on blob")
	}

	req, err := UnmarshalTDKEYREQUEST(in.KeyInfo.WrappedKey)
	if err != nil {
		return nil, err
	}

	raw, err := w.getter.GetKey(req)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)

	aesKey, err := ExpandKey(raw)
	if err != nil {
		return nil, err
	}
	defer wipe(aesKey)

	aead, err := aesGCM(aesKey)
	if err != nil {
		return nil, err
	}

	ns := aead.NonceSize()
	if len(in.Ciphertext) < ns {
		return nil, fmt.Errorf("tdx: ciphertext too short")
	}
	iv, ct := in.Ciphertext[:ns], in.Ciphertext[ns:]

	keyID := w.keyID
	if in.KeyInfo.KeyId != "" {
		keyID = in.KeyInfo.KeyId
	}
	pt, err := aead.Open(nil, iv, ct, []byte(keyID))
	if err != nil {
		return nil, fmt.Errorf("tdx: decrypt: %w", err)
	}
	return pt, nil
}

func (w *Wrapper) buildEncryptRequest() (*KeyRequest, error) {
	var salt [32]byte
	if w.saltSet {
		salt = w.salt
	} else {
		if _, err := io.ReadFull(w.rand, salt[:]); err != nil {
			return nil, fmt.Errorf("tdx: generate salt: %w", err)
		}
	}

	var cpuSVN, teeTCB [16]byte
	if w.guest != nil {
		var err error
		cpuSVN, teeTCB, err = w.guest.CurrentSVNs()
		if err != nil {
			return nil, err
		}
	}

	return &KeyRequest{
		SWKeyName:      w.swKeyName,
		KeyPolicy:      DefaultPolicy,
		AttributesMask: defaultAttributesMask,
		XFAMMask:       defaultXFAMMask,
		CPUSVN:         cpuSVN,
		TeeTCBSVN:      teeTCB,
		Salt:           salt,
	}, nil
}

func (w *Wrapper) checkGuestSafe() error {
	if w.guest == nil {
		return nil
	}
	attrs, err := w.guest.Attributes()
	if err != nil {
		return err
	}
	switch {
	case attrs&attrDebug != 0:
		return errors.New("tdx: refusing to seal in a DEBUG TD")
	case attrs&attrPerfProf != 0 || attrs&attrHgsPlusProf != 0 || attrs&attrPmtProf != 0:
		return errors.New("tdx: refusing to seal in a profiled TD")
	case attrs&attrMigratable != 0:
		return errors.New("tdx: refusing to seal in a migratable TD (hardware keys are platform-bound)")
	}
	return nil
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func swKeyNameFromString(s string) uint8 {
	var h uint32
	for i := 0; i < len(s); i++ {
		h = h*33 + uint32(s[i])
	}
	if h == 0 {
		return 1
	}
	return uint8(h & 0xff)
}
