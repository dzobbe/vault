// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package tdx

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// WrapperTypeTdx is the seal/wrapper type string used in Vault config.
	WrapperTypeTdx = "tdx"

	// DefaultDevice is the Linux misc device exposing TDX guest ioctls.
	DefaultDevice = "/dev/tdx_guest"

	// DefaultSWKeyName is the default SWKEYNAME mixed into TDKEYREQUEST.
	DefaultSWKeyName = "vault-root"

	// TDKEYREQUEST is 128 bytes per the TDX sealing ABI.
	tdKeyRequestSize = 128

	// Raw sealing keys from TDG.MR.KEY.GET are 128 bits today.
	rawKeySize = 16

	// AES-256 key size after HKDF expansion.
	aesKeySize = 32

	keyNameSeal   = uint16(0)
	keySize128Bit = uint8(0)

	// Key policy bits per Sealing Support for Intel TDX, Rev 0.7 / OpenVMM TdxKeyPolicy.
	policyMRTD    = uint64(1 << 0)
	policyMROwner = uint64(1 << 2)
	policyRTMR0   = uint64(1 << 32)
	policyRTMR1   = uint64(1 << 33)
	policyRTMR2   = uint64(1 << 34)
	policyRTMR3   = uint64(1 << 35)

	// DefaultPolicy binds MRTD, MROWNER, and RTMR0–3.
	DefaultPolicy = policyMRTD | policyMROwner | policyRTMR0 | policyRTMR1 | policyRTMR2 | policyRTMR3

	// Defined TD ATTRIBUTES bits (Intel TDX Module ABI).
	attrDebug         = uint64(1 << 0)
	attrHgsPlusProf   = uint64(1 << 4)
	attrPerfProf      = uint64(1 << 5)
	attrPmtProf       = uint64(1 << 6)
	attrLass          = uint64(1 << 27)
	attrSeptVEDisable = uint64(1 << 28)
	attrMigratable    = uint64(1 << 29)
	attrPKS           = uint64(1 << 30)
	attrKL            = uint64(1 << 31)
	attrTPA           = uint64(1 << 62)
	attrPerfmon       = uint64(1 << 63)

	defaultAttributesMask = attrDebug | attrHgsPlusProf | attrPerfProf | attrPmtProf |
		attrLass | attrSeptVEDisable | attrMigratable | attrPKS | attrKL | attrTPA | attrPerfmon

	// Commonly allowed XFAM feature bits for TDX guests.
	defaultXFAMMask = uint64(0x0006DBE7)

	hkdfInfo = "vault-tdx-seal-v1"

	maxBusyRetries = 8
)

// KeyRequest holds the fields of TDKEYREQUEST needed to derive a sealing key.
type KeyRequest struct {
	SWKeyName        uint8
	KeyPolicy        uint64
	AttributesMask   uint64
	XFAMMask         uint64
	CPUSVN           [16]byte
	TeeTCBSVN        [16]byte
	ISVSVN           uint16
	MRConfigSVN      uint16
	MROwnerConfigSVN uint16
	Salt             [32]byte
}

// MarshalTDKEYREQUEST serializes kr into the 128-byte TDKEYREQUEST layout.
func (kr *KeyRequest) MarshalTDKEYREQUEST() ([tdKeyRequestSize]byte, error) {
	var out [tdKeyRequestSize]byte
	binary.LittleEndian.PutUint16(out[0:2], keyNameSeal)
	out[2] = kr.SWKeyName
	out[3] = keySize128Bit
	// out[4:8] reserved
	binary.LittleEndian.PutUint64(out[8:16], kr.KeyPolicy)
	binary.LittleEndian.PutUint64(out[16:24], kr.AttributesMask)
	binary.LittleEndian.PutUint64(out[24:32], kr.XFAMMask)
	copy(out[32:48], kr.CPUSVN[:])
	copy(out[48:64], kr.TeeTCBSVN[:])
	binary.LittleEndian.PutUint16(out[64:66], kr.ISVSVN)
	binary.LittleEndian.PutUint16(out[66:68], kr.MRConfigSVN)
	binary.LittleEndian.PutUint16(out[68:70], kr.MROwnerConfigSVN)
	copy(out[70:102], kr.Salt[:])
	// out[102:128] reserved
	return out, nil
}

// UnmarshalTDKEYREQUEST parses a 128-byte TDKEYREQUEST into kr.
func UnmarshalTDKEYREQUEST(raw []byte) (*KeyRequest, error) {
	if len(raw) != tdKeyRequestSize {
		return nil, fmt.Errorf("tdx: TDKEYREQUEST must be %d bytes, got %d", tdKeyRequestSize, len(raw))
	}
	if binary.LittleEndian.Uint16(raw[0:2]) != keyNameSeal {
		return nil, fmt.Errorf("tdx: unsupported KEYNAME %d", binary.LittleEndian.Uint16(raw[0:2]))
	}
	kr := &KeyRequest{
		SWKeyName:        raw[2],
		KeyPolicy:        binary.LittleEndian.Uint64(raw[8:16]),
		AttributesMask:   binary.LittleEndian.Uint64(raw[16:24]),
		XFAMMask:         binary.LittleEndian.Uint64(raw[24:32]),
		ISVSVN:           binary.LittleEndian.Uint16(raw[64:66]),
		MRConfigSVN:      binary.LittleEndian.Uint16(raw[66:68]),
		MROwnerConfigSVN: binary.LittleEndian.Uint16(raw[68:70]),
	}
	copy(kr.CPUSVN[:], raw[32:48])
	copy(kr.TeeTCBSVN[:], raw[48:64])
	copy(kr.Salt[:], raw[70:102])
	return kr, nil
}

// KeyGetter derives a raw sealing key for a TDKEYREQUEST.
type KeyGetter interface {
	GetKey(req *KeyRequest) (rawKey []byte, err error)
}

// GuestInfo provides TD attribute and SVN information from a TDREPORT.
type GuestInfo interface {
	// Attributes returns the TD's ATTRIBUTES field.
	Attributes() (uint64, error)
	// CurrentSVNs returns the running CPUSVN and TEE_TCB_SVN.
	CurrentSVNs() (cpuSVN, teeTCB [16]byte, err error)
}

// ExpandKey HKDF-SHA256-expands a 128-bit TDX sealing key into a 32-byte AES key.
func ExpandKey(rawKey []byte) ([]byte, error) {
	if len(rawKey) < rawKeySize {
		return nil, fmt.Errorf("tdx: raw key too short: %d", len(rawKey))
	}
	r := hkdf.New(sha256.New, rawKey[:rawKeySize], nil, []byte(hkdfInfo))
	out := make([]byte, aesKeySize)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, fmt.Errorf("tdx: hkdf expand: %w", err)
	}
	return out, nil
}

// wipe overwrites b with zeros.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
