// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

//go:build !linux || !amd64

package tdx

import "fmt"

// DeviceKeyGetter is a stub on platforms without TDX guest support.
type DeviceKeyGetter struct {
	Device string
}

// GetKey always returns an unsupported error on this platform.
func (d *DeviceKeyGetter) GetKey(req *KeyRequest) ([]byte, error) {
	return nil, fmt.Errorf("tdx: TDG.MR.KEY.GET is only supported on linux/amd64")
}

// DeviceGuestInfo is a stub on platforms without TDX guest support.
type DeviceGuestInfo struct {
	Device string
}

// Attributes always returns an unsupported error on this platform.
func (d *DeviceGuestInfo) Attributes() (uint64, error) {
	return 0, fmt.Errorf("tdx: TDREPORT is only supported on linux/amd64")
}

// CurrentSVNs always returns an unsupported error on this platform.
func (d *DeviceGuestInfo) CurrentSVNs() (cpuSVN, teeTCB [16]byte, err error) {
	err = fmt.Errorf("tdx: TDREPORT is only supported on linux/amd64")
	return
}
