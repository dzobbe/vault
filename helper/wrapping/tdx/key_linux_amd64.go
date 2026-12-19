// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

//go:build linux && amd64

package tdx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

// Guest ioctl ABI for /dev/tdx_guest. TDX_CMD_GET_REPORT0 is upstream;
// TDX_CMD_KEY_GET comes from the Intel/Microsoft TDG.MR.KEY.GET patches
// (see include/uapi/linux/tdx-guest.h in OHCL-Linux-Kernel).
//
// Numbers are _IOWR('T', nr, sizeof(struct)) on linux/amd64:
//
//	TDX_CMD_GET_REPORT0 = _IOWR('T', 1, struct tdx_report_req) // 1088 bytes
//	TDX_CMD_KEY_GET     = _IOWR('T', 5, struct tdx_key_get_req) // 168 bytes
const (
	reportDataSize = 64
	tdReportSize   = 1024
	keyOutSize     = 32

	tdxCmdGetReport0 = 0xc4405401
	tdxCmdKeyGet     = 0xc0a85405
)

// tdxKeyGetReq matches struct tdx_key_get_req from the guest uapi header.
type tdxKeyGetReq struct {
	TDKeyReq [tdKeyRequestSize]byte
	OutKey   [keyOutSize]byte
	ErrCode  uint64
}

// tdxReportReq matches struct tdx_report_req from the guest uapi header.
type tdxReportReq struct {
	ReportData [reportDataSize]byte
	TDReport   [tdReportSize]byte
}

// Compile-time ABI size checks against the uapi header.
var (
	_ [168 - unsafe.Sizeof(tdxKeyGetReq{})]byte
	_ [1088 - unsafe.Sizeof(tdxReportReq{})]byte
)

// DeviceKeyGetter derives keys via TDG.MR.KEY.GET on a TDX guest device.
type DeviceKeyGetter struct {
	Device string
}

// GetKey issues TDX_CMD_KEY_GET for req and returns the raw sealing key bytes.
func (d *DeviceKeyGetter) GetKey(req *KeyRequest) ([]byte, error) {
	device := d.Device
	if device == "" {
		device = DefaultDevice
	}

	raw, err := req.MarshalTDKEYREQUEST()
	if err != nil {
		return nil, err
	}

	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("tdx: open %s: %w", device, err)
	}
	defer f.Close()

	var lastErr error
	for attempt := 0; attempt < maxBusyRetries; attempt++ {
		var kr tdxKeyGetReq
		copy(kr.TDKeyReq[:], raw[:])

		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			f.Fd(),
			uintptr(tdxCmdKeyGet),
			uintptr(unsafe.Pointer(&kr)),
		)
		if errno == 0 {
			out := make([]byte, rawKeySize)
			copy(out, kr.OutKey[:rawKeySize])
			wipe(kr.OutKey[:])
			return out, nil
		}

		lastErr = errno
		switch {
		case errors.Is(errno, syscall.EBUSY):
			time.Sleep(time.Duration(attempt+1) * 10 * time.Millisecond)
			continue
		case errors.Is(errno, syscall.EOPNOTSUPP):
			return nil, fmt.Errorf("tdx: hardware sealing unsupported (need TDX module with HW_SEALING and a kernel with TDX_CMD_KEY_GET): %w", errno)
		case errors.Is(errno, syscall.EPERM):
			return nil, fmt.Errorf("tdx: KEY.GET refused (requested SVN newer than current TCB): %w", errno)
		case errors.Is(errno, syscall.EINVAL):
			return nil, fmt.Errorf("tdx: invalid KEY.GET request: %w", errno)
		case errors.Is(errno, syscall.EIO):
			return nil, fmt.Errorf("tdx: KEY.GET TDCALL failed (err_code=0x%x): %w", kr.ErrCode, errno)
		default:
			return nil, fmt.Errorf("tdx: TDX_CMD_KEY_GET: %w", errno)
		}
	}
	return nil, fmt.Errorf("tdx: KEY.GET busy after %d retries: %w", maxBusyRetries, lastErr)
}

// DeviceGuestInfo reads TD attributes and SVNs from a TDREPORT0.
type DeviceGuestInfo struct {
	Device string
}

func (d *DeviceGuestInfo) getReport() (*tdxReportReq, error) {
	device := d.Device
	if device == "" {
		device = DefaultDevice
	}
	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("tdx: open %s: %w", device, err)
	}
	defer f.Close()

	var req tdxReportReq
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(tdxCmdGetReport0),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		return nil, fmt.Errorf("tdx: TDX_CMD_GET_REPORT0: %w", errno)
	}
	return &req, nil
}

// Attributes returns TDCS.ATTRIBUTES from TDINFO in TDREPORT0 (offset 512).
func (d *DeviceGuestInfo) Attributes() (uint64, error) {
	req, err := d.getReport()
	if err != nil {
		return 0, err
	}
	const tdinfoOff = 512
	return binary.LittleEndian.Uint64(req.TDReport[tdinfoOff : tdinfoOff+8]), nil
}

// CurrentSVNs returns CPUSVN (REPORTMACSTRUCT @16) and TEE_TCB_SVN
// (TEE_TCB_INFO @256+8) from TDREPORT0.
func (d *DeviceGuestInfo) CurrentSVNs() (cpuSVN, teeTCB [16]byte, err error) {
	req, err := d.getReport()
	if err != nil {
		return cpuSVN, teeTCB, err
	}
	const (
		cpuSVNOff    = 16
		teeTCBSVNOff = 256 + 8
	)
	copy(cpuSVN[:], req.TDReport[cpuSVNOff:cpuSVNOff+16])
	copy(teeTCB[:], req.TDReport[teeTCBSVNOff:teeTCBSVNOff+16])
	return cpuSVN, teeTCB, nil
}
