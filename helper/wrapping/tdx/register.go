// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package tdx

import (
	"context"

	wrapping "github.com/hashicorp/go-kms-wrapping/v2"
	"github.com/hashicorp/vault/internalshared/configutil"
)

func init() {
	configutil.GetTDXKMSFunc = getTDXKMS
}

func getTDXKMS(kms *configutil.KMS, opts ...wrapping.Option) (wrapping.Wrapper, map[string]string, error) {
	wrapper := NewWrapper()
	wrapperInfo, err := wrapper.SetConfig(context.Background(), append(opts, wrapping.WithConfigMap(kms.Config))...)
	if err != nil {
		return nil, nil, err
	}

	info := make(map[string]string)
	if wrapperInfo != nil {
		if d, ok := wrapperInfo.Metadata["device"]; ok {
			info["TDX Device"] = d
		}
		if kid, ok := wrapperInfo.Metadata["key_id"]; ok {
			info["TDX KeyID"] = kid
		}
		if sw, ok := wrapperInfo.Metadata["sw_key_name"]; ok {
			info["TDX SWKeyName"] = sw
		}
	}
	if info["TDX Device"] == "" {
		info["TDX Device"] = DefaultDevice
	}
	return wrapper, info, nil
}
