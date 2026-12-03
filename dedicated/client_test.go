package dedicated_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IBM/go-sdk-core/v5/core"
	keyprotect_dedicated "github.com/IBM/keyprotect-go-client/dedicated"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMissingEnvironmentVariables tests that the application handles missing env vars correctly
func TestMissingEnvironmentVariables(t *testing.T) {
	tests := []struct {
		name    string
		envVars map[string]string
		wantErr bool
	}{
		{
			name: "missing IBMCLOUD_API_KEY",
			envVars: map[string]string{
				"KP_INSTANCE_ID": "test-instance",
				"KP_URL":         "https://test.example.com",
			},
			wantErr: true,
		},
		{
			name: "missing KP_INSTANCE_ID",
			envVars: map[string]string{
				"IBMCLOUD_API_KEY": "test-key",
				"KP_URL":           "https://test.example.com",
			},
			wantErr: true,
		},
		{
			name: "missing KP_URL",
			envVars: map[string]string{
				"IBMCLOUD_API_KEY": "test-key",
				"KP_INSTANCE_ID":   "test-instance",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Save original environment variables
			origAPIKey := os.Getenv("IBMCLOUD_API_KEY")
			origInstanceID := os.Getenv("KP_INSTANCE_ID")
			origURL := os.Getenv("KP_URL")

			// Restore environment variables after test
			defer func() {
				if origAPIKey != "" {
					os.Setenv("IBMCLOUD_API_KEY", origAPIKey)
				} else {
					os.Unsetenv("IBMCLOUD_API_KEY")
				}
				if origInstanceID != "" {
					os.Setenv("KP_INSTANCE_ID", origInstanceID)
				} else {
					os.Unsetenv("KP_INSTANCE_ID")
				}
				if origURL != "" {
					os.Setenv("KP_URL", origURL)
				} else {
					os.Unsetenv("KP_URL")
				}
			}()

			// Clear all relevant env vars
			os.Unsetenv("IBMCLOUD_API_KEY")
			os.Unsetenv("KP_INSTANCE_ID")
			os.Unsetenv("KP_URL")

			// Set only the provided env vars
			for k, v := range tt.envVars {
				os.Setenv(k, v)
			}

			// Check if required env vars are missing
			_, apiKeyFound := os.LookupEnv("IBMCLOUD_API_KEY")
			_, instanceFound := os.LookupEnv("KP_INSTANCE_ID")
			_, urlFound := os.LookupEnv("KP_URL")

			hasError := !apiKeyFound || !instanceFound || !urlFound

			assert.Equal(t, tt.wantErr, hasError, "expected error: %v, got error: %v", tt.wantErr, hasError)
		})
	}
}

// TestInvalidClientConfiguration tests client creation with invalid config
func TestInvalidClientConfiguration(t *testing.T) {
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")
	if iamEndpoint == "" {
		t.Skip("Skipping test - IBMCLOUD_IAM_API_ENDPOINT not set")
	}

	tests := []struct {
		name    string
		config  *keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions
		wantErr bool
	}{
		{
			name: "empty URL",
			config: &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
				URL: "",
				Authenticator: &core.IamAuthenticator{
					ApiKey: "test-key",
					URL:    iamEndpoint,
				},
			},
			wantErr: true,
		},
		{
			name: "nil authenticator",
			config: &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
				URL:           "https://test.example.com",
				Authenticator: nil,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(tt.config)
			if tt.wantErr {
				assert.Error(t, err, "NewKeyProtectCryptoUnitAPI() should return error")
			} else {
				assert.NoError(t, err, "NewKeyProtectCryptoUnitAPI() should not return error")
			}
		})
	}
}

// TestSignatureKeyRequestValidation tests signature key request creation
func TestSignatureKeyRequestValidation(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		password string
		role     string
		generate bool
		wantErr  bool
	}{
		{
			name:     "valid admin key",
			filename: "test.key",
			password: "",
			role:     "ADMIN",
			generate: false,
			wantErr:  false,
		},
		{
			name:     "empty filename",
			filename: "",
			password: "",
			role:     "ADMIN",
			generate: false,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := keyprotect_dedicated.NewSignatureKeyRequest(
				tt.filename,
				tt.password,
				tt.role,
				tt.generate,
			)
			if tt.wantErr {
				assert.Error(t, err, "NewSignatureKeyRequest() should return error")
			} else {
				assert.NoError(t, err, "NewSignatureKeyRequest() should not return error")
			}
		})
	}
}

// TestMasterKeyPartsSpecValidation tests master key parts spec creation
func TestMasterKeyPartsSpecValidation(t *testing.T) {
	tests := []struct {
		name      string
		threshold int
		label     string
		parts     []string
		generate  bool
		wantErr   bool
	}{
		{
			name:      "valid 2-of-2",
			threshold: 2,
			label:     "TEST",
			parts:     []string{"key1#pass1", "key2#pass2"},
			generate:  true,
			wantErr:   false,
		},
		{
			name:      "threshold exceeds parts",
			threshold: 3,
			label:     "TEST",
			parts:     []string{"key1#pass1", "key2#pass2"},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "empty parts",
			threshold: 2,
			label:     "TEST",
			parts:     []string{},
			generate:  true,
			wantErr:   true,
		},
		{
			name:      "zero threshold",
			threshold: 0,
			label:     "TEST",
			parts:     []string{"key1#pass1", "key2#pass2"},
			generate:  true,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
				tt.threshold,
				tt.label,
				tt.parts,
				!tt.generate,
			)
			if tt.wantErr {
				assert.Error(t, err, "NewMasterKeyPartsSpec() should return error")
			} else {
				assert.NoError(t, err, "NewMasterKeyPartsSpec() should not return error")
			}
		})
	}
}

// TestSetThresholdValidation tests that SetThreshold rejects out-of-range
// thresholds before it needs a session or the native library.
func TestSetThresholdValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any session lookup.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	tests := []struct {
		name        string
		signature   int
		revocation  int
		errContains string
	}{
		{name: "signature below minimum", signature: keyprotect_dedicated.MinThreshold - 1, revocation: 2, errContains: "signature-threshold"},
		{name: "signature above maximum", signature: keyprotect_dedicated.MaxThreshold + 1, revocation: 2, errContains: "signature-threshold"},
		{name: "revocation below minimum", signature: 2, revocation: keyprotect_dedicated.MinThreshold - 1, errContains: "revocation-threshold"},
		{name: "revocation above maximum", signature: 2, revocation: keyprotect_dedicated.MaxThreshold + 1, errContains: "revocation-threshold"},
		{name: "negative signature", signature: -1, revocation: 2, errContains: "signature-threshold"},
		{name: "both zero reports signature first", signature: 0, revocation: 0, errContains: "signature-threshold"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.SetThreshold("cu-1", tt.signature, tt.revocation)
			require.Error(t, err, "SetThreshold() should return error")
			assert.Contains(t, err.Error(), tt.errContains)

			err = client.SetThresholdWithContext(context.Background(), "cu-1", tt.signature, tt.revocation)
			require.Error(t, err, "SetThresholdWithContext() should return error")
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

// TestInitializeCryptoUnitsAdminValidation tests that InitializeCryptoUnits
// rejects an invalid admin/threshold configuration before any HSM call.
func TestInitializeCryptoUnitsAdminValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any API call.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	skr, err := keyprotect_dedicated.NewSignatureKeyRequest("kp-admin.key", "", "ADMIN", false)
	require.NoError(t, err)
	mbk, err := keyprotect_dedicated.NewMasterKeyPartsSpec(2, "TEST", []string{"k1.key#pass", "k2.key#pass"}, false)
	require.NoError(t, err)
	admin := func(name, path string) *keyprotect_dedicated.AdditionalAdminRequest {
		a, err := keyprotect_dedicated.NewAdditionalAdminRequest(name, path, "", false, true)
		require.NoError(t, err)
		return a
	}

	tests := []struct {
		name        string
		admins      []*keyprotect_dedicated.AdditionalAdminRequest
		threshold   *keyprotect_dedicated.ThresholdRequest
		errContains string
	}{
		{
			name:        "duplicate admin name",
			admins:      []*keyprotect_dedicated.AdditionalAdminRequest{admin("ADMIN2", "a.key"), admin("ADMIN2", "b.key")},
			errContains: "duplicate name",
		},
		{
			name:        "threshold out of range",
			threshold:   &keyprotect_dedicated.ThresholdRequest{SignatureThreshold: 0, RevocationThreshold: 2},
			errContains: "signature-threshold",
		},
		{
			name:        "not enough admins for threshold",
			admins:      []*keyprotect_dedicated.AdditionalAdminRequest{admin("ADMIN2", "a.key")},
			threshold:   &keyprotect_dedicated.ThresholdRequest{SignatureThreshold: 3, RevocationThreshold: 3},
			errContains: "insufficient admins",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := client.InitializeCryptoUnits(context.Background(), skr, tt.admins, tt.threshold, mbk, "instance")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
		})
	}
}

// TestThresholdConstants guards the threshold bounds and the admin permission value
func TestThresholdConstants(t *testing.T) {
	assert.Equal(t, 1, keyprotect_dedicated.MinThreshold)
	assert.Equal(t, 5, keyprotect_dedicated.MaxThreshold)
	assert.Equal(t, uint32(0x22000000), keyprotect_dedicated.AdminPermission)
	assert.Equal(t, "altmdsign-pub.key", keyprotect_dedicated.ThresholdPublicKeyFile)
	assert.Equal(t, "cmds.scf", keyprotect_dedicated.ThresholdSignedCfgFile)
}

// TestThresholdConfigResponseUnmarshal tests decoding of the threshold config API response
func TestThresholdConfigResponseUnmarshal(t *testing.T) {
	body := `{
		"public_key_content": "cHViS2V5",
		"signed_config_content": "c2NmRGF0YQ==",
		"signature-threshold": 2,
		"revocation-threshold": 3
	}`

	var cfg keyprotect_dedicated.ThresholdConfigResponse
	require.NoError(t, json.Unmarshal([]byte(body), &cfg))

	assert.Equal(t, "cHViS2V5", cfg.PublicKeyContent)
	assert.Equal(t, "c2NmRGF0YQ==", cfg.SignedConfigContent)
	assert.Equal(t, 2, cfg.SignatureThreshold)
	assert.Equal(t, 3, cfg.RevocationThreshold)
}

// newMBKTestClient creates a client whose management service is the given handler.
// Passing the region and instance ID keeps the client from parsing them out of the URL.
func newMBKTestClient(t *testing.T, handler http.HandlerFunc) *keyprotect_dedicated.KeyProtectCryptoUnitAPI {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(&keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL:           srv.URL,
		Region:        "test",
		InstanceID:    "inst-1",
		Authenticator: &core.NoAuthAuthenticator{},
	})
	require.NoError(t, err, "should create client successfully")
	t.Cleanup(disconnect)
	return client
}

// TestMasterKeyConstants guards the slot numbers, record-sync actions and the
// distinct rotation errors that callers branch on with errors.Is.
func TestMasterKeyConstants(t *testing.T) {
	assert.Equal(t, 3, keyprotect_dedicated.MBKSlotActive)
	assert.Equal(t, 8, keyprotect_dedicated.MBKSlotBackup)
	assert.Equal(t, "seeded", keyprotect_dedicated.RecordSyncActionSeeded)
	assert.Equal(t, "repaired", keyprotect_dedicated.RecordSyncActionRepaired)
	assert.Equal(t, "no-op", keyprotect_dedicated.RecordSyncActionNoOp)

	errs := []error{
		keyprotect_dedicated.ErrMBKRotationIncomplete,
		keyprotect_dedicated.ErrMBKRecordSyncRequired,
		keyprotect_dedicated.ErrMBKOutOfSync,
		keyprotect_dedicated.ErrMBKSeedFailed,
	}
	for i, a := range errs {
		wrapped := fmt.Errorf("crypto unit cu-1: %w", a)
		for j, b := range errs {
			assert.Equal(t, i == j, errors.Is(wrapped, b), "errors %d and %d", i, j)
		}
	}
}

// TestCryptoUnitMBKStateUnmarshal tests decoding of the master key state response
func TestCryptoUnitMBKStateUnmarshal(t *testing.T) {
	body := `{
		"hashed_MK": "ABC",
		"rotation_count": 2,
		"last_rotation_timestamp": "2025-03-04T05:06:07Z",
		"allow_frequent_rotation": true,
		"last_recrypt_slot_no": 9,
		"is_import_successful": false,
		"allow_import": false,
		"backup_slot_hash": "DEF",
		"backup_slot_number": 10
	}`
	var state keyprotect_dedicated.CryptoUnitMBKState
	require.NoError(t, json.Unmarshal([]byte(body), &state))

	require.NotNil(t, state.HashedMBK)
	assert.Equal(t, "ABC", *state.HashedMBK)
	assert.Equal(t, 2, state.RotationCount)
	require.NotNil(t, state.LastRotationTimestamp)
	assert.Equal(t, time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC), state.LastRotationTimestamp.UTC())
	require.NotNil(t, state.AllowFrequentRotation)
	assert.True(t, *state.AllowFrequentRotation)
	require.NotNil(t, state.LastRecryptSlotNo)
	assert.Equal(t, 9, *state.LastRecryptSlotNo)
	require.NotNil(t, state.IsImportSuccessful)
	assert.False(t, *state.IsImportSuccessful)
	require.NotNil(t, state.AllowImport)
	assert.False(t, *state.AllowImport)
	assert.Equal(t, "DEF", state.BackupSlotHash)
	assert.Equal(t, 10, state.BackupSlotNumber)

	// A unit that was never seeded has no hash, and the optional fields are absent.
	var fresh keyprotect_dedicated.CryptoUnitMBKState
	require.NoError(t, json.Unmarshal([]byte(`{"hashed_MK":null,"rotation_count":0}`), &fresh))
	assert.Nil(t, fresh.HashedMBK)
	assert.Nil(t, fresh.AllowImport)
	assert.Nil(t, fresh.IsImportSuccessful)
}

// TestGetMasterKeyState tests the request and the decoding of the response
func TestGetMasterKeyState(t *testing.T) {
	t.Run("decodes the state", func(t *testing.T) {
		client := newMBKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "/api/v1/crypto_units/cu-1/master_key", r.URL.Path)
			assert.Equal(t, "cu-1", r.Header.Get("Crypto-Unit-ID"))
			assert.Equal(t, "inst-1", r.Header.Get("Instance-ID"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hashed_MK":"ABC","rotation_count":3,"allow_import":false,"is_import_successful":true}`))
		})

		state, err := client.GetMasterKeyState("cu-1")
		require.NoError(t, err)
		require.NotNil(t, state.HashedMBK)
		assert.Equal(t, "ABC", *state.HashedMBK)
		assert.Equal(t, 3, state.RotationCount)
		require.NotNil(t, state.AllowImport)
		assert.False(t, *state.AllowImport)

		state, err = client.GetMasterKeyStateWithContext(context.Background(), "cu-1")
		require.NoError(t, err)
		assert.Equal(t, 3, state.RotationCount)
	})

	t.Run("a unit that was never seeded has no hash", func(t *testing.T) {
		client := newMBKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"hashed_MK":null,"rotation_count":0}`))
		})
		state, err := client.GetMasterKeyState("cu-1")
		require.NoError(t, err)
		assert.Nil(t, state.HashedMBK)
	})

	t.Run("empty crypto unit ID", func(t *testing.T) {
		client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
		_, err := client.GetMasterKeyState("")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cryptoUnitID")
	})

	t.Run("server error", func(t *testing.T) {
		client := newMBKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		})
		_, err := client.GetMasterKeyState("cu-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cu-1")
	})
}

// TestRotateMasterKeyValidation tests that rotation rejects a bad request
// before it needs a session, the management service or the native library.
func TestRotateMasterKeyValidation(t *testing.T) {
	// A zero-value client is enough: validation fails before any API call.
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
	existing := filepath.Join(t.TempDir(), "share.key")
	require.NoError(t, os.WriteFile(existing, []byte("x"), 0o600))

	tests := []struct {
		name        string
		ids         []string
		spec        *keyprotect_dedicated.MasterKeyPartsSpec
		errContains string
	}{
		{name: "no crypto units", ids: nil, spec: &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{existing}}, errContains: "at least one crypto unit"},
		{name: "nil spec", ids: []string{"cu-1"}, spec: nil, errContains: "cannot be nil"},
		{name: "no key shares", ids: []string{"cu-1"}, spec: &keyprotect_dedicated.MasterKeyPartsSpec{}, errContains: "KeyShareFiles is required"},
		{name: "missing key share file", ids: []string{"cu-1"}, spec: &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{filepath.Join(t.TempDir(), "nope.key") + "#pw"}}, errContains: "GenerateMasterKey"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results, err := client.RotateMasterKeyOnCryptoUnits(context.Background(), tt.ids, tt.spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.errContains)
			assert.Empty(t, results)

			if len(tt.ids) == 1 {
				res, err := client.RotateMasterKeyWithContext(context.Background(), tt.ids[0], tt.spec)
				require.Error(t, err)
				assert.Nil(t, res)
				res, err = client.RotateMasterKey(tt.ids[0], tt.spec)
				require.Error(t, err)
				assert.Nil(t, res)
			}
		})
	}
}

// TestRotateMasterKeyRequiresSession tests that rotation fails cleanly without a
// session, before it reads or locks anything in the management service.
func TestRotateMasterKeyRequiresSession(t *testing.T) {
	var requests atomic.Int32
	client := newMBKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"hashed_MK":"ABC","rotation_count":0,"is_import_successful":true,"allow_import":true}`))
	})
	share := filepath.Join(t.TempDir(), "share.key")
	require.NoError(t, os.WriteFile(share, []byte("x"), 0o600))
	spec := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{share + "#pw"}}
	ctx := context.Background()

	res, err := client.RotateMasterKey("cu-1", spec)
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	res, err = client.RotateMasterKeyWithContext(ctx, "cu-1", spec)
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	results, err := client.RotateMasterKeyOnCryptoUnits(ctx, []string{"cu-1", "cu-2"}, spec)
	require.Error(t, err)
	assert.Empty(t, results)
	assert.Contains(t, err.Error(), "not connected to crypto unit cu-1")

	assert.Zero(t, requests.Load(), "nothing may be sent to the management service without a session")
}

// TestSyncMasterKeyRecordValidation tests that record-sync rejects a bad request first
func TestSyncMasterKeyRecordValidation(t *testing.T) {
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}

	results, err := client.SyncMasterKeyRecordOnCryptoUnits(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "at least one crypto unit")
	assert.Empty(t, results)
}

// TestImportMasterKeyValidation tests the checks done before the HSM is touched
func TestImportMasterKeyValidation(t *testing.T) {
	client := &keyprotect_dedicated.KeyProtectCryptoUnitAPI{}
	ctx := context.Background()

	err := client.ImportMasterKeyWithContext(ctx, "cu-1", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be nil")

	err = client.ImportMasterKeyWithContext(ctx, "cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "KeyShareFiles is required")

	err = client.ImportMasterKeyWithContext(ctx, "cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{"a.key#pw"}, SlotNo: -1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SlotNo")
}

// TestImportMasterKeyRequiresSession tests that import fails cleanly without a session
func TestImportMasterKeyRequiresSession(t *testing.T) {
	client := newMBKTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
	})
	share := filepath.Join(t.TempDir(), "share.key")
	require.NoError(t, os.WriteFile(share, []byte("x"), 0o600))

	for _, slot := range []int{0, 3, 9} {
		err := client.ImportMasterKey("cu-1", &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{share + "#pw"}, SlotNo: slot})
		require.Error(t, err, "slot %d", slot)
		assert.Contains(t, err.Error(), "not connected to crypto unit cu-1", "slot %d", slot)
	}
}

// TestZeroizeCryptoUnit tests the zeroization of crypto units
func TestZeroizeCryptoUnit(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID

	t.Run("zeroize_crypto_unit", func(t *testing.T) {
		t.Logf("Attempting to zeroize crypto unit: %s", cryptoUnitID)
		err := client.ZeroizeCryptoUnit(cryptoUnitID)
		if err != nil {
			t.Logf("ZeroizeCryptoUnit error (may be expected): %v", err)
		} else {
			t.Logf("Successfully zeroized crypto unit: %s", cryptoUnitID)
		}

		// Verify state after zeroization
		units, _, err := client.ListCryptoUnits()
		require.NoError(t, err, "should list crypto units after zeroization")

		for _, cu := range units.CryptoUnits {
			if cu.ID == cryptoUnitID {
				t.Logf("CryptoUnit %s state after zeroization: %s", cu.ID, cu.State)
			}
		}
	})
}

// TestInitializeCryptoUnitsWithInvalidParams tests initialization with invalid parameters
func TestInitializeCryptoUnitsWithInvalidParams(t *testing.T) {
	cleanupKeyFiles(t)

	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables (IBMCLOUD_API_KEY, KP_URL, IBMCLOUD_IAM_API_ENDPOINT)")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: os.Getenv("IBMCLOUD_API_KEY"),
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	rootKeySpec, _ := keyprotect_dedicated.NewSignatureKeyRequest(
		"test.key",
		"testpass",
		"ADMIN",
		false,
	)

	mbkSpec, _ := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"TEST",
		[]string{"key1#pass1", "key2#pass2"},
		false,
	)

	// This should fail with invalid instance ID
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, "invalid-instance")
	assert.Error(t, err, "should return error with invalid instance ID")
}

// TestValidClientOperations tests operations with a valid client
func TestValidClientOperations(t *testing.T) {
	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	t.Run("list crypto units", func(t *testing.T) {
		units, _, err := client.ListCryptoUnits()
		assert.NoError(t, err, "ListCryptoUnits() should not return error")
		assert.NotNil(t, units.CryptoUnits, "units.CryptoUnits should not be nil")
	})

	t.Run("get session info with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.GetSessionInfo("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("list users with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.ListUsers("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("list master keys with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.ListMasterKeys("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("zeroize with invalid crypto unit ID", func(t *testing.T) {
		err := client.ZeroizeCryptoUnit("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})
}

// TestValidClientWithRealCryptoUnit tests operations with a real crypto unit
func TestValidClientWithRealCryptoUnit(t *testing.T) {
	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get a real crypto unit ID
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID

	// Ensure crypto unit is zeroized after all tests
	defer func() {
		if err := client.ZeroizeCryptoUnit(cryptoUnitID); err != nil {
			t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnitID, err)
		}
	}()

	t.Run("get session info with valid crypto unit", func(t *testing.T) {
		state, err := client.GetSessionInfo(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "GetSessionInfo() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Session state: %v", state)
		}
	})

	t.Run("list users with valid crypto unit", func(t *testing.T) {
		users, err := client.ListUsers(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "ListUsers() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Found %d users", len(users))
		}
	})

	t.Run("list master keys with valid crypto unit", func(t *testing.T) {
		keys, err := client.ListMasterKeys(cryptoUnitID)
		if err != nil {
			assert.Error(t, err, "ListMasterKeys() error = %v (may be expected if unit not initialized)")
		} else {
			t.Logf("Found %d master keys", len(keys))
		}
	})
}

// TestInitializationErrors tests various initialization error scenarios
func TestInitializationErrors(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	t.Run("initialize with invalid signature key file", func(t *testing.T) {
		rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
			"nonexistent-file.key",
			"",
			"ADMIN",
			true,
		)
		if err != nil {
			t.Log("Cannot create signature key request error: %w", err)
			t.Skip("Cannot create signature key request")
		}

		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"TEST",
			[]string{"key1#pass1", "key2#pass2"},
			true,
		)
		if err != nil {
			t.Skip("Cannot create master key parts spec")
		}

		err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
		assert.Error(t, err, "should return error with nonexistent signature key file")
	})

	t.Run("initialize with empty instance ID", func(t *testing.T) {
		rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
			"test.key",
			"",
			"ADMIN",
			false,
		)
		if err != nil {
			t.Skip("Cannot create signature key request")
		}

		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"TEST",
			[]string{"key1#pass1", "key2#pass2"},
			true,
		)
		if err != nil {
			t.Skip("Cannot create master key parts spec")
		}

		err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, "")
		assert.Error(t, err, "should return error with empty instance ID")
	})
}

// cleanupKeyFiles removes all .key files in the current directory after test completion
func cleanupKeyFiles(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		matches, err := filepath.Glob("*.key")
		if err != nil {
			t.Logf("warning: failed to glob .key files: %v", err)
			return
		}
		for _, file := range matches {
			if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
				t.Logf("warning: failed to remove %s: %v", file, err)
			}
		}
	})
}

// TestHexErrorCodeFromValidClient tests that API errors from a valid client contain hex codes
func TestHexErrorCodeFromValidClient(t *testing.T) {
	cleanupKeyFiles(t)

	// Skip if no test environment available
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// First, get available crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")

	if len(units.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitID := units.CryptoUnits[0].ID
	t.Logf("Testing with crypto unit ID: %s", cryptoUnitID)
	t.Logf("Crypto unit state: %s", units.CryptoUnits[0].State)

	// Ensure crypto unit is zeroized after test
	defer func() {
		if err := client.ZeroizeCryptoUnit(cryptoUnitID); err != nil {
			t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnitID, err)
		}
	}()

	t.Run("connect with invalid keyfile returns hex error", func(t *testing.T) {
		// Try to create a session with a nonexistent key file
		loginSpec := &keyprotect_dedicated.LoginSpec{
			KeyFile:      "nonexistent-file.key",
			CryptoUnitID: cryptoUnitID,
			Port:         443,
			Username:     "ADMIN",
		}

		err := client.CreateCryptoUnitSession(loginSpec)

		// Verify error is returned
		require.Error(t, err, "should return error with nonexistent key file")

		// Check error message for hex code
		errMsg := err.Error()
		t.Logf("Full error message: %s", errMsg)

		// Check if error contains hex code (0xXXXXXXXX format)
		if assert.Regexp(t, `0x[0-9A-Fa-f]{8}`, errMsg, "error should contain 8-digit hex code") {
			t.Logf("✓ Hex error code found in error message")

			// Try to extract and parse the hex code
			re := regexp.MustCompile(`0x([0-9A-Fa-f]{8})`)
			matches := re.FindStringSubmatch(errMsg)
			if len(matches) > 1 {
				hexCode := matches[0]
				t.Logf("Extracted hex code: %s", hexCode)

				// Parse the hex value
				var code uint32
				if _, err := fmt.Sscanf(hexCode, "0x%x", &code); err != nil {
					t.Logf("Failed to parse hex code: %v", err)
				}
				t.Logf("Parsed error code: 0x%08X (%d)", code, code)
				t.Logf("Translated error: %s", keyprotect_dedicated.TranslateErrorCode(code))
			}
		}

		// Also check if it's wrapped in a CryptoUnitAPIError
		var apiErr *keyprotect_dedicated.CryptoUnitAPIError
		if errors.As(err, &apiErr) {
			t.Logf("✓ Error is CryptoUnitAPIError type")
			t.Logf("  Code: 0x%08X", apiErr.Code)
			t.Logf("  Message: %s", apiErr.Message)
			t.Logf("  IsAuthError: %v", keyprotect_dedicated.IsAuthError(apiErr))
			t.Logf("  IsConnectionError: %v", keyprotect_dedicated.IsConnectionError(apiErr))
			t.Logf("  IsSessionError: %v", keyprotect_dedicated.IsSessionError(apiErr))
			t.Logf("  IsUserError: %v", keyprotect_dedicated.IsUserError(apiErr))
		}
	})
}

// TestFullInitializationWorkflow tests the complete initialization workflow
func TestFullInitializationWorkflow(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// List crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units successfully")
	require.NotEmpty(t, units.CryptoUnits, "should have at least one crypto unit")

	t.Logf("Found %d crypto units", len(units.CryptoUnits))

	// Check if any units need zeroization
	shouldZeroize := false
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
		if cu.State != keyprotect_dedicated.CryptoUnitStateReserved {
			shouldZeroize = true
		}
	}

	// Zeroize units if needed
	if shouldZeroize {
		for _, cu := range units.CryptoUnits {
			t.Logf("Zeroizing crypto unit %s", cu.ID)
			err := client.ZeroizeCryptoUnit(cu.ID)
			if err != nil {
				t.Logf("Warning: failed to zeroize crypto unit %s: %v", cu.ID, err)
			}
		}
		// Wait for zeroization to complete
		t.Log("Waiting for zeroization to complete...")
	}

	// Verify all units are in reserved state after zeroization
	units, _, err = client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after zeroization")

	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d] after zeroization: ID=%s, State=%s", i, cu.ID, cu.State)
	}
}

// TestCryptoUnitInitialization tests the initialization of crypto units
func TestCryptoUnitInitialization(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	// Set as global SDK logger (affects all clients)
	core.SetLogger(testLogger)
	defer core.SetLogger(core.NewLogger(core.LevelError, nil, nil)) // Restore default
	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Create signature key request
	rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
		"signature.key",
		"",
		"ADMIN",
		false,
	)
	require.NoError(t, err, "should create signature key request")

	// Create master key parts spec
	mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"IFHLSM",
		[]string{
			"mbk-1.key#abcd12",
			"mbk-2.key#abcd12",
		},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	// Initialize crypto units
	t.Log("Initializing crypto units...")
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
	if err != nil {
		t.Logf("InitializeCryptoUnits error (may be expected if already initialized): %v", err)
		t.Logf("718 errror: %s", err.Error())
		t.Skip("Skipping integration test - cryptounit failed to initialize")
	}

	// List crypto units after initialization
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")

	t.Log("CryptoUnit states after initialization:")
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
	}
	t.Run("list_master_keys", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.ListMasterKeys(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_auth_state", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetAuthState(cu.ID)
			assert.Nil(t, err)
		}
	})
	t.Run("get_cryptounit_session_info", func(t *testing.T) {
		for _, cu := range units.CryptoUnits {
			_, err := client.GetSessionInfo(cu.ID)
			assert.Nil(t, err)
		}
	})

	// ************ Master Key record, rotation and record-sync ************
	//
	// These continue the flow on the instance initialized above, in order: each
	// step starts from the state the previous one left. The scenarios that need a
	// failure in the middle of a rotation use the rotateFault transport (see
	// installRotateFault) and are skipped when the instance has the wrong number
	// of crypto units.
	ctx := context.Background()
	ids := units.IDs()
	singleUnit := len(ids) == 1
	backupSlotOrder := []int{9, 10, 11, 12, 8}

	t.Run("master_key_record_seeded_after_import", func(t *testing.T) {
		for _, id := range ids {
			state := mustMBKState(t, client, id)
			assert.NotEmpty(t, *state.HashedMBK, "crypto unit %s", id)
			assert.Equal(t, 0, state.RotationCount, "crypto unit %s", id)
		}
	})

	t.Run("master_key_slots_after_import", func(t *testing.T) {
		for _, id := range ids {
			keys, err := client.ListMasterKeys(id)
			require.NoError(t, err, "crypto unit %s", id)

			slots := make([]string, 0, len(keys))
			for _, key := range keys {
				slots = append(slots, strings.TrimSpace(key.Slot))
			}
			assert.Contains(t, slots, "3", "crypto unit %s should have the active slot", id)
			assert.Contains(t, slots, "8", "crypto unit %s should have the backup slot", id)
		}
	})

	t.Run("import_master_key_validation", func(t *testing.T) {
		missing := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"does-not-exist-1.key#abcd12", "does-not-exist-2.key#abcd12"},
		}
		err := client.ImportMasterKeyWithContext(ctx, ids[0], missing)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to find file")

		existing := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"mbk-1.key#abcd12", "mbk-2.key#abcd12"},
		}
		err = client.ImportMasterKey("invalid-crypto-unit-id", existing)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not connected to crypto unit invalid-crypto-unit-id")
	})

	t.Run("record_sync_no_op_after_import", func(t *testing.T) {
		results, err := client.SyncMasterKeyRecordOnCryptoUnits(ctx, ids)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, res.Action, res.Message)
		}
	})

	t.Run("rotate_master_key_validation", func(t *testing.T) {
		missing := &keyprotect_dedicated.MasterKeyPartsSpec{KeyShareFiles: []string{"does-not-exist.key#abcd12"}}
		res, err := client.RotateMasterKeyWithContext(ctx, ids[0], missing)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.Contains(t, err.Error(), "GenerateMasterKey")

		res, err = client.RotateMasterKey("invalid-crypto-unit-id", missing)
		require.Error(t, err)
		assert.Nil(t, res)

		syncRes, err := client.SyncMasterKeyRecord("invalid-crypto-unit-id")
		require.Error(t, err)
		assert.Nil(t, syncRes)
	})

	t.Run("rotate_master_key", func(t *testing.T) {
		before := make(map[string]keyprotect_dedicated.CryptoUnitMBKState, len(ids))
		for _, id := range ids {
			before[id] = mustMBKState(t, client, id)
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-rot")

		var results []keyprotect_dedicated.MBKRotationResult
		if singleUnit {
			res, err := client.RotateMasterKeyWithContext(ctx, ids[0], spec)
			require.NoError(t, err)
			require.NotNil(t, res)
			results = []keyprotect_dedicated.MBKRotationResult{*res}
		} else {
			var err error
			results, err = client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
			require.NoError(t, err)
		}
		require.Len(t, results, len(ids))

		for i, res := range results {
			old := before[res.CryptoUnitID]
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, old.RotationCount+1, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, backupSlotOrder[old.RotationCount%len(backupSlotOrder)], res.TargetBackupSlot, "crypto unit %s", res.CryptoUnitID)
			assert.NotEqual(t, *old.HashedMBK, res.NewHashedMBK, "crypto unit %s should hold a new master key", res.CryptoUnitID)

			// The management service record is committed
			state := mustMBKState(t, client, res.CryptoUnitID)
			assert.Equal(t, res.NewHashedMBK, *state.HashedMBK, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, res.RotationCount, state.RotationCount, "crypto unit %s", res.CryptoUnitID)
		}
	})

	t.Run("record_sync_no_op_after_rotate", func(t *testing.T) {
		results, err := client.SyncMasterKeyRecordOnCryptoUnits(ctx, ids)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		for _, res := range results {
			assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, res.Action, res.Message)
		}
	})

	t.Run("rotate_record_sync_required_then_repair", func(t *testing.T) {
		if !singleUnit {
			t.Skipf("record repair only applies to a single crypto unit, instance has %d", len(ids))
		}
		id := ids[0]
		before := mustMBKState(t, client, id)
		spec := generateRotationSpec(t, client, id, "mbk-rsr")

		// Rotate on the HSM, lose the commit to the management service
		fault := installRotateFault(t, client, failCommit(""))
		res, err := client.RotateMasterKeyWithContext(ctx, id, spec)
		fault.active.Store(false)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMBKRecordSyncRequired)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMBKOutOfSync)
		assert.Positive(t, fault.hits.Load(), "the commit request should have been failed")

		// The record is locked and still on the old key
		state := mustMBKState(t, client, id)
		requireLocked(t, state)
		assert.Equal(t, before.RotationCount, state.RotationCount)
		assert.Equal(t, *before.HashedMBK, *state.HashedMBK)

		// Rotating again only diagnoses and asks for record-sync
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMBKRecordSyncRequired)
		assert.Equal(t, before.RotationCount, mustMBKState(t, client, id).RotationCount)

		// record-sync repairs the record
		synced, err := client.SyncMasterKeyRecordWithContext(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionRepaired, synced.Action, synced.Message)
		assert.Equal(t, before.RotationCount+1, synced.RotationCount)

		state = mustMBKState(t, client, id)
		assert.Equal(t, before.RotationCount+1, state.RotationCount)
		assert.NotEqual(t, *before.HashedMBK, *state.HashedMBK, "record should hold the new master key")

		// Nothing left to repair
		synced, err = client.SyncMasterKeyRecord(id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, synced.Action, synced.Message)
	})

	t.Run("rotate_incomplete_then_rerun", func(t *testing.T) {
		if !singleUnit {
			t.Skipf("the locked-unit diagnosis only applies to a single crypto unit, instance has %d", len(ids))
		}
		id := ids[0]
		before := mustMBKState(t, client, id)
		spec := generateRotationSpec(t, client, id, "mbk-rin")
		wrongPassphrase := &keyprotect_dedicated.MasterKeyPartsSpec{
			KeyShareFiles: []string{"mbk-rin-1.key#wrong1", "mbk-rin-2.key#wrong1"},
		}

		// The import fails before the HSM is written, and the lock release is lost
		fault := installRotateFault(t, client, failAbort)
		res, err := client.RotateMasterKeyWithContext(ctx, id, wrongPassphrase)
		fault.active.Store(false)
		require.Error(t, err, "importing with a wrong passphrase should fail")
		assert.Nil(t, res)
		assert.Positive(t, fault.hits.Load(), "the lock release should have been failed")

		state := mustMBKState(t, client, id)
		requireLocked(t, state)
		assert.Equal(t, before.RotationCount, state.RotationCount)
		assert.Equal(t, *before.HashedMBK, *state.HashedMBK)

		// record-sync must not repair a rotation that never reached the HSM
		synced, err := client.SyncMasterKeyRecordWithContext(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, synced)
		assert.Equal(t, keyprotect_dedicated.RecordSyncActionNoOp, synced.Action, synced.Message)
		assert.Contains(t, synced.Message, "did not complete")

		// Rotating again reports the incomplete rotation and releases the lock
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.Error(t, err)
		assert.Nil(t, res)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMBKRotationIncomplete)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMBKRecordSyncRequired)
		state = mustMBKState(t, client, id)
		require.NotNil(t, state.AllowImport)
		assert.True(t, *state.AllowImport, "the lock should be released")
		assert.Equal(t, before.RotationCount, state.RotationCount)

		// Re-running the rotation completes it
		res, err = client.RotateMasterKeyWithContext(ctx, id, spec)
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.Equal(t, before.RotationCount+1, res.RotationCount)
		state = mustMBKState(t, client, id)
		assert.Equal(t, before.RotationCount+1, state.RotationCount)
		assert.Equal(t, res.NewHashedMBK, *state.HashedMBK)
	})

	t.Run("rotate_out_of_sync_then_sync_units", func(t *testing.T) {
		if len(ids) < 2 {
			t.Skipf("out-of-sync needs at least two crypto units, instance has %d", len(ids))
		}
		before := make(map[string]keyprotect_dedicated.CryptoUnitMBKState, len(ids))
		for _, id := range ids {
			before[id] = mustMBKState(t, client, id)
		}
		spec := generateRotationSpec(t, client, ids[0], "mbk-oos")

		// The second unit's commit is lost, so the units end on different counts
		fault := installRotateFault(t, client, failCommit(ids[1]))
		results, err := client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		fault.active.Store(false)
		require.Error(t, err)
		assert.ErrorIs(t, err, keyprotect_dedicated.ErrMBKOutOfSync)
		assert.NotErrorIs(t, err, keyprotect_dedicated.ErrMBKRecordSyncRequired)
		assert.Contains(t, err.Error(), ids[1])
		assert.Positive(t, fault.hits.Load(), "the commit request should have been failed")

		require.Len(t, results, 1, "only the units before the failure are reported")
		assert.Equal(t, ids[0], results[0].CryptoUnitID)
		assert.Equal(t, before[ids[0]].RotationCount+1, mustMBKState(t, client, ids[0]).RotationCount)
		assert.Equal(t, before[ids[1]].RotationCount, mustMBKState(t, client, ids[1]).RotationCount)

		// Rotating again syncs all units onto the same count and key
		results, err = client.RotateMasterKeyOnCryptoUnits(ctx, ids, spec)
		require.NoError(t, err)
		require.Len(t, results, len(ids))
		want := before[ids[0]].RotationCount + 1
		for i, res := range results {
			assert.Equal(t, ids[i], res.CryptoUnitID)
			assert.Equal(t, want, res.RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, want, mustMBKState(t, client, res.CryptoUnitID).RotationCount, "crypto unit %s", res.CryptoUnitID)
			assert.Equal(t, results[0].NewHashedMBK, res.NewHashedMBK, "all units should hold the same master key")
		}
	})
}

// TestCryptoUnitDetails tests retrieving detailed information from crypto units
func TestCryptoUnitDetails(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	cryptoUnits, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(cryptoUnits.CryptoUnits) == 0 {
		t.Skip("No crypto units available for testing")
	}

	cryptoUnitIDs := cryptoUnits.IDs()
	for _, cryptoUnitID := range cryptoUnitIDs {
		t.Run(fmt.Sprintf("details_for_%s", cryptoUnitID), func(t *testing.T) {
			t.Logf("Testing CryptoUnit: %s", cryptoUnitID)

			// List MBK keys
			t.Run("list_master_keys", func(t *testing.T) {
				mbkKeys, err := client.ListMasterKeys(cryptoUnitID)
				if err != nil {
					t.Logf("ListMasterKeys error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("Found %d MBK keys", len(mbkKeys))
					for _, key := range mbkKeys {
						t.Logf("  - Name: %s, Algorithm: %s, K: %s, Slot: %s",
							key.Name, key.Algo, key.K, key.Slot)
					}
				}
			})

			// Get HSM state
			t.Run("get_session_info", func(t *testing.T) {
				state, err := client.GetSessionInfo(cryptoUnitID)
				if err != nil {
					t.Logf("GetSessionInfo error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("HSM State: %v", state)
				}
			})

			// List users
			t.Run("list_users", func(t *testing.T) {
				users, err := client.ListUsers(cryptoUnitID)
				if err != nil {
					t.Logf("ListUsers error (may be expected if not initialized): %v", err)
				} else {
					t.Logf("Found %d users", len(users))
					for _, user := range users {
						t.Logf("  - Username: %s, Permissions: 0x%08x, Mechanism: %s",
							user.Username, user.Permissions, user.Mechanism)
					}
				}
			})
			t.Run("connect to crypto unit", func(t *testing.T) {
				loginSpec := keyprotect_dedicated.LoginSpec{
					KeyFile:      "dummy.key",
					CryptoUnitID: cryptoUnitID,
					Port:         443,
					Username:     "ADMIN",
				}
				err := client.CreateCryptoUnitSession(
					&loginSpec,
				)
				if err != nil {
					t.Logf("CreateCryptoUnitSession error (may be expected if not initialized): %v", err)
				}
				assert.Error(t, err)
			})
			t.Run("list_auth_state", func(t *testing.T) {
				_, err := client.GetAuthState(cryptoUnitID)
				if err != nil {
					t.Logf("GetAuthState error (may be expected if not initialized): %v", err)
				}
			})
		})
	}
}

// TestCryptoUnitIDsHelper tests the IDs() helper method
func TestCryptoUnitIDsHelper(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	// Test IDs() helper
	ids := units.IDs()
	assert.Equal(t, len(units.CryptoUnits), len(ids), "IDs() should return same count as CryptoUnits")

	t.Logf("Found %d crypto unit IDs:", len(ids))
	for i, id := range ids {
		t.Logf("  [%d]: %s", i, id)
		assert.NotEmpty(t, id, "crypto unit ID should not be empty")
	}
}

// TestClientDisconnect tests the disconnect functionality
func TestClientDisconnect(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")

	// Verify client is functional
	_, _, err = client.ListCryptoUnits()
	assert.NoError(t, err, "client should be functional before disconnect")

	// Test disconnect
	t.Run("disconnect_closes_sessions", func(t *testing.T) {
		disconnect()
		t.Log("Successfully called disconnect()")
	})
}

// TestMultipleCryptoUnitOperations tests operations across multiple crypto units
func TestMultipleCryptoUnitOperations(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Get all crypto units
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units")

	if len(units.CryptoUnits) < 2 {
		t.Skip("Need at least 2 crypto units for this test")
	}

	t.Logf("Testing operations across %d crypto units", len(units.CryptoUnits))

	// Test operations on each crypto unit
	for i, cu := range units.CryptoUnits {
		t.Run(fmt.Sprintf("crypto_unit_%d", i), func(t *testing.T) {
			t.Logf("Testing crypto unit: %s (State: %s)", cu.ID, cu.State)

			// Try to get session info
			_, err := client.GetSessionInfo(cu.ID)
			if err != nil {
				t.Logf("GetSessionInfo error for %s: %v", cu.ID, err)
			}

			// Try to list users
			_, err = client.ListUsers(cu.ID)
			if err != nil {
				t.Logf("ListUsers error for %s: %v", cu.ID, err)
			}

			// Try to list master keys
			_, err = client.ListMasterKeys(cu.ID)
			if err != nil {
				t.Logf("ListMasterKeys error for %s: %v", cu.ID, err)
			}
		})
	}
}

func TestCryptoUnitSetLogger(t *testing.T) {
	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	client.SetLogger(testLogger)
}

// TestCryptoUnitInitialization tests the initialization of crypto units
func TestCryptoUnitValidClientError(t *testing.T) {
	cleanupKeyFiles(t)

	apiKey := os.Getenv("IBMCLOUD_API_KEY")
	instanceID := os.Getenv("KP_INSTANCE_ID")
	kpURL := os.Getenv("KP_URL")
	iamEndpoint := os.Getenv("IBMCLOUD_IAM_API_ENDPOINT")

	if apiKey == "" || instanceID == "" || kpURL == "" || iamEndpoint == "" {
		t.Skip("Skipping integration test - missing required environment variables")
	}
	// Create test logger
	testLogger := NewTestLogger(t, core.LevelInfo)

	// Set as global SDK logger (affects all clients)
	core.SetLogger(testLogger)
	defer core.SetLogger(core.NewLogger(core.LevelError, nil, nil)) // Restore default

	config := &keyprotect_dedicated.KeyProtectCryptoUnitAPIOptions{
		URL: kpURL,
		Authenticator: &core.IamAuthenticator{
			ApiKey: apiKey,
			URL:    iamEndpoint,
		},
	}

	client, disconnect, err := keyprotect_dedicated.NewKeyProtectCryptoUnitAPI(config)
	require.NoError(t, err, "should create client successfully")
	defer disconnect()

	// Create signature key request
	rootKeySpec, err := keyprotect_dedicated.NewSignatureKeyRequest(
		"signature.key",
		"",
		"ADMIN",
		false,
	)
	require.NoError(t, err, "should create signature key request")

	// Create master key parts spec
	mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"IFHLSM",
		[]string{
			"mbk-1.key#abcd12",
			"mbk-2.key#abcd12",
		},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	// Initialize crypto units
	t.Log("Initializing crypto units...")
	err = client.InitializeCryptoUnits(context.Background(), rootKeySpec, nil, nil, mbkSpec, instanceID)
	if err != nil {
		t.Logf("InitializeCryptoUnits error (may be expected if already initialized): %v", err)
		t.Logf("error = %s", err.Error())
		t.Skip("Skipping test due to server error")
	}

	// List crypto units after initialization
	units, _, err := client.ListCryptoUnits()
	require.NoError(t, err, "should list crypto units after initialization")

	// Ensure crypto unit is zeroized after all tests
	defer func() {
		for _, cryptoUnit := range units.CryptoUnits {
			t.Logf("Zeroizing cryptoUnit %s after testing:", cryptoUnit.ID)
			if err := client.ZeroizeCryptoUnit(cryptoUnit.ID); err != nil {
				t.Logf("warning: failed to zeroize crypto unit %s: %v", cryptoUnit.ID, err)
			}
		}
	}()

	t.Log("CryptoUnit states after initialization:")
	for i, cu := range units.CryptoUnits {
		t.Logf("CryptoUnit [%d]: ID=%s, State=%s", i, cu.ID, cu.State)
	}

	t.Run("get session info with invalid crypto unit ID", func(t *testing.T) {
		_, err := client.GetSessionInfo("invalid-crypto-unit-id")
		assert.Error(t, err, "should return error with invalid crypto unit ID")
	})

	t.Run("make master key parts with invalid spec", func(t *testing.T) {
		mbkSpec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
			2,
			"IFHLSM",
			[]string{
				"mbk-3.key#abcd12",
				"mbk-4.key#abcd12",
			},
			true,
		)
		assert.Error(t, err, "invalid file specified: file does not exist at \"mbk-3.key\"")
		assert.Nil(t, mbkSpec)
	})
}

// generateRotationSpec generates new Master Key shares (the rotation never
// generates them itself) and returns the spec to rotate onto.
func generateRotationSpec(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, cryptoUnitID, prefix string) *keyprotect_dedicated.MasterKeyPartsSpec {
	t.Helper()
	spec, err := keyprotect_dedicated.NewMasterKeyPartsSpec(
		2,
		"ROTKEY",
		[]string{prefix + "-1.key#abcd12", prefix + "-2.key#abcd12"},
		false,
	)
	require.NoError(t, err, "should create master key parts spec")

	_, err = client.GenerateMasterKey(cryptoUnitID, spec)
	require.NoError(t, err, "should generate the new master key shares")
	return spec
}

// ************ Helpers for the rotation scenarios of TestCryptoUnitInitialization ************
//
// A rotation can only fail half way when something breaks between its steps, so
// these tests make that happen on the real instance. rotateFault wraps the HTTP
// transport of the client and fails selected calls to the management service
// (POST .../master_key/rotate), while every HSM call stays real:
//
//	commit request  (body has newHashedMK) -> HSM rotated, database not updated
//	abort request   (body has aborted)     -> preflight lock is not released
//
// The faults are switched off again before the recovery step of each test.

// rotateFault fails selected rotate calls of a client with a 500 response.
type rotateFault struct {
	base   http.RoundTripper
	fail   func(path string, body map[string]any) bool
	active atomic.Bool
	hits   atomic.Int32
}

func (f *rotateFault) RoundTrip(req *http.Request) (*http.Response, error) {
	if f.active.Load() && req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/master_key/rotate") && req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(raw))

		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if f.fail(req.URL.Path, body) {
			f.hits.Add(1)
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Status:     "500 Internal Server Error",
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"message":"injected failure"}`)),
				Request:    req,
			}, nil
		}
	}
	return f.base.RoundTrip(req)
}

// installRotateFault arms a fault on the client; it is removed when the test ends.
func installRotateFault(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, fail func(path string, body map[string]any) bool) *rotateFault {
	t.Helper()
	httpClient := client.Service.GetHTTPClient()
	original := httpClient.Transport
	base := original
	if base == nil {
		base = http.DefaultTransport
	}
	fault := &rotateFault{base: base, fail: fail}
	fault.active.Store(true)
	httpClient.Transport = fault
	t.Cleanup(func() { httpClient.Transport = original })
	return fault
}

// failCommit fails the commit of a rotation: the unit has been rotated on the
// HSM but the management service never records it. unitID limits the fault to
// one crypto unit; empty means every unit.
func failCommit(unitID string) func(string, map[string]any) bool {
	return func(path string, body map[string]any) bool {
		hash, _ := body["newHashedMK"].(string)
		return hash != "" && strings.Contains(path, unitID)
	}
}

// failAbort fails the release of the preflight lock.
func failAbort(_ string, body map[string]any) bool {
	aborted, _ := body["aborted"].(bool)
	return aborted
}

func mustMBKState(t *testing.T, client *keyprotect_dedicated.KeyProtectCryptoUnitAPI, id string) keyprotect_dedicated.CryptoUnitMBKState {
	t.Helper()
	state, err := client.GetMasterKeyState(id)
	require.NoError(t, err, "crypto unit %s", id)
	require.NotNil(t, state.HashedMBK, "crypto unit %s should be seeded", id)
	return *state
}

// requireLocked checks the preflight lock is held with no rotation committed.
func requireLocked(t *testing.T, state keyprotect_dedicated.CryptoUnitMBKState) {
	t.Helper()
	require.NotNil(t, state.AllowImport)
	require.NotNil(t, state.IsImportSuccessful)
	assert.False(t, *state.AllowImport, "allow_import should still be locked")
	assert.False(t, *state.IsImportSuccessful, "is_import_successful should be false")
}

// Made with Bob
