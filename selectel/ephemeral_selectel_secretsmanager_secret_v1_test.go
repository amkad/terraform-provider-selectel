package selectel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ephemeralSecretScenario struct {
	name         string
	version      int64
	status       int
	encodedValue string
	authError    bool
	errorSummary string
	errorDetail  string
}

func TestEphemeralSecretsManagerSecretV1(t *testing.T) {
	const secretValue = "password with spaces\nсекрет 🔑"
	tests := []ephemeralSecretScenario{
		{
			name:         "decoded secret value",
			status:       http.StatusOK,
			encodedValue: base64.StdEncoding.EncodeToString([]byte(secretValue)),
		},
		{
			name:         "specific secret version",
			version:      3,
			status:       http.StatusOK,
			encodedValue: base64.StdEncoding.EncodeToString([]byte(secretValue)),
		},
		{
			name:         "secret version not found",
			version:      7,
			status:       http.StatusNotFound,
			errorSummary: "Read secret",
			errorDetail:  "NOT_FOUND",
		},
		{
			name:         "secret not found",
			status:       http.StatusNotFound,
			errorSummary: "Read secret",
			errorDetail:  "NOT_FOUND",
		},
		{
			name:         "access denied",
			status:       http.StatusForbidden,
			errorSummary: "Read secret",
			errorDetail:  "FORBIDDEN",
		},
		{
			name:         "invalid base64 value",
			status:       http.StatusOK,
			encodedValue: "sensitive-invalid-base64!",
			errorSummary: "Decode secret value",
			errorDetail:  "illegal base64 data",
		},
		{
			name:         "authentication error",
			authError:    true,
			errorSummary: "Connect to Secrets Manager",
			errorDetail:  "Authentication failed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api := ephemeralSecretTestAPI(t, tt)
			ctx := context.Background()
			factory, err := ProviderServer(ctx, "test")
			require.NoError(t, err)
			server := factory()
			schemas, err := server.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
			require.NoError(t, err)
			require.Empty(t, schemas.Diagnostics)

			configured, err := server.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{
				Config: ephemeralSecretDynamicValue(t, schemas.Provider, map[string]any{
					"auth_url": api.URL + "/v3", "auth_region": "ru-1", "domain_name": "domain",
					"username": "user", "password": "test-password", "project_id": "provider-project",
				}),
			})
			require.NoError(t, err)
			require.Empty(t, configured.Diagnostics)

			const typeName = "selectel_secretsmanager_secret_v1"
			schema := schemas.EphemeralResourceSchemas[typeName]
			require.NotNil(t, schema)
			input := map[string]any{
				"key": "secret", "project_id": "secret-project",
			}
			if tt.version != 0 {
				input["version"] = tt.version
			}
			config := ephemeralSecretDynamicValue(t, schema, input)
			validated, err := server.ValidateEphemeralResourceConfig(ctx, &tfprotov6.ValidateEphemeralResourceConfigRequest{
				TypeName: typeName, Config: config,
			})
			require.NoError(t, err)
			require.Empty(t, validated.Diagnostics)

			opened, err := server.OpenEphemeralResource(ctx, &tfprotov6.OpenEphemeralResourceRequest{
				TypeName: typeName, Config: config,
			})
			require.NoError(t, err)
			if tt.errorSummary != "" {
				require.NotEmpty(t, opened.Diagnostics)
				assert.Equal(t, tfprotov6.DiagnosticSeverityError, opened.Diagnostics[0].Severity)
				assert.Equal(t, tt.errorSummary, opened.Diagnostics[0].Summary)
				assert.Contains(t, opened.Diagnostics[0].Detail, tt.errorDetail)
				assert.NotContains(t, opened.Diagnostics[0].Detail, secretValue)
				if tt.encodedValue != "" {
					assert.NotContains(t, opened.Diagnostics[0].Detail, tt.encodedValue)
				}

				return
			}
			require.Empty(t, opened.Diagnostics)
			require.NotNil(t, opened.Result)
			result, err := opened.Result.Unmarshal(schema.ValueType())
			require.NoError(t, err)
			var attrs map[string]tftypes.Value
			require.NoError(t, result.As(&attrs))
			for name, expected := range map[string]string{"key": "secret", "project_id": "secret-project", "value": secretValue} {
				var actual string
				require.NoError(t, attrs[name].As(&actual))
				assert.Equal(t, expected, actual, name)
			}
			assert.True(t, opened.RenewAt.IsZero())
			assert.Empty(t, opened.Private)
			closed, err := server.CloseEphemeralResource(ctx, &tfprotov6.CloseEphemeralResourceRequest{TypeName: typeName})
			require.NoError(t, err)
			assert.Empty(t, closed.Diagnostics)
		})
	}
}

func ephemeralSecretTestAPI(t *testing.T, scenario ephemeralSecretScenario) *httptest.Server {
	t.Helper()
	var endpoint string
	secretPath := "/secrets/v1/secret"
	if scenario.version != 0 {
		secretPath += "/versions/" + strconv.FormatInt(scenario.version, 10)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v3/auth/tokens":
			if scenario.authError {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("X-Subject-Token", "scoped-token")
			if r.Method == http.MethodPost {
				var body struct {
					Auth struct {
						Scope struct {
							Project struct {
								ID string `json:"id"`
							} `json:"project"`
						} `json:"scope"`
					} `json:"auth"`
				}
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				assert.Equal(t, "secret-project", body.Auth.Scope.Project.ID)
				w.WriteHeader(http.StatusCreated)
			}
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
				"expires_at": "2099-01-01T00:00:00.000000Z",
				"issued_at":  "2026-01-01T00:00:00.000000Z",
				"methods":    []string{"password"},
				"project":    map[string]string{"id": "secret-project"},
				"catalog": []any{
					map[string]any{"type": "identity", "name": "keystone", "endpoints": []any{
						map[string]string{"interface": "public", "region": "ru-1", "region_id": "ru-1", "url": endpoint + "/v3"},
					}},
					map[string]any{"type": SecretsManager, "name": "secrets-manager", "endpoints": []any{
						map[string]string{"interface": "public", "region": "ru-1", "region_id": "ru-1", "url": endpoint + "/secrets"},
					}},
				},
			}}))
		case secretPath:
			assert.Equal(t, http.MethodGet, r.Method)
			assert.Equal(t, "scoped-token", r.Header.Get("X-Auth-Token"))
			w.WriteHeader(scenario.status)
			if scenario.status != http.StatusOK {
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
					"status_text": scenario.errorDetail,
					"error_text":  "Cannot read secret",
				}))

				return
			}
			if scenario.version != 0 {
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"value": scenario.encodedValue, "version_id": scenario.version,
				}))
				return
			}
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
				"name": "secret",
				"version": map[string]any{
					"value": scenario.encodedValue, "version_id": 1,
				},
			}))
		default:
			t.Errorf("unexpected API request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(api.Close)
	endpoint = api.URL

	return api
}

func ephemeralSecretDynamicValue(t *testing.T, schema *tfprotov6.Schema, values map[string]any) *tfprotov6.DynamicValue {
	t.Helper()
	typ := schema.ValueType().(tftypes.Object)
	attrs := make(map[string]tftypes.Value, len(typ.AttributeTypes))
	for name, attrType := range typ.AttributeTypes {
		attrs[name] = tftypes.NewValue(attrType, values[name])
	}
	value, err := tfprotov6.NewDynamicValue(typ, tftypes.NewValue(typ, attrs))
	require.NoError(t, err)

	return &value
}
