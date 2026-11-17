package selectel

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/ephemeral"
	"github.com/hashicorp/terraform-plugin-framework/ephemeral/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/terraform-providers/terraform-provider-selectel/selectel/internal/schemadoc"
)

type ephemeralSecretsManagerSecretV1 struct {
	config *Config
}

var _ ephemeral.EphemeralResourceWithConfigure = &ephemeralSecretsManagerSecretV1{}

func newEphemeralSecretsManagerSecretV1() ephemeral.EphemeralResource {
	return &ephemeralSecretsManagerSecretV1{}
}

func (r *ephemeralSecretsManagerSecretV1) Metadata(
	_ context.Context,
	req ephemeral.MetadataRequest,
	resp *ephemeral.MetadataResponse,
) {
	resp.TypeName = req.ProviderTypeName + "_secretsmanager_secret_v1"
}

func (r *ephemeralSecretsManagerSecretV1) Schema(_ context.Context, _ ephemeral.SchemaRequest, resp *ephemeral.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Reads an existing secret from Selectel Secrets Manager using public API v1. " +
			"The secret value is available only during the current Terraform operation and is not stored in the state or plan. " +
			"Requires Terraform 1.10 or later.",
		Attributes: map[string]schema.Attribute{
			"key": schema.StringAttribute{
				Required:    true,
				Description: "Secret name.",
			},
			"project_id": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "Unique identifier of the project that contains the secret. Retrieved from the " +
					"[selectel_vpc_project_v2](https://registry.terraform.io/providers/selectel/selectel/latest/docs/resources/vpc_project_v2) resource.",
			},
			"version": schema.Int64Attribute{
				Optional:    true,
				Validators:  []validator.Int64{schemadoc.AtLeast(1)},
				Description: "Secret version number to read. Must be at least 1. If omitted, reads the active version.",
			},
			"value": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "Secret value.",
			},
		},
	}
}

func (r *ephemeralSecretsManagerSecretV1) Configure(_ context.Context, req ephemeral.ConfigureRequest, _ *ephemeral.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}

	r.config = req.ProviderData.(*Config)
}

func (r *ephemeralSecretsManagerSecretV1) Open(ctx context.Context, req ephemeral.OpenRequest, resp *ephemeral.OpenResponse) {
	var data struct {
		Key       types.String `tfsdk:"key"`
		ProjectID types.String `tfsdk:"project_id"`
		Version   types.Int64  `tfsdk:"version"`
		Value     types.String `tfsdk:"value"`
	}
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	client, err := r.config.SecretsManagerClient(ctx, data.ProjectID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Connect to Secrets Manager", err.Error())
		return
	}

	var version secrets.SecretVersion
	if data.Version.IsNull() {
		var secret secrets.Secret
		secret, err = client.Secrets.Get(ctx, data.Key.ValueString())
		version = secret.Version
	} else {
		version, err = client.Secrets.GetVersion(ctx, data.Key.ValueString(), uint64(data.Version.ValueInt64()))
	}
	if err != nil {
		resp.Diagnostics.AddError("Read secret", err.Error())
		return
	}

	value, err := base64.StdEncoding.DecodeString(version.Value)
	if err != nil {
		resp.Diagnostics.AddError("Decode secret value", fmt.Sprintf("Cannot decode the value of secret %q: %s", data.Key.ValueString(), err))
		return
	}

	data.Value = types.StringValue(string(value))
	resp.Diagnostics.Append(resp.Result.Set(ctx, &data)...)
}
