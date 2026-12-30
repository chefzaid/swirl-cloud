package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/swirl-cloud/terraform-provider-swirlcloud/internal/client"
)

var _ provider.Provider = &SwirlCloudProvider{}

// SwirlCloudProvider implements the OpenTofu/Terraform Plugin Framework provider.
type SwirlCloudProvider struct {
	version string
}

type providerModel struct {
	Endpoint types.String `tfsdk:"endpoint"`
	Token    types.String `tfsdk:"token"`
	Org      types.String `tfsdk:"org"`
	Project  types.String `tfsdk:"project"`
}

// New returns a provider factory function.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &SwirlCloudProvider{version: version}
	}
}

func (p *SwirlCloudProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "swirlcloud"
	resp.Version = p.version
}

func (p *SwirlCloudProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Declarative OpenTofu/Terraform provider for Swirl Cloud sovereign bare-metal IaaS/PaaS (/v1 API).",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Swirl Cloud control-plane base URL (or SWIRL_CLOUD_ENDPOINT).",
			},
			"token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Swirl Cloud API bearer token (or SWIRL_CLOUD_TOKEN).",
			},
			"org": schema.StringAttribute{
				Optional:    true,
				Description: "Default organization slug (or SWIRL_CLOUD_ORG).",
			},
			"project": schema.StringAttribute{
				Optional:    true,
				Description: "Default project slug (or SWIRL_CLOUD_PROJECT).",
			},
		},
	}
}

func firstNonEmpty(val types.String, envKey, fallback string) string {
	if !val.IsNull() && !val.IsUnknown() && val.ValueString() != "" {
		return val.ValueString()
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return fallback
}

func (p *SwirlCloudProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}

	endpoint := firstNonEmpty(cfg.Endpoint, "SWIRL_CLOUD_ENDPOINT", "")
	token := firstNonEmpty(cfg.Token, "SWIRL_CLOUD_TOKEN", "")
	org := firstNonEmpty(cfg.Org, "SWIRL_CLOUD_ORG", "swirl")
	project := firstNonEmpty(cfg.Project, "SWIRL_CLOUD_PROJECT", "core")

	if endpoint == "" {
		resp.Diagnostics.AddError("Missing Swirl Cloud Endpoint", "Set 'endpoint' in provider block or SWIRL_CLOUD_ENDPOINT.")
		return
	}
	if token == "" {
		resp.Diagnostics.AddError("Missing Swirl Cloud Token", "Set 'token' in provider block or SWIRL_CLOUD_TOKEN.")
		return
	}

	c := client.New(endpoint, token, org, project)
	resp.DataSourceData = c
	resp.ResourceData = c
}

func (p *SwirlCloudProvider) Resources(_ context.Context) []func() resource.Resource {
	kinds := []string{
		"vm",
		"volume",
		"postgres",
		"valkey",
		"bucket",
		"network",
		"firewall",
		"loadbalancer",
		"kubernetes",
		"runner",
		"public_ip",
		"clickhouse",
		"mariadb",
		"kafka",
		"rabbitmq",
		"nats",
		"opensearch",
		"qdrant",
		"ferretdb",
	}
	out := make([]func() resource.Resource, 0, len(kinds))
	for _, k := range kinds {
		kind := k
		out = append(out, func() resource.Resource {
			return &genericResource{kind: kind}
		})
	}
	return out
}

func (p *SwirlCloudProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		NewCapabilitiesDataSource,
	}
}
