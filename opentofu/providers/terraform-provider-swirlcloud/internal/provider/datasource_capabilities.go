package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/swirl-cloud/terraform-provider-swirlcloud/internal/client"
)

var (
	_ datasource.DataSource              = &capabilitiesDataSource{}
	_ datasource.DataSourceWithConfigure = &capabilitiesDataSource{}
)

type capabilitiesDataSource struct {
	client *client.Client
}

type capabilitiesModel struct {
	Driver    types.String `tfsdk:"driver"`
	KindsJSON types.String `tfsdk:"kinds_json"`
}

func NewCapabilitiesDataSource() datasource.DataSource {
	return &capabilitiesDataSource{}
}

func (d *capabilitiesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_capabilities"
}

func (d *capabilitiesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Reads live driver mode (memory/kubectl) and available IaaS resource kinds from /v1/driver/capabilities.",
		Attributes: map[string]schema.Attribute{
			"driver": schema.StringAttribute{Computed: true},
			"kinds_json": schema.StringAttribute{Computed: true},
		},
	}
}

func (d *capabilitiesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Provider Data", "Expected *client.Client")
		return
	}
	d.client = c
}

func (d *capabilitiesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	caps, err := d.client.GetCapabilities(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Read Capabilities Failed", err.Error())
		return
	}
	driver, _ := caps["driver"].(string)
	kindsBytes, _ := json.Marshal(caps["kinds"])
	state := capabilitiesModel{
		Driver:    types.StringValue(driver),
		KindsJSON: types.StringValue(string(kindsBytes)),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}
