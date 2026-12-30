package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/swirl-cloud/terraform-provider-swirlcloud/internal/client"
)

var (
	_ resource.Resource                = &genericResource{}
	_ resource.ResourceWithConfigure   = &genericResource{}
	_ resource.ResourceWithImportState = &genericResource{}
)

type genericResource struct {
	kind   string
	client *client.Client
}

type genericResourceModel struct {
	ID           types.String  `tfsdk:"id"`
	Org          types.String  `tfsdk:"org"`
	Project      types.String  `tfsdk:"project"`
	Name         types.String  `tfsdk:"name"`
	Size         types.String  `tfsdk:"size"`
	Region       types.String  `tfsdk:"region"`
	SpecJSON     types.String  `tfsdk:"spec_json"`
	ReadReplicas types.Int64   `tfsdk:"read_replicas"`
	Tags         types.Map     `tfsdk:"tags"`
	ActualState  types.String  `tfsdk:"actual_state"`
	MonthlyEur   types.Float64 `tfsdk:"monthly_eur"`
	EndpointsJSON types.String `tfsdk:"endpoints_json"`
}

func (r *genericResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_" + r.kind
}

func (r *genericResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: fmt.Sprintf("Manages a Swirl Cloud %s resource via the /v1 control-plane API.", r.kind),
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"org": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()},
			},
			"project": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Required:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"size": schema.StringAttribute{
				Optional: true,
				Computed: true,
			},
			"region": schema.StringAttribute{
				Optional:      true,
				Computed:      true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace(), stringplanmodifier.UseStateForUnknown()},
			},
			"spec_json": schema.StringAttribute{
				Optional:    true,
				Description: "Optional JSON object of resource-specific spec fields (e.g. image, extensions, ingress).",
			},
			"read_replicas": schema.Int64Attribute{
				Optional:    true,
				Description: "Optional in-cluster read replicas (0..5, applicable to swirlcloud_postgres).",
			},
			"tags": schema.MapAttribute{
				Optional:    true,
				ElementType: types.StringType,
			},
			"actual_state": schema.StringAttribute{
				Computed: true,
			},
			"monthly_eur": schema.Float64Attribute{
				Computed: true,
			},
			"endpoints_json": schema.StringAttribute{
				Computed: true,
			},
		},
	}
}

func (r *genericResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.Client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected Provider Data", "Expected *client.Client")
		return
	}
	r.client = c
}

func (r *genericResource) scope(m genericResourceModel) (string, string) {
	org := r.client.Org
	if !m.Org.IsNull() && !m.Org.IsUnknown() && m.Org.ValueString() != "" {
		org = m.Org.ValueString()
	}
	proj := r.client.Project
	if !m.Project.IsNull() && !m.Project.IsUnknown() && m.Project.ValueString() != "" {
		proj = m.Project.ValueString()
	}
	return org, proj
}

func (r *genericResource) applyToState(res *client.Resource, m *genericResourceModel) {
	m.ID = types.StringValue(res.ID)
	m.Org = types.StringValue(res.OrgID)
	m.Project = types.StringValue(res.ProjectID)
	m.Name = types.StringValue(res.Name)
	m.Size = types.StringValue(res.Size)
	m.Region = types.StringValue(res.Region)
	m.ActualState = types.StringValue(res.ActualState)
	m.MonthlyEur = types.Float64Value(res.MonthlyEur)
	epBytes, _ := json.Marshal(res.Endpoints)
	m.EndpointsJSON = types.StringValue(string(epBytes))
}

func (r *genericResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan genericResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, proj := r.scope(plan)
	size := "standard"
	if !plan.Size.IsNull() && !plan.Size.IsUnknown() && plan.Size.ValueString() != "" {
		size = plan.Size.ValueString()
	}
	region := "eu-west-1"
	if !plan.Region.IsNull() && !plan.Region.IsUnknown() && plan.Region.ValueString() != "" {
		region = plan.Region.ValueString()
	}
	spec := map[string]any{}
	if !plan.SpecJSON.IsNull() && !plan.SpecJSON.IsUnknown() && strings.TrimSpace(plan.SpecJSON.ValueString()) != "" {
		if err := json.Unmarshal([]byte(plan.SpecJSON.ValueString()), &spec); err != nil {
			resp.Diagnostics.AddError("Invalid spec_json", err.Error())
			return
		}
	}
	if r.kind == "postgres" && !plan.ReadReplicas.IsNull() && !plan.ReadReplicas.IsUnknown() {
		spec["readReplicas"] = plan.ReadReplicas.ValueInt64()
	}
	tags := map[string]string{}
	if !plan.Tags.IsNull() && !plan.Tags.IsUnknown() {
		resp.Diagnostics.Append(plan.Tags.ElementsAs(ctx, &tags, false)...)
		if resp.Diagnostics.HasError() {
			return
		}
	}
	payload := map[string]any{
		"kind":   r.kind,
		"name":   plan.Name.ValueString(),
		"size":   size,
		"region": region,
		"spec":   spec,
		"tags":   tags,
	}
	created, err := r.client.CreateResource(ctx, org, proj, payload)
	if err != nil {
		resp.Diagnostics.AddError("Create Resource Failed", err.Error())
		return
	}
	r.applyToState(created, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *genericResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state genericResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, proj := r.scope(state)
	res, err := r.client.GetResource(ctx, org, proj, state.ID.ValueString())
	if err != nil {
		if apiErr, ok := err.(*client.APIError); ok && apiErr.StatusCode == 404 {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read Resource Failed", err.Error())
		return
	}
	if res.DeletedAt != nil && *res.DeletedAt != "" {
		resp.State.RemoveResource(ctx)
		return
	}
	r.applyToState(res, &state)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *genericResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state genericResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, proj := r.scope(state)
	id := state.ID.ValueString()
	var updated *client.Resource
	var err error
	if !plan.Size.IsNull() && !plan.Size.IsUnknown() && plan.Size.ValueString() != state.Size.ValueString() {
		updated, err = r.client.ResizeResource(ctx, org, proj, id, plan.Size.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Resize Resource Failed", err.Error())
			return
		}
	}
	if r.kind == "postgres" && !plan.ReadReplicas.IsNull() && !plan.ReadReplicas.IsUnknown() &&
		plan.ReadReplicas.ValueInt64() != state.ReadReplicas.ValueInt64() {
		updated, err = r.client.ScalePostgresReplicas(ctx, org, proj, id, plan.ReadReplicas.ValueInt64())
		if err != nil {
			resp.Diagnostics.AddError("Scale PostgreSQL Replicas Failed", err.Error())
			return
		}
	}
	if updated == nil {
		updated, err = r.client.GetResource(ctx, org, proj, id)
		if err != nil {
			resp.Diagnostics.AddError("Refresh Resource Failed", err.Error())
			return
		}
	}
	r.applyToState(updated, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *genericResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state genericResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	org, proj := r.scope(state)
	if err := r.client.DeleteResource(ctx, org, proj, state.ID.ValueString()); err != nil {
		resp.Diagnostics.AddError("Delete Resource Failed", err.Error())
	}
}

func (r *genericResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// Accept either "<id>" (uses provider default org/project) or "<org>/<project>/<id>".
	parts := strings.Split(req.ID, "/")
	if len(parts) == 3 {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("org"), parts[0])...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("project"), parts[1])...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), parts[2])...)
		return
	}
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}
