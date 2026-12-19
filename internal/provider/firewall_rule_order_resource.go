package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/elacy/terraform-provider-pfsense/v2/internal/client"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// firewallRuleOrderResource implements pfsense_firewall_rule_order.
//
// pfSense evaluates an interface's rules from the top and the first match wins,
// but a new rule is always appended to the end. This resource keeps the rules
// it lists at the top of one interface, in the listed order. Rules it does not
// list, such as those linked to port forwards, keep their relative order below
// them, and the rules of other interfaces do not move relative to each other.
//
// pfSense keeps every interface's rules in one list, and the API moves a rule by
// its index in that list (the `placement` control parameter). The moves are
// written without applying them and the filter is reloaded once at the end, so
// the firewall never runs a partly reordered ruleset.
type firewallRuleOrderResource struct{ client *client.Client }

var _ resource.Resource = (*firewallRuleOrderResource)(nil)
var _ resource.ResourceWithConfigure = (*firewallRuleOrderResource)(nil)
var _ resource.ResourceWithModifyPlan = (*firewallRuleOrderResource)(nil)
var _ resource.ResourceWithImportState = (*firewallRuleOrderResource)(nil)

const (
	firewallApply = "/api/v2/firewall/apply"

	// floatingInterface selects the floating rules, which pfSense evaluates
	// before any interface's rules.
	floatingInterface = "floating"
)

type firewallRuleOrderModel struct {
	ID        types.String `tfsdk:"id"`
	Interface types.String `tfsdk:"interface"`
	Trackers  types.List   `tfsdk:"trackers"`
}

func NewFirewallRuleOrderResource() resource.Resource {
	return &firewallRuleOrderResource{}
}

func (r *firewallRuleOrderResource) Metadata(_ context.Context, _ resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = "pfsense_firewall_rule_order"
}

func (r *firewallRuleOrderResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = resourceClient(ctx, req, resp)
}

func (r *firewallRuleOrderResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Keeps the listed firewall rules at the top of an interface, in the listed order. " +
			"Rules not listed keep their relative order below them. Destroying this resource leaves the rules where they are. " +
			"Import by interface (or `floating`): the imported order lists the rules at the top of the interface, " +
			"up to the first rule linked to a port forward.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "The interface.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"interface": schema.StringAttribute{
				Required:      true,
				Description:   "The pfSense interface whose rules are ordered, such as `wan` or `opt13`, or `floating` for the floating rules.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"trackers": schema.ListAttribute{
				Required:    true,
				ElementType: types.StringType,
				Description: "The `tracker` IDs of the rules that start the interface, in evaluation order.",
				Validators:  []validator.List{listvalidator.SizeAtLeast(1)},
			},
		},
	}
}

// ModifyPlan rejects a rule listed twice. It is not a validator because
// OpenTofu's mock provider validates with the real provider but gives every
// rule the same tracker, so no mocked configuration could order two rules.
// Mocked plans skip ModifyPlan.
func (r *firewallRuleOrderResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan firewallRuleOrderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	seen := map[string]bool{}
	for i, elem := range plan.Trackers.Elements() {
		tracker, ok := elem.(types.String)
		if !ok || tracker.IsUnknown() || tracker.IsNull() {
			continue
		}
		if seen[tracker.ValueString()] {
			resp.Diagnostics.AddAttributeError(path.Root("trackers").AtListIndex(i), "Rule listed twice",
				fmt.Sprintf("Rule %s is listed more than once; each rule has one place in the order.", tracker.ValueString()))
		}
		seen[tracker.ValueString()] = true
	}
}

func (r *firewallRuleOrderResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan firewallRuleOrderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || r.client == nil {
		return
	}
	r.apply(ctx, &plan, &resp.Diagnostics, &resp.State)
}

func (r *firewallRuleOrderResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan firewallRuleOrderModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || r.client == nil {
		return
	}
	r.apply(ctx, &plan, &resp.Diagnostics, &resp.State)
}

func (r *firewallRuleOrderResource) apply(ctx context.Context, plan *firewallRuleOrderModel, diags *diag.Diagnostics, state *tfsdk.State) {
	var want []string
	diags.Append(plan.Trackers.ElementsAs(ctx, &want, false)...)
	if diags.HasError() {
		return
	}
	if err := r.reorder(ctx, plan.Interface.ValueString(), want); err != nil {
		diags.AddError("failed to order firewall rules", err.Error())
		return
	}
	plan.ID = plan.Interface
	diags.Append(state.Set(ctx, plan)...)
}

// Read reports the rules that start the interface, as many as are managed, so
// a rule moved or added above them outside Terraform shows up as a change.
//
// An imported order has no count yet. It takes the rules that start the
// interface up to the first one linked to a port forward: pfSense manages those
// through the forward, so they are never ordered, and the rules above them are
// the ones a configuration adopting the interface lists.
func (r *firewallRuleOrderResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state firewallRuleOrderModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || r.client == nil {
		return
	}
	rules, err := r.listRules(ctx)
	if err != nil {
		resp.Diagnostics.AddError("failed to read firewall rule order", err.Error())
		return
	}
	on := interfaceRules(rules, state.Interface.ValueString())
	if !state.Trackers.IsNull() {
		on = on[:min(len(on), len(state.Trackers.Elements()))]
	} else if linked := slices.IndexFunc(on, func(rule ruleRef) bool { return rule.Linked }); linked >= 0 {
		on = on[:linked]
	}
	first := make([]string, 0, len(on))
	for _, rule := range on {
		first = append(first, rule.Tracker)
	}
	trackers, d := types.ListValueFrom(ctx, types.StringType, first)
	resp.Diagnostics.Append(d...)
	state.Trackers = trackers
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// ImportState takes the interface, or `floating`, as the ID.
func (r *firewallRuleOrderResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), req.ID)...)
}

// Delete leaves the rules where they are: without the resource, nothing keeps
// them in order, but nothing moves them either.
func (r *firewallRuleOrderResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

// reorder moves the rules of iface until it starts with want, then reloads the
// filter once if anything moved. It re-reads the rule list before each move,
// because every move shifts the indices of the rules after it.
func (r *firewallRuleOrderResource) reorder(ctx context.Context, iface string, want []string) error {
	unlock, err := r.client.LockEndpoint(ctx, firewallRuleSingular)
	if err != nil {
		return err
	}
	defer unlock()

	moved := false
	// Each move settles one more position, so len(want) moves always suffice.
	for range len(want) + 1 {
		rules, err := r.listRules(ctx)
		if err != nil {
			return err
		}
		move, to, ok, err := nextRuleMove(rules, iface, want)
		if err != nil {
			return err
		}
		if !ok {
			if moved {
				return r.client.Apply(ctx, firewallApply, map[string]any{})
			}
			return nil
		}
		raw, err := r.client.Update(ctx, firewallRuleSingular, map[string]any{"id": move.ID, "placement": to})
		if err != nil {
			return fmt.Errorf("moving rule %s: %w", move.Tracker, err)
		}
		obj, err := decodeObject(raw)
		if err != nil {
			return fmt.Errorf("moving rule %s: %w", move.Tracker, err)
		}
		// The move is addressed by index, so a rule added or removed by someone
		// else since the list was read would move the wrong rule. Stop rather
		// than continue from a list that is no longer true.
		if got := objectKey(obj, "tracker"); got != move.Tracker {
			return fmt.Errorf("moved rule %s instead of %s: the rule list changed during the reorder; "+
				"check the order of interface %q and plan again (the filter has not been reloaded)", got, move.Tracker, iface)
		}
		moved = true
	}
	return fmt.Errorf("rules of interface %q are still out of order after %d moves", iface, len(want))
}

// ruleRef is a firewall rule's place in pfSense's rule list, and what decides
// which interface evaluates it.
type ruleRef struct {
	ID         int64
	Tracker    string
	Interfaces []string
	Floating   bool
	// Linked rules belong to a port forward (`associated_rule_id`).
	Linked bool
}

func (r ruleRef) on(iface string) bool {
	if iface == floatingInterface {
		return r.Floating
	}
	return !r.Floating && len(r.Interfaces) == 1 && r.Interfaces[0] == iface
}

func (r *firewallRuleOrderResource) listRules(ctx context.Context) ([]ruleRef, error) {
	items, err := r.client.List(ctx, firewallRulePlural, nil)
	if err != nil {
		return nil, err
	}
	rules := make([]ruleRef, 0, len(items))
	for _, item := range items {
		var obj map[string]any
		if err := json.Unmarshal(item, &obj); err != nil {
			return nil, fmt.Errorf("decoding firewall rule: %w", err)
		}
		id := getInt(obj, "id")
		if id == nil {
			return nil, fmt.Errorf("firewall rule %s has no id", objectKey(obj, "tracker"))
		}
		floating := getBool(obj, "floating")
		rules = append(rules, ruleRef{
			ID:         *id,
			Tracker:    objectKey(obj, "tracker"),
			Interfaces: getStringSlice(obj, "interface"),
			Floating:   floating != nil && *floating,
			Linked:     objectKey(obj, "associated_rule_id") != "",
		})
	}
	return rules, nil
}

// interfaceRules returns the rules iface evaluates, in evaluation order: the
// order of pfSense's rule list.
func interfaceRules(rules []ruleRef, iface string) []ruleRef {
	var on []ruleRef
	for _, rule := range rules {
		if rule.on(iface) {
			on = append(on, rule)
		}
	}
	return on
}

// nextRuleMove returns the next move that brings iface closer to starting with
// want: the rule to move, and the index in pfSense's rule list to move it to,
// which puts it directly above the rule now in its place. ok is false once the
// interface starts with want.
func nextRuleMove(rules []ruleRef, iface string, want []string) (move ruleRef, to int64, ok bool, err error) {
	on := interfaceRules(rules, iface)
	for k, tracker := range want {
		if k < len(on) && on[k].Tracker == tracker {
			continue
		}
		for _, rule := range on[min(k, len(on)):] {
			if rule.Tracker == tracker {
				return rule, on[k].ID, true, nil
			}
		}
		return ruleRef{}, 0, false, fmt.Errorf("rule %s is not a rule of interface %q", tracker, iface)
	}
	return ruleRef{}, 0, false, nil
}
