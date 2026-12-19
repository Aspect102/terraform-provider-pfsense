package provider

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

func TestNextRuleMove(t *testing.T) {
	// pfSense's rule list: the rules of several interfaces, interleaved.
	rules := []ruleRef{
		{ID: 0, Tracker: "f1", Interfaces: []string{"wan", "lan"}, Floating: true},
		{ID: 1, Tracker: "a", Interfaces: []string{"opt13"}},
		{ID: 2, Tracker: "w", Interfaces: []string{"wan"}},
		{ID: 3, Tracker: "b", Interfaces: []string{"opt13"}},
		{ID: 4, Tracker: "c", Interfaces: []string{"opt13"}},
		{ID: 5, Tracker: "f2", Interfaces: []string{"opt13"}, Floating: true},
	}
	cases := []struct {
		name    string
		iface   string
		want    []string
		move    string
		to      int64
		ok      bool
		wantErr string
	}{
		{name: "already in order", iface: "opt13", want: []string{"a", "b"}},
		{name: "a prefix is enough", iface: "opt13", want: []string{"a"}},
		{name: "moves above the rule in its place", iface: "opt13", want: []string{"c", "a", "b"}, move: "c", to: 1, ok: true},
		{name: "settles positions in turn", iface: "opt13", want: []string{"a", "c"}, move: "c", to: 3, ok: true},
		{name: "floating rules are their own list", iface: "floating", want: []string{"f2", "f1"}, move: "f2", to: 0, ok: true},
		{name: "a floating rule is not an interface rule", iface: "opt13", want: []string{"f2"}, wantErr: `rule f2 is not a rule of interface "opt13"`},
		{name: "a rule of another interface", iface: "opt13", want: []string{"a", "w"}, wantErr: `rule w is not a rule of interface "opt13"`},
		{name: "more rules than the interface has", iface: "wan", want: []string{"w", "x"}, wantErr: `rule x is not a rule of interface "wan"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			move, to, ok, err := nextRuleMove(rules, tc.iface, tc.want)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ok != tc.ok || move.Tracker != tc.move || to != tc.to {
				t.Errorf("got move %q to %d (ok %v), want %q to %d (ok %v)", move.Tracker, to, ok, tc.move, tc.to, tc.ok)
			}
		})
	}
}

// ruleOrderHCL renders rules a, b and c on opt13, and orders them as given.
func ruleOrderHCL(url, iface string, order ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `
provider "pfsense" {
  url     = %q
  api_key = "test-key"
}
`, url)
	for _, name := range []string{"a", "b", "c"} {
		fmt.Fprintf(&b, `
resource "pfsense_firewall_rule" %[1]q {
  interface   = ["opt13"]
  type        = "pass"
  descr       = %[1]q
  ipprotocol  = "inet"
  protocol    = "tcp"
  source      = "any"
  destination = "any"
}
`, name)
	}
	trackers := make([]string, len(order))
	for i, name := range order {
		trackers[i] = "pfsense_firewall_rule." + name + ".tracker"
	}
	fmt.Fprintf(&b, `
resource "pfsense_firewall_rule_order" "this" {
  interface = %q
  trackers  = [%s]
}
`, iface, strings.Join(trackers, ", "))
	return b.String()
}

// order returns the descriptions of the rules iface evaluates, in order.
func (m *firewallRuleMock) order(iface string) []string {
	var out []string
	for _, rule := range m.items {
		if slices.Equal(getStringSlice(rule, "interface"), []string{iface}) {
			out = append(out, objectKey(rule, "descr"))
		}
	}
	return out
}

func (m *firewallRuleMock) checkOrder(iface string, want []string, applies int) resource.TestCheckFunc {
	return func(*terraform.State) error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if got := m.order(iface); !slices.Equal(got, want) {
			return fmt.Errorf("%s order = %v, want %v", iface, got, want)
		}
		if m.appliedPatches != 0 || m.applies != applies {
			return fmt.Errorf("want moves applied in %d reload(s) and none per move, got %d reload(s) and %d applied move(s)",
				applies, m.applies, m.appliedPatches)
		}
		return nil
	}
}

// TestFirewallRuleOrderLifecycle orders new rules above one that already
// exists, reorders them, and restores the order after a rule is moved outside
// Terraform. A rule on another interface never moves relative to its own.
func TestFirewallRuleOrderLifecycle(t *testing.T) {
	mock := &firewallRuleMock{items: []map[string]any{
		{"interface": []any{"opt13"}, "descr": "existing", "tracker": float64(1)},
		{"interface": []any{"lan"}, "descr": "lan-1", "tracker": float64(2)},
		{"interface": []any{"lan"}, "descr": "lan-2", "tracker": float64(3)},
	}}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	const addr = "pfsense_firewall_rule_order.this"
	lanUnmoved := func(*terraform.State) error {
		if got := mock.order("lan"); !slices.Equal(got, []string{"lan-1", "lan-2"}) {
			return fmt.Errorf("lan order = %v, want it unchanged", got)
		}
		return nil
	}

	resource.Test(t, resource.TestCase{
		IsUnitTest:               true,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: ruleOrderHCL(srv.URL, "opt13", "c", "a", "b"),
				Check: resource.ComposeAggregateTestCheckFunc(
					mock.checkOrder("opt13", []string{"c", "a", "b", "existing"}, 1),
					lanUnmoved,
					resource.TestCheckResourceAttr(addr, "id", "opt13"),
				),
			},
			{
				Config: ruleOrderHCL(srv.URL, "opt13", "a", "b", "c"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, plancheck.ResourceActionUpdate)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					mock.checkOrder("opt13", []string{"a", "b", "c", "existing"}, 2),
					lanUnmoved,
				),
			},
			{
				// Someone moves the existing rule to the top in the pfSense UI.
				PreConfig: func() {
					mock.mu.Lock()
					defer mock.mu.Unlock()
					existing := mock.items[slices.IndexFunc(mock.items, func(r map[string]any) bool { return r["descr"] == "existing" })]
					mock.items = slices.DeleteFunc(mock.items, func(r map[string]any) bool { return r["descr"] == "existing" })
					mock.items = slices.Insert(mock.items, 0, existing)
				},
				Config: ruleOrderHCL(srv.URL, "opt13", "a", "b", "c"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, plancheck.ResourceActionUpdate)},
				},
				Check: mock.checkOrder("opt13", []string{"a", "b", "c", "existing"}, 3),
			},
		},
	})
}

// TestFirewallRuleOrderWrongInterface rejects a rule that the interface does
// not evaluate, without moving anything.
func TestFirewallRuleOrderWrongInterface(t *testing.T) {
	mock := &firewallRuleMock{}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	resource.Test(t, resource.TestCase{
		IsUnitTest:               true,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config:      ruleOrderHCL(srv.URL, "lan", "a"),
				ExpectError: regexp.MustCompile(`is not a rule of interface "lan"`),
			},
		},
	})
}

// TestFirewallRuleOrderDuplicate rejects a rule listed twice when planning.
func TestFirewallRuleOrderDuplicate(t *testing.T) {
	mock := &firewallRuleMock{}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	resource.Test(t, resource.TestCase{
		IsUnitTest:               true,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{Config: ruleOrderHCL(srv.URL, "opt13", "a", "b", "c")},
			{
				Config:      ruleOrderHCL(srv.URL, "opt13", "a", "b", "a"),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`Rule [0-9]+ is listed more than once`),
			},
		},
	})
}

// importedOrderHCL orders opt13 by literal trackers, importing the order first
// if asked to.
func importedOrderHCL(url string, imports bool, trackers ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `
provider "pfsense" {
  url     = %q
  api_key = "test-key"
}

resource "pfsense_firewall_rule_order" "this" {
  interface = "opt13"
  trackers  = ["%s"]
}
`, url, strings.Join(trackers, `", "`))
	if imports {
		b.WriteString(`
import {
  to = pfsense_firewall_rule_order.this
  id = "opt13"
}
`)
	}
	return b.String()
}

// TestFirewallRuleOrderImport adopts the order of an interface whose rules are
// split by a rule linked to a port forward. Importing the rules above it plans
// no change; listing the rule below it moves that rule up.
func TestFirewallRuleOrderImport(t *testing.T) {
	mock := &firewallRuleMock{items: []map[string]any{
		{"interface": []any{"opt13"}, "descr": "a", "tracker": float64(1)},
		{"interface": []any{"lan"}, "descr": "lan-1", "tracker": float64(2)},
		{"interface": []any{"opt13"}, "descr": "b", "tracker": float64(3)},
		{"interface": []any{"opt13"}, "descr": "forward", "tracker": float64(4), "associated_rule_id": "nat_5f0c"},
		{"interface": []any{"opt13"}, "descr": "c", "tracker": float64(5)},
	}}
	srv := httptest.NewServer(mock.handler())
	defer srv.Close()

	const addr = "pfsense_firewall_rule_order.this"
	resource.Test(t, resource.TestCase{
		IsUnitTest:               true,
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: importedOrderHCL(srv.URL, true, "1", "3"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, plancheck.ResourceActionNoop)},
				},
				Check: resource.ComposeAggregateTestCheckFunc(
					mock.checkOrder("opt13", []string{"a", "b", "forward", "c"}, 0),
					resource.TestCheckResourceAttr(addr, "id", "opt13"),
				),
			},
			{
				Config: importedOrderHCL(srv.URL, false, "1", "3", "5"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{plancheck.ExpectResourceAction(addr, plancheck.ResourceActionUpdate)},
				},
				Check: mock.checkOrder("opt13", []string{"a", "b", "c", "forward"}, 1),
			},
		},
	})
}
