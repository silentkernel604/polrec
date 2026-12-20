package policy

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/silentkernel604/polrec/internal/graph"
)

func TestPathPattern(t *testing.T) {
	cases := map[string]string{
		"/":                                "/",
		"/product/OLJCESPC7Z":              "/product/[^/]+",
		"/users/42/orders/7":               "/users/[^/]+/orders/[^/]+",
		"/api/v1/items":                    "/api/v1/items",
		"/apis/apps/v1beta1":               "/apis/apps/v1beta1",
		"/hipstershop.CartService/GetCart": `/hipstershop\.CartService/GetCart`,
		"/o/3f2a9c1e-8b7d-4e6f-9a0b-1c2d3e4f5a6b": "/o/[^/]+",
		"/blob/deadbeef42":                        "/blob/[^/]+",
		"/static/logo.png":                        `/static/logo\.png`,
		"/healthz":                                "/healthz",
	}
	for in, want := range cases {
		got := PathPattern(in)
		if got != want {
			t.Errorf("PathPattern(%q) = %q, want %q", in, got, want)
		}
		// Cilium (Envoy) requires the whole path to match.
		if !regexp.MustCompile("^(?:" + got + ")$").MatchString(in) {
			t.Errorf("pattern %q does not match its own path %q", got, in)
		}
	}
}

func TestHTTPRulesQueryAndLimit(t *testing.T) {
	reqs := map[string]graph.HTTPRequest{
		"GET /cart":  {Method: "GET", Path: "/cart", Query: true},
		"POST /cart": {Method: "POST", Path: "/cart"},
	}
	rules, all := httpRules(reqs, 20)
	if !all || len(rules) != 2 || rules[0].Path != "/cart" || rules[0].Method != "POST" || rules[1].Path != `/cart(\?.*)?` {
		t.Errorf("rules = %+v", rules)
	}
	if !regexp.MustCompile("^(?:" + rules[1].Path + ")$").MatchString("/cart?currency=EUR") {
		t.Error("query rule does not match a request with a query string")
	}

	many := map[string]graph.HTTPRequest{}
	for i := 0; i < 5; i++ {
		p := fmt.Sprintf("/page%c", 'a'+i)
		many["GET "+p] = graph.HTTPRequest{Method: "GET", Path: p}
	}
	many["PUT /x"] = graph.HTTPRequest{Method: "PUT", Path: "/x"}
	rules, all = httpRules(many, 3)
	if all || len(rules) != 2 || rules[0] != (HTTPRule{Method: "GET"}) || rules[1] != (HTTPRule{Method: "PUT"}) {
		t.Errorf("over the limit: all=%v rules=%+v, want methods only", all, rules)
	}
}
