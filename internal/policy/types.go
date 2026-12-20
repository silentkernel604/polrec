// Package policy turns an observed traffic graph into CiliumNetworkPolicy
// objects that allow exactly that traffic.
package policy

// CNP is a CiliumNetworkPolicy (cilium.io/v2), reduced to the fields the
// recommender writes. Field order is the order written to YAML.
type CNP struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       Spec     `yaml:"spec"`
}

// Metadata is the object metadata.
type Metadata struct {
	Name      string            `yaml:"name"`
	Namespace string            `yaml:"namespace"`
	Labels    map[string]string `yaml:"labels,omitempty"`
}

// Spec is one policy rule set for the selected endpoints.
type Spec struct {
	Description      string        `yaml:"description,omitempty"`
	EndpointSelector Selector      `yaml:"endpointSelector"`
	Ingress          []IngressRule `yaml:"ingress,omitempty"`
	Egress           []EgressRule  `yaml:"egress,omitempty"`
}

// Selector selects endpoints by label.
type Selector struct {
	MatchLabels map[string]string `yaml:"matchLabels"`
}

// IngressRule allows traffic from peers to the selected endpoints.
type IngressRule struct {
	FromEndpoints []Selector `yaml:"fromEndpoints,omitempty"`
	FromEntities  []string   `yaml:"fromEntities,omitempty"`
	ToPorts       []PortRule `yaml:"toPorts,omitempty"`
}

// EgressRule allows traffic from the selected endpoints to peers.
type EgressRule struct {
	ToEndpoints []Selector `yaml:"toEndpoints,omitempty"`
	ToEntities  []string   `yaml:"toEntities,omitempty"`
	ToFQDNs     []FQDN     `yaml:"toFQDNs,omitempty"`
	ToCIDR      []string   `yaml:"toCIDR,omitempty"`
	ToPorts     []PortRule `yaml:"toPorts,omitempty"`
}

// FQDN matches a DNS name.
type FQDN struct {
	MatchName string `yaml:"matchName"`
}

// PortRule lists ports and optional L7 rules for them.
type PortRule struct {
	Ports []PortProtocol `yaml:"ports"`
	Rules *L7Rules       `yaml:"rules,omitempty"`
}

// PortProtocol is one port.
type PortProtocol struct {
	Port     string `yaml:"port"`
	Protocol string `yaml:"protocol"`
}

// L7Rules holds application-level rules.
type L7Rules struct {
	HTTP []HTTPRule `yaml:"http,omitempty"`
	DNS  []DNSRule  `yaml:"dns,omitempty"`
}

// HTTPRule allows requests whose method and path match. Both are regular
// expressions that must match the whole value; the path includes the query.
type HTTPRule struct {
	Method string `yaml:"method,omitempty"`
	Path   string `yaml:"path,omitempty"`
}

// DNSRule allows DNS lookups through Cilium's DNS proxy.
type DNSRule struct {
	MatchPattern string `yaml:"matchPattern"`
}
