package policy

import (
	"regexp"
	"sort"
	"strings"

	"github.com/silentkernel604/polrec/internal/graph"
)

var (
	uuidSegment    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSegment     = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	idSegment      = regexp.MustCompile(`^[A-Za-z0-9_-]{6,}$`)
	versionSegment = regexp.MustCompile(`^v[0-9]+([a-z]+[0-9]+)?$`)
	hasDigit       = regexp.MustCompile(`[0-9]`)
	hasLetter      = regexp.MustCompile(`[A-Za-z]`)
)

// AnySegment replaces path segments that look like IDs.
const AnySegment = "[^/]+"

// querySuffix lets a path rule match requests with a query string: Cilium
// matches the rule against the whole request target.
const querySuffix = `(\?.*)?`

// idLike reports whether a path segment is a value, such as a number, UUID
// or product code, rather than a fixed part of the API.
func idLike(seg string) bool {
	switch {
	case seg == "" || versionSegment.MatchString(seg):
		return false
	case strings.Trim(seg, "0123456789") == "":
		return true
	case uuidSegment.MatchString(seg):
		return true
	case hexSegment.MatchString(seg) && hasDigit.MatchString(seg):
		return true
	}
	return idSegment.MatchString(seg) && hasDigit.MatchString(seg) && hasLetter.MatchString(seg)
}

// PathPattern turns an observed path into a regular expression that matches
// it and the same path with other IDs.
func PathPattern(path string) string {
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if idLike(seg) {
			segs[i] = AnySegment
		} else {
			segs[i] = regexp.QuoteMeta(seg)
		}
	}
	return strings.Join(segs, "/")
}

// httpRules turns observed requests into rules. When there are more than
// max distinct method and path patterns, it allows the methods on any path
// and reports false.
func httpRules(reqs map[string]graph.HTTPRequest, max int) ([]HTTPRule, bool) {
	query := map[HTTPRule]bool{}
	for _, r := range reqs {
		rule := HTTPRule{Method: r.Method, Path: PathPattern(r.Path)}
		query[rule] = query[rule] || r.Query
	}
	var rules []HTTPRule
	all := max <= 0 || len(query) <= max
	if all {
		for rule, q := range query {
			if q {
				rule.Path += querySuffix
			}
			rules = append(rules, rule)
		}
	} else {
		methods := map[string]bool{}
		for rule := range query {
			methods[rule.Method] = true
		}
		for m := range methods {
			rules = append(rules, HTTPRule{Method: m})
		}
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Path != rules[j].Path {
			return rules[i].Path < rules[j].Path
		}
		return rules[i].Method < rules[j].Method
	})
	return rules, all
}
