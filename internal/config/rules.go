package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// NormalizeRule classifies input as a network (isNet: IPv4 CIDR, IP, or an
// autonomous system "AS49675" that stands for all its networks) or a domain,
// and returns its canonical form. Domains must be ASCII (punycode for
// internationalized names) and pass ValidDomain.
func NormalizeRule(s string) (isNet bool, val string, err error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return false, "", fmt.Errorf("empty rule")
	}
	if n, ok := strings.CutPrefix(s, "as"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
		if n = strings.TrimLeft(n, "0"); n == "" {
			return false, "", fmt.Errorf("AS0 is not a real autonomous system")
		}
		if as := "AS" + n; ValidAS(as) {
			return true, as, nil
		}
		return false, "", fmt.Errorf("%q is not a valid AS number", clip(s))
	}
	if p, e := netip.ParsePrefix(s); e == nil {
		if !p.Addr().Is4() {
			return false, "", fmt.Errorf("%s: only IPv4 is supported", clip(s))
		}
		return true, p.Masked().String(), nil
	}
	if a, e := netip.ParseAddr(s); e == nil {
		if !a.Is4() {
			return false, "", fmt.Errorf("%s: only IPv4 is supported", clip(s))
		}
		return true, a.String() + "/32", nil
	}
	mask := strings.HasPrefix(s, "*.")
	s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
	s = foldRF(s)
	if last := s[strings.LastIndex(s, ".")+1:]; s == "localhost" || s == "as" || !ValidZone(s) || strings.Trim(last, "0123456789") == "" || (!strings.Contains(s, ".") && !tldLabel(s)) {
		return false, "", fmt.Errorf("%q is neither a CIDR/IP nor a domain (ASCII letters, digits, '-', '_' and '.'; for non-ASCII names use punycode, e.g. xn--e1afmkfd.xn--p1ai)", clip(s))
	}
	if mask {
		return false, "*." + s, nil
	}
	return false, s, nil
}

// tldLabel reports whether s can be a top-level zone: letters or punycode,
// no leading or trailing hyphen.
func tldLabel(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") || strings.Contains(s, "_") {
		return false
	}
	for _, r := range s {
		if r >= 'a' && r <= 'z' {
			return true
		}
	}
	return false
}

// foldRF turns the .рф label into punycode so *.рф can be typed as a rule.
// Other internationalized names still have to be given as punycode.
func foldRF(s string) string {
	parts := strings.Split(s, ".")
	for i, p := range parts {
		if p == "рф" {
			parts[i] = "xn--p1ai"
		}
	}
	return strings.Join(parts, ".")
}

// IsMask reports whether a domain rule is a suffix mask ("*.example.com").
func IsMask(rule string) bool { return strings.HasPrefix(rule, "*.") }

// ZoneOf returns the DNS zone of a domain rule: the mask without "*.".
func ZoneOf(rule string) string { return strings.TrimPrefix(rule, "*.") }

// HostLookup reports whether a domain rule names a host that can be resolved
// to addresses. A mask or a TLD such as "ru" is a DNS suffix only.
func HostLookup(domain string) bool {
	return !IsMask(domain) && strings.Contains(domain, ".")
}

// IsAS reports whether a network rule is an autonomous system ("AS49675").
func IsAS(rule string) bool { return strings.HasPrefix(rule, "AS") }

// AddUnique appends v unless it is already present.
func AddUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// RemoveVal returns list without v and whether v was present.
func RemoveVal(list []string, v string) ([]string, bool) {
	var out []string
	found := false
	for _, x := range list {
		if x == v {
			found = true
			continue
		}
		out = append(out, x)
	}
	return out, found
}
