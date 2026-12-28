package publicdomain

import (
	"net/netip"
	"regexp"
	"strings"
)

var pattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)

func Valid(d string) bool {
	if len(d) > 253 || !pattern.MatchString(d) || !strings.Contains(d, ".") || strings.Contains(d, "..") {
		return false
	}
	if _, e := netip.ParseAddr(d); e == nil {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return !strings.HasSuffix(d, ".local") && !strings.HasSuffix(d, ".localhost") && !strings.HasSuffix(d, ".internal")
}
