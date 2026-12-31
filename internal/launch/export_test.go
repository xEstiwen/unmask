package launch

import (
	"strings"

	"github.com/xEstiwen/unmask/internal/ps"
)

// Unwrap is Open for a test that wants one text: the scripts, a line each.
// inner is never longer than s.
func Unwrap(s string) (inner, kind string, ok bool) {
	r, ok := Open(s, ps.DefaultBudget())
	return strings.Join(r.Scripts, "\n"), r.Kind, ok
}
