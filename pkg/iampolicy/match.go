package iampolicy

import (
	"log/slog"
	"strings"
)

// MatchWildcard reports whether value matches pattern, where "*" matches zero or
// more characters at any position (infix) and "?" matches exactly one character,
// as the AWS IAM Action and Resource grammar requires (e.g.
// arn:aws:iam::*:role/app-*). Matching is case-sensitive; callers that need
// case-insensitivity lower-case both inputs first.
//
// Metacharacters are matched over bytes, not runes: IAM ARNs and action names
// are ASCII, and IAM has no escape syntax, so a "\" here is an ordinary literal.
func MatchWildcard(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == value
	}
	return matchGlob(pattern, value, false)
}

// matchGlob is the shared scan behind MatchWildcard. When escapes is true a
// "\x" element matches a literal x, which is how an expanded policy variable
// keeps a "*" in a principal attribute from acting as a wildcard.
func matchGlob(pattern, value string, escapes bool) bool {
	matched, _ := scanGlob(pattern, value, escapes, -1)
	return matched
}

// scanGlob runs matchGlob's scan and stops after budget steps, reporting
// finished false. A negative budget is unlimited. Each step is O(1), so the
// budget bounds the cost that a long request value can cause.
func scanGlob(pattern, value string, escapes bool, budget int) (matched, finished bool) {
	// Greedy scan with a single backtrack point at the most recent "*", which
	// keeps patterns like a*a*a*b linear rather than exponential.
	var p, v int
	star, starV := -1, 0
	for v < len(value) {
		if budget == 0 {
			return false, false
		}
		budget--
		b, meta, width := token(pattern, p, escapes)
		switch {
		case meta && b == '*':
			star, starV = p, v
			p += width
		case width > 0 && (meta || b == value[v]):
			p += width
			v++
		case star >= 0:
			starV++
			p, v = star+1, starV
		default:
			return false, true
		}
	}

	for {
		b, meta, width := token(pattern, p, escapes)
		if !meta || b != '*' {
			break
		}
		p += width
	}
	return p == len(pattern), true
}

// token decodes the pattern element at p: its byte, whether it is a
// metacharacter, and its width. Width zero means the pattern is exhausted, and a
// trailing "\" is an ordinary literal.
func token(pattern string, p int, escapes bool) (b byte, meta bool, width int) {
	if p >= len(pattern) {
		return 0, false, 0
	}
	if escapes && pattern[p] == '\\' && p+1 < len(pattern) {
		return pattern[p+1], false, 2
	}
	c := pattern[p]
	return c, c == '*' || c == '?', 1
}

// matchesAny reports whether any pattern matches value. When caseInsensitive is
// true both sides are lower-cased before wildcard matching (used for IAM
// actions); when false, matching is exact-case (used for resource ARNs).
func matchesAny(patterns []string, value string, caseInsensitive bool) bool {
	if caseInsensitive {
		value = strings.ToLower(value)
	}
	for _, p := range patterns {
		if caseInsensitive {
			p = strings.ToLower(p)
		}
		if MatchWildcard(p, value) {
			return true
		}
	}
	return false
}

// matchPattern reports whether pattern matches value, resolving policy
// variables first. Patterns without references retain the IAM grammar, where
// "\" is an ordinary literal. A reference this door cannot resolve takes
// failClosed, which the statement's Effect decides.
func matchPattern(pattern, value string, keys ConditionKeys, failClosed bool) bool {
	expanded, result := expandVariables(pattern, keys, true)
	switch {
	case result == expansionUnresolvable:
		slog.Debug("iampolicy: policy variable is unresolvable at this door",
			"pattern", pattern, "matches", failClosed)
		return failClosed
	case result == expansionLiteral && !strings.ContainsAny(pattern, "*?"):
		return pattern == value
	case expanded == "*":
		return true
	}
	matched, finished := scanGlob(expanded, value, result != expansionLiteral, maxMatchSteps)
	if !finished {
		slog.Debug("iampolicy: wildcard match exceeded its step budget",
			"length", len(value), "matches", failClosed)
		return failClosed
	}
	return matched
}

// maxMatchSteps bounds one wildcard match, so a long request value cannot hold
// a gateway core. It fits a 1024-element segment after "*" on a 4096-byte value.
const maxMatchSteps = 1024 * 4096

// matchesAnyResource reports whether any resource pattern matches, resolving
// policy variables first. Matching is case-sensitive, per AWS.
func matchesAnyResource(patterns []string, resource string, keys ConditionKeys, failClosed bool) bool {
	for _, p := range patterns {
		if matchPattern(p, resource, keys, failClosed) {
			return true
		}
	}
	return false
}

// arnComponents is the number of colon-delimited components in an ARN. The last
// is the resource, which runs to the end and may itself contain colons.
const arnComponents = 6

// SplitARN splits an ARN or ARN pattern into its six components, reporting
// false when it has fewer. Colons inside a ${...} reference do not split, so a
// variable such as ${aws:userid} stays whole within its component.
func SplitARN(s string) ([]string, bool) {
	parts := make([]string, 0, arnComponents)
	start, inVariable := 0, false
	for i := 0; i < len(s) && len(parts) < arnComponents-1; i++ {
		switch {
		case strings.HasPrefix(s[i:], VariablePrefix):
			inVariable = true
			i++
		case inVariable && s[i] == '}':
			inVariable = false
		case !inVariable && s[i] == ':':
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if len(parts) < arnComponents-1 {
		return nil, false
	}
	return append(parts, s[start:]), true
}

// matchARN reports whether pattern matches the ARN value component by component,
// as AWS's ArnLike does, so a wildcard cannot cross a colon outside the resource
// component. A reference this door cannot resolve takes failClosed.
func matchARN(pattern, value string, keys ConditionKeys, failClosed bool) bool {
	if _, result := expandVariables(pattern, keys, true); result == expansionUnresolvable {
		slog.Debug("iampolicy: policy variable is unresolvable at this door",
			"pattern", pattern, "matches", failClosed)
		return failClosed
	}
	patternParts, ok := SplitARN(pattern)
	if !ok {
		return false
	}
	// The value is a resolved ARN, so a plain split is exact. One that is not an
	// ARN is input this door cannot match, so it takes failClosed.
	valueParts := strings.SplitN(value, ":", arnComponents)
	if len(valueParts) < arnComponents {
		slog.Warn("iampolicy: request value is not an ARN", "value", value, "matches", failClosed)
		return failClosed
	}
	for i := range patternParts {
		if !matchPattern(patternParts[i], valueParts[i], keys, failClosed) {
			return false
		}
	}
	return true
}
