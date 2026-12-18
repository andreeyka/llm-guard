// Package detect compiles a rule catalog into an Engine that finds the
// rules' matches in text. It prefilters candidates with literal anchors and
// byte inventories, runs the regular expressions, validators and structured
// grammars, applies exceptions and field scopes, resolves overlaps by the
// precedence rules declare and charges the work budget for what it reads.
package detect
