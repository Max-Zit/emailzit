package main

import "strings"

// restricted are phrases of licenses that are NOT free software: a text
// holding one of them is refused even when it also carries a permissive
// license (Apache plus a Commons Clause, for example).
var restricted = []string{
	"business source license", "busl-1", "server side public license", "server-side public license", "sspl-1",
	"commons clause", "the right to sell the software", "elastic license", "functional source license",
	"fair source", "polyform", "confluent community license", "sustainable use license",
	"shall be used for good, not evil", "hippocratic license", "non-commercial", "noncommercial",
}

// gnu are phrases of the GNU licenses (GPL, LGPL, AGPL). Such a text is
// checked by hand, also when it names a permissive license too (dual
// licensing, or a file that combines MIT and GPL code): GPLv2-only code
// cannot be shipped together with AGPLv3 code.
var gnu = []string{"general public license", "gpl"}

// mplSecondary is the definition in the MPL 2.0 that names the GNU licenses
// MPL code may be combined with; it puts nothing under them.
const mplSecondary = `"secondary license" means either the gnu general public license, version 2.0, the gnu lesser general public license, version 2.1, the gnu affero general public license, version 3.0, or any later versions of those licenses.`

// classify names a license that EmailZit may ship under the AGPL-3.0. It
// returns "" for everything else, so an unknown or restricted text stops
// the release instead of passing on the first phrase that happens to match.
func classify(text string) string {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	for _, p := range restricted {
		if strings.Contains(t, p) {
			return ""
		}
	}
	g := t
	if strings.Contains(g, "mozilla public license") {
		g = strings.ReplaceAll(g, mplSecondary, "")
	}
	for _, p := range gnu {
		if strings.Contains(g, p) {
			return ""
		}
	}
	switch {
	case strings.Contains(t, "apache license"):
		return "Apache-2.0"
	case strings.Contains(t, "mozilla public license"):
		return "MPL-2.0"
	case strings.Contains(t, "permission is hereby granted, free of charge"):
		return "MIT"
	case strings.Contains(t, "redistribution and use in source and binary forms"):
		if strings.Contains(t, "neither the name") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	case strings.Contains(t, "permission to use, copy, modify, and/or distribute"),
		strings.Contains(t, "permission to use, copy, modify, and distribute this software for any purpose with or without fee"),
		strings.Contains(t, "isc license"):
		return "ISC"
	case strings.Contains(t, "this software is provided 'as-is'") && strings.Contains(t, "altered source versions must be plainly marked"):
		return "zlib"
	case strings.Contains(t, "put into the public domain"),
		strings.Contains(t, "this is free and unencumbered software"):
		return "Public domain"
	}
	return ""
}
