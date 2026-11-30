package main

// Licenses that do not sit in a module's own license file: a license file
// deeper inside a module (a package that carries code of another project,
// or files it embeds into the program) and notices written at the top of a
// single source file. The permissive licenses ask for those to ship with
// the binaries too, so they are collected here instead of by hand.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// inFile lists license notices written at the top of single source files of
// linked modules, where the module's own license does not cover them. The
// notice is read from the file each time this runs, never copied by hand.
var inFile = []struct{ mod, file, license string }{
	// The SCRAM sign-in of the PostgreSQL driver carries Gustavo Niemeyer's
	// BSD-2 notice at the top of the file; lib/pq itself is MIT.
	{"github.com/lib/pq", "scram/scram.go", "BSD-2-Clause"},
}

type listModule struct {
	Path, Dir string
	Replace   *struct{ Path, Dir string }
}

// nestedSection returns the markdown of everything described above, for the
// modules that are linked into the given programs (keys of mods). It fails
// when a text inside a module is not a license EmailZit may ship.
func nestedSection(mods map[string]string) (string, error) {
	type found struct{ mod, rel, file string }
	inner := map[string]found{} // by file path, so two architectures do not repeat it
	dirOf := map[string]string{}
	for _, goarch := range []string{"amd64", "arm64"} {
		cmd := exec.Command("go", "list", "-deps", "-json=Dir,Module,EmbedFiles", "./cmd/...") // #nosec G204 -- fixed command
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+goarch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("go list (%s): %w", goarch, err)
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		for dec.More() {
			var p struct {
				Dir        string
				Module     *listModule
				EmbedFiles []string
			}
			if err := dec.Decode(&p); err != nil {
				return "", fmt.Errorf("go list: %w", err)
			}
			m := p.Module
			if m == nil || m.Dir == "" {
				continue
			}
			path, dir := m.Path, m.Dir
			if m.Replace != nil && m.Replace.Dir != "" {
				path, dir = m.Replace.Path, m.Replace.Dir
			}
			if _, ok := mods[path]; !ok {
				continue // not linked into the released programs
			}
			dirOf[path] = dir
			dirs := parentsBelow(p.Dir, dir)
			for _, e := range p.EmbedFiles {
				dirs = append(dirs, parentsBelow(filepath.Join(p.Dir, filepath.Dir(e)), dir)...)
			}
			for _, d := range dirs {
				name := licenseFileName(d)
				if name == "" {
					continue
				}
				file := filepath.Join(d, name)
				rel, _ := filepath.Rel(dir, d)
				inner[file] = found{path, filepath.ToSlash(filepath.Join(rel, name)), file}
			}
		}
	}
	var files []string
	for f := range inner {
		files = append(files, f)
	}
	sort.Strings(files)

	var b strings.Builder
	for _, f := range files {
		n := inner[f]
		text, err := os.ReadFile(f) // #nosec G304 -- module cache
		if err != nil {
			return "", err
		}
		kind := classify(string(text))
		if kind == "" {
			return "", fmt.Errorf("%s (in %s): license not recognized; check it by hand", n.rel, n.mod)
		}
		fmt.Fprintf(&b, "## %s: %s (%s)\n\n```\n%s\n```\n\n", n.mod, n.rel, kind, strings.TrimSpace(string(text)))
	}
	for _, x := range inFile {
		dir, ok := dirOf[x.mod]
		if !ok {
			return "", fmt.Errorf("%s is no longer linked in: take %s out of inFile", x.mod, x.file)
		}
		notice, err := headerNotice(filepath.Join(dir, filepath.FromSlash(x.file)))
		if err != nil {
			return "", err
		}
		if classify(notice) == "" {
			return "", fmt.Errorf("%s %s: the notice at the top is not a license we may ship", x.mod, x.file)
		}
		fmt.Fprintf(&b, "## %s: %s (%s)\n\n```\n%s\n```\n\n", x.mod, x.file, x.license, notice)
	}
	if b.Len() == 0 {
		return "", nil
	}
	return "## Licenses inside modules\n\nThese licenses are not in a module's own license file but deeper inside it:\n" +
		"next to code or files that come from another project.\n\n" + b.String(), nil
}

// parentsBelow returns dir and every directory above it up to (and
// including) root.
func parentsBelow(dir, root string) []string {
	var out []string
	for d := filepath.Clean(dir); d != filepath.Clean(root) && strings.HasPrefix(d, filepath.Clean(root)+string(filepath.Separator)); d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// licenseFileName is the name of the license file in dir, or "".
func licenseFileName(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			return e.Name()
		}
	}
	return ""
}

// headerNotice reads the comment block at the top of a source file.
func headerNotice(file string) (string, error) {
	b, err := os.ReadFile(file) // #nosec G304 -- module cache
	if err != nil {
		return "", err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		t := strings.TrimSpace(line)
		if t == "" && len(out) == 0 {
			continue
		}
		if !strings.HasPrefix(t, "//") {
			break
		}
		out = append(out, strings.TrimSpace(strings.TrimPrefix(t, "//")))
	}
	if len(out) == 0 {
		return "", fmt.Errorf("%s: no notice at the top", file)
	}
	return strings.TrimSpace(strings.Join(out, "\n")), nil
}
