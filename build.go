//go:build ignore

package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const (
	componentsDir = "components"
	layoutsDir    = "layouts"
	pagesDir      = "pages"
	libDir        = "lib"
	outDir        = "build/static"
)

var sources = map[string]bool{".go": true, ".templ": true}
var separators = map[string]string{".js": ";\n"}

func main() {
	log.SetFlags(0)
	if err := build(); err != nil {
		log.Fatal(err)
	}
}

func build() error {
	outputs := map[string][]byte{}
	var order []string
	add := func(name string, data []byte) error {
		if _, ok := outputs[name]; ok {
			return fmt.Errorf("two sources write %s", filepath.Join(outDir, name))
		}
		outputs[name] = data
		order = append(order, name)
		return nil
	}

	components, err := staticFiles(componentsDir)
	if err != nil {
		return err
	}
	var exts []string
	groups := map[string][]string{}
	for _, name := range components {
		ext := filepath.Ext(name)
		if groups[ext] == nil {
			exts = append(exts, ext)
		}
		groups[ext] = append(groups[ext], name)
	}
	for _, ext := range exts {
		data, err := concat(componentsDir, groups[ext], separators[ext])
		if err != nil {
			return err
		}
		if err := add(componentsDir+ext, data); err != nil {
			return err
		}
	}

	for _, dir := range []string{layoutsDir, pagesDir, libDir} {
		names, err := staticFiles(dir)
		if err != nil {
			return err
		}
		for _, name := range names {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			if err := add(dir+"/"+name, data); err != nil {
				return err
			}
		}
	}

	if err := os.RemoveAll(outDir); err != nil {
		return err
	}
	for _, name := range order {
		path := filepath.Join(outDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, outputs[name], 0o644); err != nil {
			return err
		}
		fmt.Println(filepath.ToSlash(path))
	}
	return nil
}

func staticFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") {
			continue
		}
		ext := filepath.Ext(name)
		if sources[ext] {
			continue
		}
		if ext == "" {
			return nil, fmt.Errorf("%s has no extension", filepath.Join(dir, name))
		}
		names = append(names, name)
	}
	return names, nil
}

func concat(dir string, names []string, sep string) ([]byte, error) {
	var buf bytes.Buffer
	for i, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if i > 0 {
			buf.WriteString(sep)
		}
		buf.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes(), nil
}
