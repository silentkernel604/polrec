package policy

import (
	"bytes"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Marshal returns one policy as YAML.
func Marshal(p CNP) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteStream writes all policies as one multi-document YAML stream.
func WriteStream(w io.Writer, policies []CNP) error {
	for i, p := range policies {
		b, err := Marshal(p)
		if err != nil {
			return err
		}
		if i > 0 {
			if _, err := io.WriteString(w, "---\n"); err != nil {
				return err
			}
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}

// WriteDir writes each policy to dir/<namespace>/<name>.yaml and returns
// the paths written.
func WriteDir(dir string, policies []CNP) ([]string, error) {
	var paths []string
	for _, p := range policies {
		b, err := Marshal(p)
		if err != nil {
			return paths, err
		}
		path := filepath.Join(dir, p.Metadata.Namespace, p.Metadata.Name+".yaml")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return paths, err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return paths, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}
