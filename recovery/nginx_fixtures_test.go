package recovery

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nginxFixtures = "testdata/nginx/v1"

// fixtureIncluder resolves /lab/... includes against the fixture tree with
// the production resolver, reporting the /lab paths NGINX would see.
func fixtureIncluder() nginxIncluder {
	root, rootErr := filepath.Abs(filepath.Join(nginxFixtures, "lab"))
	if rootErr == nil {
		// The resolver refuses symlinked ancestors; a checkout under macOS's
		// /var (a symlink to /private/var) must be named by its real path.
		root, rootErr = filepath.EvalSymlinks(root)
	}
	return func(pattern string) ([]nginxIncludedFile, error) {
		if rootErr != nil {
			return nil, rootErr
		}
		rel, ok := strings.CutPrefix(pattern, "/lab/")
		if !ok {
			return nil, os.ErrNotExist
		}
		files, err := readNGINXInclude(filepath.Join(root, filepath.FromSlash(rel)))
		for i := range files {
			files[i].Path = "/lab/" + filepath.ToSlash(strings.TrimPrefix(files[i].Path, root+string(filepath.Separator)))
		}
		return files, err
	}
}

func fixtureHeader(b []byte) string {
	line, _, _ := bufio.NewReader(bytes.NewReader(b)).ReadLine()
	return string(line)
}

func TestNGINXVersionedFixtures(t *testing.T) {
	if !Supported() {
		t.Skip("the include resolver needs the recovery executor's descriptor walk")
	}
	s := prodNGINXService()
	s.CertificateDirectories = append(s.CertificateDirectories, "/etc/letsencrypt/archive")
	include := fixtureIncluder()
	for _, kind := range []string{"accept", "reject"} {
		paths, err := filepath.Glob(filepath.Join(nginxFixtures, kind, "*.conf"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("no %s fixtures: %v", kind, err)
		}
		for _, p := range paths {
			t.Run(kind+"/"+filepath.Base(p), func(t *testing.T) {
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				header := fixtureHeader(b)
				_, err = parseNGINXConfig(s, b, include)
				switch kind {
				case "accept":
					if !strings.HasPrefix(header, "# accept: ") {
						t.Fatalf("accept fixture needs a '# accept: <description>' header")
					}
					if err != nil {
						t.Fatal(err)
					}
				case "reject":
					want, ok := strings.CutPrefix(header, "# want: ")
					if !ok || want == "" {
						t.Fatalf("reject fixture needs a '# want: <text>' header")
					}
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("got %v, want an error containing %q", err, want)
					}
				}
			})
		}
	}
}
