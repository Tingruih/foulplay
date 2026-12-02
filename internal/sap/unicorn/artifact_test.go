package unicorn

import (
	"strings"
	"testing"
)

func TestArtifactForSupportedPlatforms(t *testing.T) {
	tests := []struct {
		goos     string
		goarch   string
		filename string
	}{
		{goos: "darwin", goarch: "amd64", filename: "libunicorn.2.dylib"},
		{goos: "darwin", goarch: "arm64", filename: "libunicorn.2.dylib"},
		{goos: "linux", goarch: "amd64", filename: "libunicorn.so.2"},
		{goos: "linux", goarch: "arm64", filename: "libunicorn.so.2"},
		{goos: "linux-musl", goarch: "amd64", filename: "libunicorn.so.2"},
		{goos: "linux-musl", goarch: "arm64", filename: "libunicorn.so.2"},
	}

	for _, test := range tests {
		t.Run(test.goos+"/"+test.goarch, func(t *testing.T) {
			selected, err := artifactFor(test.goos, test.goarch)
			if err != nil {
				t.Fatal(err)
			}

			if selected.filename != test.filename {
				t.Fatalf("filename = %q, want %q", selected.filename, test.filename)
			}

			artifacts := append([]artifact{selected}, selected.dependencies...)
			for _, item := range artifacts {
				if !strings.HasPrefix(item.url, "https://") {
					t.Fatalf("artifact URL is not HTTPS: %q", item.url)
				}

				if len(item.archiveSHA256) != 64 || len(item.librarySHA256) != 64 {
					t.Fatal("artifact is missing a SHA-256 checksum")
				}
			}
		})
	}
}

func TestArtifactForRejectsWindows(t *testing.T) {
	for _, goarch := range []string{"amd64", "arm64"} {
		if _, err := artifactFor("windows", goarch); err == nil {
			t.Fatalf("windows/%s should be unsupported", goarch)
		}
	}
}
