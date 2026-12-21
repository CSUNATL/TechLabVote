package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	assets "vote.techlab.csun.edu/votingapp/web"
)

// staticFile is one file under static/, held in memory in both forms.
type staticFile struct {
	plain []byte
	// compressed is the gzip form, or nil if compressing does not make it smaller.
	compressed []byte
	// tag identifies the contents, so that browsers download a file again only when
	// it has changed. The compressed form has its own tag, as HTTP requires.
	tag string
}

// loadedStaticFiles holds the site's own files, loaded on first use and then kept,
// as they never change while the program runs. Tests create many sites, and
// should not compress the files again for each.
var loadedStaticFiles = sync.OnceValues(func() (map[string]staticFile, error) {
	return loadStaticFiles(assets.Files)
})

// newStaticHandler serves the files under static/. Files are compressed once, at
// startup, rather than at build time, so that the build does not depend on the
// version of any compression tool. The largest, blind.wasm, shrinks to about a
// quarter.
func newStaticHandler() (http.Handler, error) {
	served, err := loadedStaticFiles()
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		file, exists := served[request.URL.Path]
		if !exists {
			http.NotFound(response, request) // Also hides directory listings.
			return
		}
		file.serve(response, request)
	}), nil
}

// loadStaticFiles reads every file under static/, by the path it is served at.
func loadStaticFiles(files fs.FS) (map[string]staticFile, error) {
	served := make(map[string]staticFile)
	err := fs.WalkDir(files, "static", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		file, err := loadStaticFile(files, path)
		served["/"+path] = file
		return err
	})
	return served, err
}

// loadStaticFile reads a file and prepares its compressed form.
func loadStaticFile(files fs.FS, path string) (staticFile, error) {
	plain, err := fs.ReadFile(files, path)
	if err != nil {
		return staticFile{}, err
	}
	file := staticFile{plain: plain, tag: fmt.Sprintf("%x", sha256.Sum256(plain))}
	compressed, err := compress(plain)
	if err != nil {
		return staticFile{}, fmt.Errorf("compress %s: %w", path, err)
	}
	if len(compressed) < len(plain) {
		file.compressed = compressed
	}
	return file, nil
}

// compress returns data in gzip form. The default level is used: it takes about a
// tenth of the time of the highest level, and blind.wasm comes out only 3% larger.
func compress(data []byte) ([]byte, error) {
	var output bytes.Buffer
	writer, err := gzip.NewWriterLevel(&output, gzip.DefaultCompression)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

// serve sends the compressed form to browsers that accept it, and the plain form
// to others.
func (file staticFile) serve(response http.ResponseWriter, request *http.Request) {
	headers := response.Header()
	body, tag := file.plain, file.tag
	if file.compressed != nil {
		// Caches must keep the two forms apart.
		headers.Set("Vary", "Accept-Encoding")
		if acceptsGzip(request.Header.Get("Accept-Encoding")) {
			body, tag = file.compressed, file.tag+"-gzip"
			headers.Set("Content-Encoding", "gzip")
		}
	}
	headers.Set("ETag", `"`+tag+`"`)
	// ServeContent answers If-None-Match and sets the type from the file name.
	http.ServeContent(response, request, request.URL.Path, time.Time{}, bytes.NewReader(body))
}

// acceptsGzip reports whether an Accept-Encoding header allows gzip. A browser can
// refuse it explicitly with a quality of zero, as in "gzip;q=0".
func acceptsGzip(acceptEncoding string) bool {
	for _, entry := range strings.Split(acceptEncoding, ",") {
		name, parameters, _ := strings.Cut(entry, ";")
		if strings.TrimSpace(name) == "gzip" {
			return quality(parameters) > 0
		}
	}
	return false
}

// quality returns the q value in an entry's parameters, which is 1 when absent.
// A malformed value counts as 0, so that nothing is sent that might not be read.
func quality(parameters string) float64 {
	for _, parameter := range strings.Split(parameters, ";") {
		key, value, _ := strings.Cut(strings.TrimSpace(parameter), "=")
		if key == "q" {
			number, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return 0
			}
			return number
		}
	}
	return 1
}
