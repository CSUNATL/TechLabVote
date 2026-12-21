package web

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"runtime/debug"
	"strings"

	"vote.techlab.csun.edu/votingapp/internal/auth"
)

// contentSecurityPolicy allows only this site's own styles, scripts, forms, and
// requests, and no scripts inside pages. The blind-signature library needs
// 'wasm-unsafe-eval', which permits WebAssembly but not JavaScript evaluation.
const contentSecurityPolicy = "default-src 'none'; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// newStaticHandler serves the files under static/. Each has a tag made from its
// contents, so that browsers download it again only when it has changed.
func newStaticHandler(files fs.FS) (http.Handler, error) {
	tags := make(map[string]string)
	err := fs.WalkDir(files, "static", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		contents, err := fs.ReadFile(files, path)
		tags["/"+path] = fmt.Sprintf("\"%x\"", sha256.Sum256(contents))
		return err
	})
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServerFS(files)
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		tag, exists := tags[request.URL.Path]
		if !exists {
			http.NotFound(response, request) // Also hides directory listings.
			return
		}
		response.Header().Set("ETag", tag)
		fileServer.ServeHTTP(response, request)
	}), nil
}

// withSecurityHeaders adds the headers that restrict what browsers do with the
// site's pages. Only static files may be kept by the browser, after checking that
// they are current.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		headers := response.Header()
		headers.Set("Strict-Transport-Security", "max-age=31536000")
		headers.Set("Content-Security-Policy", contentSecurityPolicy)
		headers.Set("Referrer-Policy", "no-referrer")
		headers.Set("X-Content-Type-Options", "nosniff")
		if strings.HasPrefix(request.URL.Path, "/static/") {
			headers.Set("Cache-Control", "no-cache")
		} else {
			headers.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(response, request)
	})
}

// recoverFromPanic keeps a programming error from ending the request silently. The
// standard library would log it together with the client's address.
func (site *site) recoverFromPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		defer func() {
			if problem := recover(); problem != nil {
				site.logger.Error("request handler panicked", "problem", problem, "stack", string(debug.Stack()))
				http.Error(response, "Something went wrong.", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(response, request)
	})
}

// memberHandler handles a request from a site user.
type memberHandler func(response http.ResponseWriter, request *http.Request, visitor visitor)

// forMembers lets only site users reach a handler. Others who can log in are told
// that they have no access, and nothing more (AUTH-6). It must be placed inside
// RequireSession.
func (site *site) forMembers(next memberHandler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		session, found := auth.SessionFrom(request.Context())
		if !found {
			http.Error(response, "Please log in.", http.StatusUnauthorized)
			return
		}
		visitor := visitor{
			Person:           site.Directory.Identify(session.Email),
			AntiForgeryToken: session.AntiForgeryToken,
		}
		if !visitor.SiteUser {
			site.showDenied(response, visitor)
			return
		}
		next(response, request, visitor)
	})
}

// showDenied says that the visitor has no access, without saying to what.
func (site *site) showDenied(response http.ResponseWriter, visitor visitor) {
	site.showMessage(response, http.StatusForbidden, &visitor, "No access",
		"You do not have access to this page. If you think you should, ask an administrator.")
}
