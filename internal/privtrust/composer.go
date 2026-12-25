package privtrust

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// A Composer registry is known by where its packages come from, not by its
// own address: a composer.lock does not say which repository listed a package,
// only the archive to fetch or the repository to clone. The origin the operator
// registers is therefore the start of that address, written as the repository
// is on the web: https://github.com/acme, https://gitlab.example.com/group,
// or https://packages.example.com.

var composerPart = regexp.MustCompile(`^[a-z0-9](?:[_.-]?[a-z0-9]+)*$`)

func validComposerNamespace(ns string) bool {
	vendor, project, ok := strings.Cut(ns, "/")
	return ok && composerPart.MatchString(vendor) && (project == "*" || composerPart.MatchString(strings.ReplaceAll(project, "--", "-")))
}

// scp is git's short form of an SSH address: git@host:path.
var scp = regexp.MustCompile(`^(?:[A-Za-z0-9_.-]+@)?([A-Za-z0-9.-]+):([^/:][^:]*)$`)

// ComposerHome is the web address of the repository that an archive or a clone
// comes from, so that the forms a forge has for one repository compare as one.
// An address of no known form stands for itself, without its query. It is empty
// for one that cannot be compared: a path, a protocol without TLS or SSH, or a
// spelling a client would read otherwise.
func ComposerHome(address string) string {
	if strings.ContainsAny(address, "\\ \t\r\n") {
		return ""
	}
	if m := scp.FindStringSubmatch(address); m != nil && !strings.Contains(address, "://") {
		address = "https://" + m[1] + "/" + m[2]
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.Fragment != "" {
		return ""
	}
	switch u.Scheme {
	case "https":
		if u.User != nil {
			return ""
		}
	case "ssh":
		// The port of SSH says nothing about the one of the web.
		u.Host = u.Hostname()
	default:
		return ""
	}
	path := u.EscapedPath()
	if parts := strings.Split(strings.TrimPrefix(path, "/"), "/"); u.Scheme == "https" {
		host := strings.ToLower(u.Host)
		switch {
		case host == "api.github.com" && len(parts) == 5 && parts[0] == "repos" && slices.Contains([]string{"zipball", "tarball"}, parts[3]):
			u.Host, path = "github.com", "/"+parts[1]+"/"+parts[2]
		case len(parts) == 6 && parts[0] == "api" && parts[1] == "v4" && parts[2] == "projects" && parts[4] == "repository" && strings.HasPrefix(parts[5], "archive."):
			if name, err := url.PathUnescape(parts[3]); err == nil && strings.Contains(name, "/") {
				path = "/" + name
			}
		case host == "bitbucket.org" && len(parts) == 4 && parts[2] == "get":
			path = "/" + parts[0] + "/" + parts[1]
		case len(parts) == 7 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "repos" && parts[5] == "archive":
			path = "/" + parts[3] + "/" + parts[4]
		}
	}
	home := CanonicalURL("https://" + u.Host + strings.TrimSuffix(strings.TrimRight(path, "/"), ".git"))
	// These forges take a name in any case.
	for _, forge := range []string{"https://github.com/", "https://gitlab.com/", "https://bitbucket.org/"} {
		if strings.HasPrefix(home, forge) {
			return strings.ToLower(home)
		}
	}
	return home
}

// UnderComposerOrigin reports whether a package's address is a registered
// repository or lies below a registered origin, by its repository's web
// address or as it is written.
func UnderComposerOrigin(address, origin string) bool {
	home, base := ComposerHome(address), ComposerHome(origin)
	if home == "" || base == "" {
		return false
	}
	if home == base || strings.HasPrefix(home, base+"/") {
		return true
	}
	plain, _, _ := strings.Cut(address, "?")
	written := CanonicalURL(plain)
	return strings.HasPrefix(plain, "https://") && written != "" && strings.HasPrefix(written, CanonicalURL(origin)+"/")
}
