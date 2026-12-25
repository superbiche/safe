package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Files of another machine that the kernel shows under a directory of this one.
// Reading them costs the network, a cloud drive's quota, or the time the other
// end takes to say that it is not there.
var networkFilesystems = names(`nfs nfs4 cifs smb3 smbfs ncpfs afs ceph coda glusterfs lustre beegfs orangefs`)

// A file system in user space says what serves it. These keep their files on
// this machine; what serves any other one is not known here (sshfs, rclone, a
// desktop's remote folders).
var localFuse = names(`fuse.gocryptfs fuse.cryfs fuse.encfs fuse.securefs fuse.veracrypt fuse.bindfs fuse.mergerfs fuse.unionfs fuse.fuse-overlayfs
	fuse.ntfs-3g fuse.exfat fuse.lowntfs-3g fuse.apfs fuse.lxcfs fuse.squashfuse fuse.archivemount`)

var mountinfo = "/proc/self/mountinfo"

type mount struct{ id, parent, at, kind string }

// ofAnotherMachine reports whether reading the mount leaves this machine. An
// automatic mount says nothing of what it mounts when somebody looks into it,
// and most are shares.
func (m mount) ofAnotherMachine() bool {
	fuse := m.kind == "fuse" || strings.HasPrefix(m.kind, "fuse.")
	return networkFilesystems[m.kind] || m.kind == "autofs" || fuse && !localFuse[m.kind]
}

// mounted reads the mounts the kernel lists.
func mounted() (all []mount) {
	raw, err := os.ReadFile(mountinfo)
	if err != nil {
		return nil // a system that does not say has none
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		// <id> <parent> <device> <root> <mount point> <options> [<tag>...] - <type> <source> <options>
		// The kernel escapes the ASCII space of a path and no other one.
		words := strings.Split(line, " ")
		if len(words) < 8 {
			continue
		}
		if dash := slices.Index(words[6:], "-"); dash >= 0 && 6+dash+1 < len(words) {
			all = append(all, mount{words[0], words[1], unescape.Replace(words[4]), words[6+dash+1]})
		}
	}
	return all
}

// remoteMounts are the directories below base, as a walk of it names them, on
// which the file system of another machine shows. One below another is not
// named.
func remoteMounts(base string) (remote []string) {
	real := base // the kernel names a directory without the links that lead to it
	if path, err := filepath.EvalSymlinks(base); err == nil {
		real = path
	}
	all := mounted()
	byID, under := map[string]mount{}, map[string][]mount{}
	for _, m := range all {
		byID[m.id] = m
		if m.id != m.parent { // the first mount of a system can name itself
			under[m.parent] = append(under[m.parent], m)
		}
	}
	// A mount does not show when another one covers it: one on its own root, or
	// one its parent carries on a directory above it. Nor does it when its
	// parent does not show there.
	shows := func(m mount) bool {
		if slices.ContainsFunc(under[m.id], func(over mount) bool { return over.at == m.at }) {
			return false
		}
		for range all { // no longer than the list, whatever the kernel says
			if slices.ContainsFunc(under[m.parent], func(over mount) bool { return over.id != m.id && above(over.at, m.at) }) {
				return false
			}
			parent, ok := byID[m.parent]
			if !ok || parent.id == m.id {
				break
			}
			m = parent
		}
		return true
	}
	for _, m := range all {
		if above(real, m.at) && m.ofAnotherMachine() && shows(m) {
			remote = append(remote, m.at)
		}
	}
	slices.Sort(remote)
	top := remote[:0]
	for _, at := range remote {
		if !slices.ContainsFunc(top, func(dir string) bool { return dir == at || above(dir, at) }) {
			top = append(top, at)
		}
	}
	for i, at := range top {
		top[i] = filepath.Join(base, strings.TrimPrefix(at, real))
	}
	return top
}

// above reports whether path is below dir.
func above(dir, path string) bool {
	return dir != path && strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// The kernel writes these characters of a path in octal.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
