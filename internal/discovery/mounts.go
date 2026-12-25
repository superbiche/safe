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

// remoteMounts are the directories below base, as a walk of it names them, on
// which the file system of another machine is mounted. A system that does not
// say has none.
func remoteMounts(base string) map[string]bool {
	raw, err := os.ReadFile(mountinfo)
	if err != nil {
		return nil
	}
	real := base // the kernel names a directory without the links that lead to it
	if path, err := filepath.EvalSymlinks(base); err == nil {
		real = path
	}
	remote := map[string]bool{}
	for line := range strings.Lines(string(raw)) {
		// <id> <parent> <device> <root> <mount point> <options> [<tag>...] - <type> <source> <options>
		words := strings.Fields(line)
		dash := slices.Index(words, "-")
		if dash < 6 || dash+1 >= len(words) {
			continue
		}
		below, ok := strings.CutPrefix(unescape.Replace(words[4]), strings.TrimSuffix(real, "/")+"/")
		if !ok {
			continue
		}
		kind := words[dash+1]
		// The last mount on a directory is the one that shows.
		remote[filepath.Join(base, below)] = networkFilesystems[kind] || strings.HasPrefix(kind, "fuse.") && !localFuse[kind]
	}
	return remote
}

// The kernel writes these characters of a path in octal.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
