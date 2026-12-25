package discovery

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// mounts makes the kernel say what is mounted, for one test.
func mounts(t *testing.T, lines ...string) {
	t.Helper()
	file := t.TempDir() + "/mountinfo"
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := mountinfo
	mountinfo = file
	t.Cleanup(func() { mountinfo = old })
}

// at is a line of the kernel's list.
func at(id, parent int, path, kind string) string {
	path = strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(path)
	return fmt.Sprintf("%d %d 0:9 / %s rw,relatime shared:1 master:2 - %s source rw", id, parent, path, kind)
}

// A cloud drive or a share under the home is not read: a daily scan would
// download it.
func TestTheFilesOfAnotherMachineAreNotRead(t *testing.T) {
	base := t.TempDir()
	away := []string{"app/yarn.lock", "back\\slash", "mnt/a b", "mnt/dav", "mnt/drive", "mnt/later", "mnt/ssh", "out/build", "work\u00a0drive"}
	kinds := map[string]string{
		"mnt/drive": "fuse.rclone", "mnt/a b": "nfs4", "mnt/ssh": "fuse.sshfs", "back\\slash": "cifs", "mnt/dav": "fuse", "mnt/later": "autofs",
		"work\u00a0drive": "fuse.rclone", "out/build": "nfs", // no walk goes there, but Syft and a full scan do
		"app/yarn.lock": "nfs4", // one file
		"vault":         "fuse.gocryptfs", "disk": "ext4", "usb": "fuseblk",
	}
	lines := []string{at(1, 1, "/", "btrfs"), "malformed", at(2, 1, base+"X/mnt", "nfs"), at(3, 1, base+"/over", "nfs"), at(4, 3, base+"/over", "btrfs")}
	put(t, base, "over/package-lock.json", "{}")
	put(t, base, "work/package-lock.json", "{}")
	for dir, kind := range kinds {
		lines = append(lines, at(len(lines)+10, 1, base+"/"+dir, kind))
		if !strings.HasSuffix(dir, ".lock") {
			put(t, base, dir+"/package-lock.json", "{}")
		}
	}
	put(t, base, "app/yarn.lock", "")
	mounts(t, lines...)

	v := inventory(t, base, Options{Home: base})
	check(t, base, v.Lockfiles, "vault/package-lock.json", "disk/package-lock.json", "usb/package-lock.json", "over/package-lock.json", "work/package-lock.json")
	check(t, base, v.Remote, away...)
	for _, pattern := range []string{"./mnt/drive", "./mnt/drive/**", "./out/build", "./out/build/**"} {
		if !slices.Contains(v.Excludes, pattern) {
			t.Errorf("Syft would enter it: no %q in %q", pattern, v.Excludes)
		}
	}

	// Named by its path, it is what the operator asks for.
	check(t, base, inventory(t, base+"/mnt/drive", Options{Home: base}).Lockfiles, "mnt/drive/package-lock.json")

	// The kernel does not know the link that leads to the base.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Dir(base), link); err != nil {
		t.Fatal(err)
	}
	link += "/" + filepath.Base(base)
	check(t, link, inventory(t, link, Options{Home: link}).Remote, away...)
}

// A share that another mount covers does not show: what is there is local.
func TestACoveredMountDoesNotCount(t *testing.T) {
	base := t.TempDir()
	put(t, base, "data/cloud/package-lock.json", "{}")
	for name, tc := range map[string]struct {
		lines []string
		away  []string
	}{
		"it shows":                 {[]string{at(10, 1, base+"/data", "ext4"), at(11, 10, base+"/data/cloud", "fuse.rclone")}, []string{"data/cloud"}},
		"its parent is covered":    {[]string{at(10, 1, base+"/data", "ext4"), at(11, 10, base+"/data/cloud", "fuse.rclone"), at(12, 10, base+"/data", "ext4")}, nil},
		"a directory above it is":  {[]string{at(11, 1, base+"/data/cloud", "fuse.rclone"), at(12, 1, base+"/data", "ext4")}, nil},
		"the base is":              {[]string{at(11, 1, base+"/data/cloud", "fuse.rclone"), at(12, 1, base, "ext4")}, nil},
		"an automatic mount, done": {[]string{at(11, 1, base+"/data/cloud", "autofs"), at(12, 11, base+"/data/cloud", "ext4")}, nil},
		"one in another":           {[]string{at(11, 1, base+"/data", "nfs"), at(12, 11, base+"/data/cloud", "nfs")}, []string{"data"}},
		"a list that turns round":  {[]string{at(11, 12, base+"/data/cloud", "nfs"), at(12, 11, base+"/data", "ext4")}, []string{"data/cloud"}},
	} {
		t.Run(name, func(t *testing.T) {
			mounts(t, append([]string{at(1, 1, "/", "btrfs")}, tc.lines...)...)
			check(t, base, inventory(t, base, Options{Home: base}).Remote, tc.away...)
		})
	}
}

func TestASystemThatDoesNotSayWhatIsMounted(t *testing.T) {
	mounts(t)
	mountinfo += ".absent"
	base := t.TempDir()
	put(t, base, "app/package-lock.json", "{}")
	check(t, base, inventory(t, base, Options{}).Lockfiles, "app/package-lock.json")
}
