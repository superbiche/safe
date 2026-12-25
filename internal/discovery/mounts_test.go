package discovery

import (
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

// A cloud drive or a share under the home is not read: a daily scan would
// download it.
func TestTheFilesOfAnotherMachineAreNotRead(t *testing.T) {
	base := t.TempDir()
	mounted := map[string]string{
		"mnt/drive": "fuse.rclone", "mnt/a b": "nfs4", "mnt/ssh": "fuse.sshfs", "mnt/back\\slash": "cifs",
		"vault": "fuse.gocryptfs", "disk": "ext4", "usb": "fuseblk", "over": "btrfs",
	}
	lines := []string{
		"1 0 0:1 / / rw - btrfs /dev/x rw", "malformed", "2 1 0:2 / " + base + "/over rw - nfs server:/x rw",
		"3 1 0:3 / " + base + "X/mnt rw - nfs server:/x rw",
	}
	escaped := strings.NewReplacer(`\`, `\134`, " ", `\040`)
	for dir, kind := range mounted {
		lines = append(lines, "9 1 0:9 / "+escaped.Replace(base+"/"+dir)+" rw,relatime shared:1 master:2 - "+kind+" source rw")
	}
	for dir := range mounted {
		put(t, base, dir+"/package-lock.json", "{}")
	}
	put(t, base, "app/package-lock.json", "{}")
	mounts(t, lines...)

	v := inventory(t, base, Options{Home: base})
	check(t, base, v.Lockfiles, "app/package-lock.json", "vault/package-lock.json", "disk/package-lock.json", "usb/package-lock.json", "over/package-lock.json")
	check(t, base, v.Remote, "mnt/drive", "mnt/a b", "mnt/ssh", "mnt/back\\slash")
	for _, pattern := range []string{"./mnt/drive", "./mnt/drive/**"} {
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
	check(t, link, inventory(t, link, Options{Home: link}).Remote, "mnt/drive", "mnt/a b", "mnt/ssh", "mnt/back\\slash")
}

func TestASystemThatDoesNotSayWhatIsMounted(t *testing.T) {
	mounts(t)
	mountinfo += ".absent"
	base := t.TempDir()
	put(t, base, "app/package-lock.json", "{}")
	check(t, base, inventory(t, base, Options{}).Lockfiles, "app/package-lock.json")
}
