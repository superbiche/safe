package staging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func compress(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, err := w.Write(b)
	check(t, err)
	check(t, w.Close())
	return buf.Bytes()
}

func archive(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range headers {
		check(t, tw.WriteHeader(&h))
		if h.Size > 0 {
			_, err := tw.Write(bytes.Repeat([]byte("x"), int(h.Size)))
			check(t, err)
		}
	}
	check(t, tw.Close())
	return buf.Bytes()
}

func TestArchive(t *testing.T) {
	dest := t.TempDir() + "/stage"
	name := "one/" + strings.Repeat("x", 130) + "é\n"
	data := archive(t, tar.Header{Name: "./" + name, Size: 777, Mode: 0755},
		tar.Header{Name: "./other", Typeflag: tar.TypeLink, Linkname: "./" + name},
		tar.Header{Name: "empty"})
	check(t, Archive(dest, bytes.NewReader(compress(t, append(data, make([]byte, 8192)...)))))
	for _, path := range []string{name, "other"} {
		contents(t, dest+"/"+path, strings.Repeat("x", 777))
	}
	contents(t, dest+"/empty", "")
	check(t, Archive(dest+"-empty", bytes.NewReader(compress(t, archive(t)))))
	empty(t, dest+"-empty")
}

func TestArchiveRejectsPartialOrUnexpectedContent(t *testing.T) {
	parent := t.TempDir()
	reject := func(b []byte) {
		t.Helper()
		if Archive(parent+"/tree", bytes.NewReader(b)) == nil {
			t.Fatal("accepted invalid archive")
		}
		empty(t, parent)
	}
	first := tar.Header{Name: "./good", Size: 3}
	for _, bad := range []tar.Header{
		{Name: "good"}, {Name: "./../file"}, {Name: "/outside"}, {Name: "a/../b"},
		{Name: "sym", Typeflag: tar.TypeSymlink, Linkname: "good"},
		{Name: "link", Typeflag: tar.TypeLink, Linkname: "missing"},
		{Name: "link", Typeflag: tar.TypeLink, Linkname: "../outside"},
		{Name: "fifo", Typeflag: tar.TypeFifo}, {Name: "dir", Typeflag: tar.TypeDir},
	} {
		reject(compress(t, archive(t, first, bad)))
	}
	data := archive(t, first)
	for _, n := range []int{0, 512, 514, 1024, 1536, len(data) - 1} {
		reject(compress(t, data[:n]))
	}
	reject(compress(t, append(data, 1)))
	gz := compress(t, data)
	reject(gz[:len(gz)-1])
	gz[len(gz)-8] ^= 1
	reject(gz)
}
