//go:build linux

package onboard

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCapturePersistentStores(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"var/lib/docker/volumes/orders/_data/rows":                                               "customer rows",
		"var/lib/docker/image/overlay2/imagedb/content/sha256/abc":                               `{"architecture":"amd64"}`,
		"var/lib/docker/containers/abc/config.v2.json":                                           `{"Name":"orders"}`,
		"var/lib/docker/overlay2/abc/diff/data":                                                  "image layer",
		"var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db":                              "containerd metadata",
		"var/lib/containers/storage/overlay-containers/containers.json":                          "podman metadata",
		"var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content/blobs/sha256/abc": "k3s image",
		"var/lib/kubelet/pods/abc/volumes/data":                                                  "pod data",
		"var/cache/apt/archives/pkg.deb":                                                         "deb cache",
		"mnt/local/data":                                                                         "mountpoint data",
		"media/local/data":                                                                       "media data",
		"lost+found/recovered":                                                                   "recovered data",
		"var/tmp/persistent":                                                                     "persistent temporary data",
		"var/log/lastlog":                                                                        "login history",
	}
	units := []string{"docker.service", "docker.socket", "containerd.service", "snapd.service", "snapd.socket", "k3s.service", "podman.socket"}
	for _, u := range units {
		files["usr/lib/systemd/system/"+u] = "[Unit]\nDescription=original " + u + "\n"
		files["etc/systemd/system/multi-user.target.wants/"+u] = "->/usr/lib/systemd/system/" + u
	}
	mkTree(t, root, files)
	src := "var/lib/docker/overlay2/abc/diff/data"
	dst := "var/lib/docker/overlay2/abc/diff/data-link"
	if err := os.Link(filepath.Join(root, src), filepath.Join(root, dst)); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(filepath.Join(root, src), "user.store", []byte("retained"), 0); err != nil {
		t.Fatal(err)
	}
	withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n", "")
	for _, exclude := range []bool{false, true} {
		opts := CaptureOptions{Root: root}
		if exclude {
			opts.Exclude = []string{"/var/lib/docker"}
		}
		kit := testKit(t, "")
		var buf bytes.Buffer
		if _, err := NewLayerWriter().Write(context.Background(), &buf, kit, opts); err != nil {
			t.Fatal(err)
		}
		hdrs, data, _ := layerEntries(t, parseArchive(t, buf.Bytes()))
		for name, want := range files {
			_, exists := hdrs[name]
			if exclude && strings.HasPrefix(name, "var/lib/docker/") {
				if exists {
					t.Errorf("explicit exclusion captured %s", name)
				}
				continue
			}
			if strings.HasPrefix(want, "->") {
				if !exists || hdrs[name].Linkname != strings.TrimPrefix(want, "->") {
					t.Errorf("unit enablement changed: %s", name)
				}
			} else if !exists || data[name] != want {
				t.Errorf("data changed: %s: %q", name, data[name])
			}
		}
		if !exclude {
			if h := hdrs[dst]; h.Typeflag != tar.TypeLink || h.Linkname != src {
				t.Errorf("hardlink: %+v", h)
			}
			if hdrs[src].PAXRecords["SCHILY.xattr.user.store"] != "retained" {
				t.Fatal("store xattr lost")
			}
		}
		for _, a := range kit.Kit().Adjustments {
			for _, u := range units {
				if strings.HasSuffix(a.Path, "/"+u) {
					t.Errorf("runtime unit adjusted: %+v", a)
				}
			}
		}
	}
}

func TestCaptureUnsupportedPersistentMountRefused(t *testing.T) {
	for _, fs := range []string{"overlay", "nfs4", "fuse.sshfs", "squashfs"} {
		root := t.TempDir()
		mkTree(t, root, map[string]string{"mnt/data/file": "important"})
		withProc(t, "22 1 8:2 / "+root+" rw - ext4 /dev/sda2 rw\n23 22 0:40 / "+root+"/mnt/data rw - "+fs+" source rw\n", "")
		var b bytes.Buffer
		if _, err := NewLayerWriter().Write(context.Background(), &b, nil, CaptureOptions{Root: root}); err == nil || !strings.Contains(err.Error(), "--exclude /mnt/data") {
			t.Fatalf("%s: %v", fs, err)
		}
		if _, err := NewLayerWriter().Write(context.Background(), &b, nil, CaptureOptions{Root: root, Exclude: []string{"/mnt/data"}}); err != nil {
			t.Fatal(err)
		}
	}
}
