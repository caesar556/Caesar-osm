package profiler_test

import (
	"os"
	"testing"

	"caesar-osm/modules/reverse/profiler"
)

func TestInspectFileELF(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	p, err := profiler.InspectFile(exe)
	if err != nil {
		t.Fatalf("InspectFile: %v", err)
	}
	if p.Format != profiler.FormatELF {
		t.Fatalf("expected ELF, got %s", p.Format)
	}
	if p.Size <= 0 || len(p.SHA256) != 64 {
		t.Fatalf("invalid size/hash: %+v", p)
	}
	if p.Entropy <= 0 || p.Entropy > 8 {
		t.Fatalf("unexpected entropy: %f", p.Entropy)
	}
}

func TestInspectBytesFormats(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		path string
		want profiler.Format
	}{
		{"java class", []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x37}, "Main.class", profiler.FormatJavaClass},
		{"apk zip", append([]byte{'P', 'K', 3, 4}, []byte("AndroidManifest.xml")...), "app.apk", profiler.FormatAPK},
		{"jar zip", append([]byte{'P', 'K', 3, 4}, []byte("META-INF/MANIFEST.MF")...), "lib.jar", profiler.FormatJAR},
		{"python script", []byte("#!/usr/bin/env python3\nprint('hi')\n"), "solve.py", profiler.FormatScript},
		{"gzip archive", []byte{0x1f, 0x8b, 0x08, 0x00}, "blob.gz", profiler.FormatArchive},
		{"unknown", []byte("plain text data"), "notes.txt", profiler.FormatUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := profiler.InspectBytes(tc.data, tc.path)
			if got.Format != tc.want {
				t.Fatalf("expected %s, got %s", tc.want, got.Format)
			}
		})
	}
}

func TestShannonEntropy(t *testing.T) {
	zeros := make([]byte, 256)
	if e := profiler.ShannonEntropy(zeros); e != 0 {
		t.Fatalf("expected 0 entropy for uniform bytes, got %f", e)
	}
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	if e := profiler.ShannonEntropy(all); e < 7.99 || e > 8.01 {
		t.Fatalf("expected ~8.0 entropy for uniform distribution, got %f", e)
	}
}
