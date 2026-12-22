package files

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/nathan77886/connkit/internal/route"
	"github.com/nathan77886/connkit/internal/store"
)

func decodeEncodedCommand(t *testing.T, cmd string) string {
	t.Helper()
	const prefix = "powershell.exe -NoProfile -NonInteractive -EncodedCommand "
	if !strings.HasPrefix(cmd, prefix) {
		t.Fatalf("unexpected command prefix: %q", cmd)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cmd, prefix))
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("odd UTF-16LE byte length: %d", len(raw))
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	return string(utf16.Decode(units))
}

func TestNormalizeAndValidDestinations(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
		win  bool
	}{
		// Valid Windows paths
		{in: `D:\游戏更新包\wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, want: `D:\游戏更新包\wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, ok: true, win: true},
		{in: `D:/游戏更新包/wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, want: `D:\游戏更新包\wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, ok: true, win: true},
		{in: `/D:/游戏更新包/wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, want: `D:\游戏更新包\wanghu-cpp-singlewallet-5afa54e-20261215-160941.zip`, ok: true, win: true},
		{in: `/d:/wanghu-updates/my file (1).zip`, want: `D:\wanghu-updates\my file (1).zip`, ok: true, win: true},
		{in: `C:/Wanghu/package.zip`, want: `C:\Wanghu\package.zip`, ok: true, win: true},
		{in: `C:\Wanghu\O'Brien.zip`, want: `C:\Wanghu\O'Brien.zip`, ok: true, win: true},
		{in: `D:\single.txt`, want: `D:\single.txt`, ok: true, win: true},

		// Valid POSIX paths (must remain untouched)
		{in: `/tmp/file`, want: `/tmp/file`, ok: true, win: false},
		{in: `/srv/更新包/my file.tar.gz`, want: `/srv/更新包/my file.tar.gz`, ok: true, win: false},
		{in: `/etc/D:/file`, want: `/etc/D:/file`, ok: true, win: false},

		// Invalid traversal / empty segments / roots
		{in: `C:/temp/../secret`, ok: false},
		{in: `D:\temp\..\secret`, ok: false},
		{in: `/D:/temp/../secret`, ok: false},
		{in: `D:\temp\.\file`, ok: false},
		{in: `C:/`, ok: false},
		{in: `D:\`, ok: false},
		{in: `/D:/`, ok: false},
		{in: `D:\\dir\\file`, ok: false},
		{in: `D:\dir\`, ok: false},
		{in: `D:/dir//file`, ok: false},
		{in: `/tmp/../file`, ok: false},
		{in: `/`, ok: false},
		{in: ``, ok: false},

		// Relative, UNC, device, illegal characters, control characters
		{in: `C:relative`, ok: false},
		{in: `\\server\share\file.zip`, ok: false},
		{in: `//server/share/file.zip`, ok: false},
		{in: `\\?\D:\file.zip`, ok: false},
		{in: `/D:\dir\file.zip`, ok: false},
		{in: `C:/temp/file:stream`, ok: false},
		{in: `D:\temp\a<b.zip`, ok: false},
		{in: `D:\temp\a>b.zip`, ok: false},
		{in: `D:\temp\a"b.zip`, ok: false},
		{in: `D:\temp\a|b.zip`, ok: false},
		{in: `D:\temp\a?b.zip`, ok: false},
		{in: `D:\temp\a*b.zip`, ok: false},
		{in: "D:\\temp\\a\x00b.zip", ok: false},
		{in: "D:\\temp\\a\nb.zip", ok: false},
		{in: "D:\\temp\\a\tb.zip", ok: false},
		{in: "/tmp/a\x1fb", ok: false},

		// Windows reserved device names and trailing space/dot
		{in: `D:\temp\CON`, ok: false},
		{in: `D:\temp\nul.txt`, ok: false},
		{in: `D:\COM1\file.zip`, ok: false},
		{in: `D:\temp\lpt9.log`, ok: false},
		{in: `D:\temp\Aux`, ok: false},
		{in: `D:\temp\file.`, ok: false},
		{in: `D:\temp\file `, ok: false},
		{in: `D:\dir.\file.zip`, ok: false},
	}

	for _, tc := range cases {
		got, ok := normalizeDestination(tc.in)
		if ok != tc.ok {
			t.Errorf("normalizeDestination(%q) ok = %v, want %v (got=%q)", tc.in, ok, tc.ok, got)
			continue
		}
		if validDestination(tc.in) != tc.ok {
			t.Errorf("validDestination(%q) = %v, want %v", tc.in, !tc.ok, tc.ok)
		}
		if ok {
			if got != tc.want {
				t.Errorf("normalizeDestination(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if windowsDestination(got) != tc.win {
				t.Errorf("windowsDestination(%q) = %v, want %v", got, !tc.win, tc.win)
			}
		}
	}
}

func TestWindowsDownloadCommand(t *testing.T) {
	sha := strings.Repeat("a", 64)
	cmd, err := windowsDownloadCommand(store.File{
		Destination: `/d:/游戏更新包/O'Brien 更新.zip`,
		Size:        12345,
		SHA256:      sha,
	}, "https://example.com/file?x=1&y=2")
	if err != nil {
		t.Fatal(err)
	}
	script := decodeEncodedCommand(t, cmd)
	for _, want := range []string{
		`$dest='D:\游戏更新包\O''Brien 更新.zip'`,
		`[IO.File]::Exists($dest)`,
		`[IO.Directory]::Exists($dir)`,
		`[Net.HttpWebRequest]::Create('https://example.com/file?x=1&y=2')`,
		`$rs.CopyTo($os)`,
		`[Security.Cryptography.SHA256]::Create()`,
		`[IO.File]::Move($tmp,$dest)`,
		`[IO.File]::Delete($tmp)`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("decoded PowerShell script missing %q", want)
		}
	}

	if _, err := windowsDownloadCommand(store.File{Destination: `C:\file.zip`, Size: 1, SHA256: sha}, "file:///etc/passwd"); err == nil {
		t.Fatal("unsafe URL accepted")
	}
	if _, err := windowsDownloadCommand(store.File{Destination: "/tmp/file.zip", Size: 1, SHA256: sha}, "https://example.com/file"); err == nil {
		t.Fatal("POSIX destination accepted by windowsDownloadCommand")
	}
}

func TestWindowsDeliveryErrorMapping(t *testing.T) {
	cases := []struct {
		code int
		want string
	}{
		{21, "destination already exists"},
		{22, "destination directory does not exist"},
		{23, "remote download failed"},
		{24, "remote file size mismatch"},
		{25, "remote file SHA-256 mismatch"},
		{26, "remote atomic commit failed"},
		{1, "remote download failed with exit code 1"},
	}
	for _, tc := range cases {
		got := windowsDeliveryError(tc.code).Error()
		if got != tc.want {
			t.Errorf("windowsDeliveryError(%d) = %q, want %q", tc.code, got, tc.want)
		}
	}
}

func TestPrepareNormalizesWindowsDestinations(t *testing.T) {
	s := testStore(t)
	target := saveSSH(t, s, route.Settings{})
	service := New(s)
	service.cloud = func(context.Context, *store.Store, Config) (Cloud, error) { return &fakeCloud{size: 4}, nil }
	if err := service.SaveConfig(t.Context(), testConfig("https://storage.example")); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{
		`D:\游戏更新包\pkg.zip`,
		`D:/游戏更新包/pkg.zip`,
		`/D:/游戏更新包/pkg.zip`,
	} {
		prepared, err := service.Prepare(t.Context(), Actor{Admin: true}, inputFor(target.ID, dest, []byte("test")))
		if err != nil {
			t.Fatalf("Prepare(%q) failed: %v", dest, err)
		}
		if prepared.File.Destination != `D:\游戏更新包\pkg.zip` {
			t.Fatalf("Prepare(%q) stored destination %q, want %q", dest, prepared.File.Destination, `D:\游戏更新包\pkg.zip`)
		}
	}
}
