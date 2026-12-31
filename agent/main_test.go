package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Sealed by the panel's encryptSecret with PANEL_SECRET=test.
const sealed = "v1.IEcX7qdy1-pSp2wZ.XB-5yFujNh2v7sx0JZai3Q.zPcn6Ezp6CLHjLQ"
const sealedPlain = "Abc-123_x.Y"

const root = "/var/www/vhosts/example.com/httpdocs"

func golden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// statOwner is what the fake "stat" reports as the owner of a site folder.
var statOwner string

// setup returns an agent on temp dirs and the list of commands it ran.
// fail maps a command prefix to an error.
func setup(t *testing.T, fail map[string]error) (*Agent, *[]string) {
	t.Helper()
	t.Setenv("PANEL_SECRET", "test")
	d := t.TempDir()
	a := &Agent{
		Generated: filepath.Join(d, "generated"), Vhosts: "/var/www/vhosts", NginxDir: filepath.Join(d, "nginx"),
		PHPDir: filepath.Join(d, "php"), LEDir: filepath.Join(d, "le"), Archive: filepath.Join(d, "archive"),
		Plugins: filepath.Join(d, "plugins"), MailDir: filepath.Join(d, "mail"), WebUser: "www-data", PanelUser: "webnoobs", CronDir: filepath.Join(d, "cron.d"), StatusDir: filepath.Join(d, "status"),
		SFTPKeys: filepath.Join(d, "sftp-keys"),
	}
	for _, v := range []string{"8.2", "8.3"} {
		os.MkdirAll(filepath.Join(a.PHPDir, v, "fpm", "pool.d"), 0o755)
	}
	os.MkdirAll(a.NginxDir, 0o755)
	var calls []string
	old := run
	run = func(stdin, name string, args ...string) (string, error) {
		call := strings.Join(append([]string{filepath.Base(name)}, args...), " ")
		calls = append(calls, call)
		for prefix, err := range fail {
			if strings.HasPrefix(call, prefix) {
				return "", err
			}
		}
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
			if args[1] == "postfix" {
				return "failed\n", errors.New("exit status 3")
			}
			return "active\n", nil
		}
		if name == "apt-get" {
			return "Reading package lists...\nInst libssl3 [3.0] (3.1 Debian)\nInst nginx [1.26] (1.27 Debian)\nConf libssl3 (3.1 Debian)\n", nil
		}
		if name == "sshd" {
			return sshdSettings, nil
		}
		if name == "du" {
			return "2048\t" + args[len(args)-1] + "\n", nil
		}
		if name == "stat" {
			return statOwner, nil
		}
		if name == "openssl" {
			return "$6$salt$hash-of-" + strings.TrimSpace(stdin) + "\n", nil
		}
		if name == "mysql" && strings.HasPrefix(stdin, "SELECT table_schema") {
			return "alice_shop\t512\nBad-Name\t1\nempty_one\tNULL\n", nil
		}
		if name == "mysql" && stdin == "SHOW DATABASES" {
			return "information_schema\nmysql\nalice_shop\nBad-Name\n", nil
		}
		if name == "mysql" || name == "chpasswd" {
			calls = append(calls, stdin)
		}
		return "", nil
	}
	statOwner = "webnoobs"
	t.Cleanup(func() { run = old })
	return a, &calls
}

func put(t *testing.T, file string, content []byte) {
	t.Helper()
	if err := writeAtomic(file, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func ran(calls *[]string, prefix string) bool {
	for _, c := range *calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestValidHostname(t *testing.T) {
	for v, want := range map[string]bool{
		"example.com": true, "a-b.example.co.uk": true, "xn--bcher-kva.example": true,
		"example": false, "-a.com": false, "a..com": false, "a.c": false, "Example.com": false,
		"a.com;": false, "../etc.com": false, "a b.com": false, "example.123": false,
	} {
		if validHostname(v) != want {
			t.Errorf("validHostname(%q) = %v", v, !want)
		}
	}
}

func TestValidateVhost(t *testing.T) {
	for file, want := range map[string]struct {
		php string
		ssl bool
	}{"plain.conf": {"8.3", false}, "aliases.conf": {"8.3", false}, "ssl.conf": {"8.2", true}, "force-https.conf": {"8.4", true}, "suspended.conf": {"", false}, "suspended-ssl.conf": {"", true}, "redirect.conf": {"", true}} {
		php, ssl, err := validateVhost("example.com", root, golden(t, file))
		if err != nil || php != want.php || ssl != want.ssl {
			t.Errorf("%s: php=%q ssl=%v err=%v", file, php, ssl, err)
		}
	}
	plain := string(golden(t, "plain.conf"))
	for _, line := range []string{"if ($host = www.example.com) { return 301 $scheme://example.com$request_uri; }", "if ($host = example.com) { return 301 $scheme://www.example.com$request_uri; }"} {
		if _, _, err := validateVhost("example.com", root, []byte(strings.Replace(plain, "index index.php index.html;", "index index.php index.html;\n    "+line, 1))); err != nil {
			t.Errorf("preferred name refused: %v", err)
		}
	}
	for _, evil := range []string{
		strings.Replace(plain, "index index.php index.html;", "include /etc/shadow;", 1),
		strings.Replace(plain, root, "/", 1),
		strings.Replace(plain, "www.example.com", "bank.example", 1),
		strings.Replace(plain, "www.example.com;", "www.example.com example.net example.net;", 1),
		strings.Replace(plain, "www.example.com;", "www.example.com example.net; include /etc/shadow;", 1),
		strings.Replace(plain, "www.example.com;", "www.example.com *.example.net;", 1),
		strings.Replace(string(golden(t, "ssl.conf")), "www.example.com;", "www.example.com example.net;", 1), // the HTTPS block would answer to other names
		strings.Replace(plain, "php8.3-fpm-example.com.sock", "php8.3-fpm-other.com.sock", 1),
		strings.Replace(string(golden(t, "redirect.conf")), "https://example.org/shop$request_uri", "https://example.org/shop$request_uri; } location /x { alias /etc/", 1),
		strings.Replace(string(golden(t, "redirect.conf")), "https://example.org/shop$request_uri", "https://example.org/$document_root$request_uri", 1),
		strings.Replace(string(golden(t, "redirect.conf")), "https://example.org/shop$request_uri", "https://-/shop$request_uri", 1),
		strings.Replace(plain, "index index.php index.html;", "if ($host = example.com) { return 301 $scheme://www.evil.example$request_uri; }", 1),
		plain + "server { listen 80; server_name x.example; location / { proxy_pass http://127.0.0.1:1; } }\n",
	} {
		if _, _, err := validateVhost("example.com", root, []byte(evil)); err == nil {
			t.Errorf("accepted:\n%s", evil)
		}
	}
	// A config for one domain is never valid under another domain's file name.
	if _, _, err := validateVhost("other.com", "/var/www/vhosts/other.com/httpdocs", []byte(plain)); err == nil {
		t.Error("accepted another domain's config")
	}
}

func TestOpen(t *testing.T) {
	a, _ := setup(t, nil)
	if got, err := a.open(sealed); err != nil || got != sealedPlain {
		t.Fatalf("open = %q, %v", got, err)
	}
	if _, err := a.open(sealed[:len(sealed)-2] + "AA"); err == nil {
		t.Error("tampered secret was accepted")
	}
	for _, bad := range []string{"", "v2.a.b.c", "v1..."} {
		if _, err := a.open(bad); err == nil {
			t.Errorf("open(%q) succeeded", bad)
		}
	}
}

func TestDatabaseSQL(t *testing.T) {
	sql, err := databaseSQL("create", "bob_shop", "bob_shop", "Secret-123")
	if err != nil || !strings.Contains(sql, "ON `bob\\_shop`.* TO 'bob_shop'@'localhost'") || !strings.Contains(sql, "CREATE DATABASE IF NOT EXISTS `bob_shop`") {
		t.Errorf("create: %v\n%s", err, sql)
	}
	if sql, err := databaseSQL("drop", "bob_shop", "bob_shop", ""); err != nil || !strings.Contains(sql, "DROP USER IF EXISTS") {
		t.Errorf("drop: %v", err)
	}
	for _, c := range [][4]string{
		{"create", "a`; DROP DATABASE mysql; --", "bob", "Secret-123"},
		{"create", "bob", "bob'@'%", "Secret-123"},
		{"password", "bob", "bob", "x' OR '1"},
		{"create", "bob", "bob", ""},
		{"truncate", "bob", "bob", "Secret-123"},
	} {
		if _, err := databaseSQL(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
}

func TestNginxLifecycle(t *testing.T) {
	a, calls := setup(t, nil)
	src := filepath.Join(a.Generated, "nginx", "example.com.conf")
	pool := func(v string) string { return filepath.Join(a.PHPDir, v, "fpm", "pool.d", "webnoobs-example.com.conf") }

	put(t, src, golden(t, "plain.conf"))
	a.Pass()
	if got, _ := os.ReadFile(a.vhostFile("example.com")); string(got) != string(golden(t, "plain.conf")) {
		t.Fatal("vhost not installed")
	}
	if p, _ := os.ReadFile(pool("8.3")); !strings.Contains(string(p), "listen = /run/php/php8.3-fpm-example.com.sock") {
		t.Fatalf("pool: %s", p)
	}
	if !ran(calls, "nginx -t") || !ran(calls, "systemctl reload nginx") || !ran(calls, "systemctl reload php8.3-fpm") {
		t.Fatalf("calls: %v", *calls)
	}

	// Nothing changed: nothing runs.
	*calls = nil
	a.Pass()
	if len(*calls) != 0 {
		t.Fatalf("idle pass ran %v", *calls)
	}

	// An invalid file is refused and the working config stays.
	put(t, src, []byte("server { root /; }\n"))
	a.Pass()
	if got, _ := os.ReadFile(a.vhostFile("example.com")); string(got) != string(golden(t, "plain.conf")) || len(*calls) != 0 {
		t.Fatal("invalid config touched the system")
	}

	// PHP version change moves the pool. The certificate is there, so no certbot.
	put(t, filepath.Join(a.LEDir, "live", "example.com", "fullchain.pem"), nil)
	put(t, src, golden(t, "ssl.conf"))
	a.Pass()
	if exists(pool("8.3")) || !exists(pool("8.2")) || ran(calls, "certbot") {
		t.Fatalf("pool not moved; calls: %v", *calls)
	}

	// PHP 8.4 is not installed here: refused, old config stays.
	put(t, src, golden(t, "force-https.conf"))
	a.Pass()
	if got, _ := os.ReadFile(a.vhostFile("example.com")); string(got) != string(golden(t, "ssl.conf")) {
		t.Fatal("config for a missing PHP version was applied")
	}

	// Suspended: PHP pool goes away.
	put(t, src, golden(t, "suspended.conf"))
	a.Pass()
	if exists(pool("8.2")) {
		t.Fatal("suspended site kept its pool")
	}

	// Domain deleted in the panel.
	os.Remove(src)
	a.Pass()
	if exists(a.vhostFile("example.com")) {
		t.Fatal("vhost not removed")
	}
}

func TestNginxTestFailureRollsBack(t *testing.T) {
	a, _ := setup(t, map[string]error{"nginx -t": errors.New("emerg")})
	put(t, a.vhostFile("example.com"), []byte("old"))
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	if got, _ := os.ReadFile(a.vhostFile("example.com")); string(got) != "old" {
		t.Fatalf("not rolled back: %s", got)
	}
}

func TestCertificate(t *testing.T) {
	a, calls := setup(t, nil)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "ssl.conf"))
	a.Pass()
	if !ran(calls, "certbot certonly --webroot -w "+root+" -d example.com -d www.example.com") {
		t.Fatalf("calls: %v", *calls)
	}

	// certbot fails: nothing stays installed.
	b, calls := setup(t, map[string]error{"certbot": errors.New("dns")})
	put(t, filepath.Join(b.Generated, "nginx", "example.com.conf"), golden(t, "ssl.conf"))
	b.Pass()
	if exists(b.vhostFile("example.com")) {
		t.Fatal("vhost installed without a certificate")
	}
}

func TestDatabaseJob(t *testing.T) {
	a, calls := setup(t, nil)
	job := filepath.Join(a.Generated, "databases", "1-create-bob_shop.json")
	put(t, job, []byte(`{"action":"create","name":"bob_shop","user":"bob_shop","password":"`+sealed+`","at":"x"}`))
	bad := filepath.Join(a.Generated, "databases", "2-create-x.json")
	put(t, bad, []byte(`{"action":"create","name":"x; DROP","user":"x","password":"`+sealed+`"}`))
	a.Pass()
	if !ran(calls, "CREATE DATABASE IF NOT EXISTS `bob_shop`") || !strings.Contains(strings.Join(*calls, "\n"), "IDENTIFIED BY '"+sealedPlain+"'") {
		t.Fatalf("calls: %v", *calls)
	}
	if exists(job) || exists(bad) || !exists(bad+".failed") {
		t.Fatal("job files not settled")
	}
}

func TestMailJob(t *testing.T) {
	a, calls := setup(t, nil)
	a.DovecotGroup, a.PostfixGroup = "dovecot", "postfix"
	n := 0
	job := func(body string) {
		n++
		put(t, filepath.Join(a.Generated, "mail", string(rune('0'+n))+".json"), []byte(body))
		a.Pass()
	}
	job(`{"action":"set","address":"info@example.com","password":"` + sealed + `","quota_mb":1024}`)
	passwd, _ := os.ReadFile(filepath.Join(a.MailDir, "passwd"))
	if !ran(calls, "chown root:dovecot "+filepath.Join(a.MailDir, "passwd")) {
		t.Errorf("password file not handed to Dovecot; ran %q", *calls)
	}
	if string(passwd) != "info@example.com:{SHA512-CRYPT}$6$salt$hash-of-"+sealedPlain+"::::::userdb_quota_rule=*:storage=1024M userdb_quota_storage_size=1024M\n" {
		t.Fatalf("passwd: %s", passwd)
	}
	if m, _ := os.ReadFile(filepath.Join(a.MailDir, "mailboxes")); string(m) != "info@example.com example.com/info/\n" || !ran(calls, "postmap") {
		t.Fatalf("mailboxes: %s", m)
	}
	// The list of addresses is for Postfix, not for every account on the server.
	if st, _ := os.Stat(filepath.Join(a.MailDir, "mailboxes")); !ran(calls, "chown root:postfix "+filepath.Join(a.MailDir, "mailboxes")) || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o640) {
		t.Errorf("mailbox list is %v; ran %q", st.Mode().Perm(), *calls)
	}

	// Quota change without a password keeps the hash.
	job(`{"action":"set","address":"info@example.com","password":null,"quota_mb":50}`)
	passwd, _ = os.ReadFile(filepath.Join(a.MailDir, "passwd"))
	if !strings.Contains(string(passwd), "hash-of-"+sealedPlain+"::::::userdb_quota_rule=*:storage=50M userdb_quota_storage_size=50M\n") {
		t.Fatalf("passwd: %s", passwd)
	}

	job(`{"action":"set","address":"evil:x@example.com","password":"` + sealed + `","quota_mb":1}`)
	job(`{"action":"delete","address":"info@example.com"}`)
	if passwd, _ = os.ReadFile(filepath.Join(a.MailDir, "passwd")); len(passwd) != 0 {
		t.Fatalf("passwd: %s", passwd)
	}
}

func TestRemovedKeepsReaddedDomain(t *testing.T) {
	a, calls := setup(t, nil)
	marker := filepath.Join(a.Generated, "removed", "example.com.json")
	put(t, marker, []byte("{}"))
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	if exists(marker) || ran(calls, "tar") {
		t.Fatal("re-added domain was archived")
	}
}

func TestRemovedArchives(t *testing.T) {
	a, calls := setup(t, nil)
	a.Vhosts = filepath.Join(t.TempDir(), "vhosts")
	site := filepath.Join(a.Vhosts, "example.com")
	put(t, filepath.Join(site, "httpdocs", "index.html"), []byte("hi"))
	marker := filepath.Join(a.Generated, "removed", "example.com.json")
	put(t, marker, []byte("{}"))
	a.Pass()
	if exists(site) || exists(marker) || !ran(calls, "tar -czf") {
		t.Fatalf("not archived; calls: %v", *calls)
	}

	// If the archive cannot be written, the site is kept.
	b, _ := setup(t, map[string]error{"tar": errors.New("disk full")})
	b.Vhosts = filepath.Join(t.TempDir(), "vhosts")
	site = filepath.Join(b.Vhosts, "example.com")
	put(t, filepath.Join(site, "httpdocs", "index.html"), []byte("hi"))
	put(t, filepath.Join(b.Generated, "removed", "example.com.json"), []byte("{}"))
	b.Pass()
	if !exists(site) {
		t.Fatal("site deleted without an archive")
	}
}

func TestPlugins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs unix file modes")
	}
	a, calls := setup(t, nil)
	os.MkdirAll(a.Plugins, 0o755)
	os.WriteFile(filepath.Join(a.Plugins, "dns"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(a.Plugins, "billing"), []byte("#!/bin/sh\n"), 0o777)
	os.Chmod(filepath.Join(a.Plugins, "billing"), 0o777)
	dns := filepath.Join(a.Generated, "dns", "1.json")
	billing := filepath.Join(a.Generated, "billing", "1.json")
	orphan := filepath.Join(a.Generated, "nobody", "1.json")
	for _, f := range []string{dns, billing, orphan} {
		put(t, f, []byte(`{"password":"`+sealed+`"}`))
	}
	a.Pass()
	if exists(dns) || !ran(calls, "dns") {
		t.Fatalf("dns plugin did not run: %v", *calls)
	}
	if !exists(billing+".failed") || ran(calls, "billing") {
		t.Fatal("world-writable plugin ran")
	}
	if !exists(orphan) {
		t.Fatal("job without a plugin must stay queued")
	}
}

// What the stand-in for sshd -T prints.
var sshdSettings string

func TestStatusFolderIsForThePanelOnly(t *testing.T) {
	a, calls := setup(t, nil)
	a.Pass()
	a.Pass()
	n := 0
	for _, c := range *calls {
		if c == "chown root:webnoobs "+a.StatusDir {
			n++
		}
	}
	if st, _ := os.Stat(a.StatusDir); n != 1 || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o750) {
		t.Errorf("handed over %d times, mode %v", n, st.Mode().Perm())
	}
	// No such group: the folder is left open rather than closed to the panel too.
	b, _ := setup(t, map[string]error{"chown root:webnoobs": errors.New("invalid group")})
	b.Pass()
	if st, _ := os.Stat(b.StatusDir); runtime.GOOS != "windows" && st.Mode().Perm() == 0o750 {
		t.Error("closed although the panel's group could not be set")
	}
}

func TestExtractJob(t *testing.T) {
	a, calls := setup(t, nil)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	user, root := siteUser("example.com"), a.docroot("example.com")
	for body, want := range map[string]string{
		`{"domain":"example.com","path":"up/site.ZIP"}`:       "runuser -u " + user + " -- timeout 300 unzip -n -q " + root + "/up/site.ZIP -d " + root + "/up",
		`{"domain":"example.com","path":"site.tar.gz"}`:       "runuser -u " + user + " -- timeout 300 tar -xzf " + root + "/site.tar.gz -C " + root + " --skip-old-files --no-same-owner",
		`{"domain":"example.com","path":"../other/site.zip"}`: "",
		`{"domain":"example.com","path":"/etc/site.zip"}`:     "",
		`{"domain":"example.com","path":"up//site.zip"}`:      "",
		`{"domain":"example.com","path":"index.php"}`:         "",
		`{"domain":"ghost.com","path":"site.zip"}`:            "",
	} {
		*calls = nil
		err := a.extractJob([]byte(body))
		if (want == "") != (err != nil) || (want == "" && len(*calls) != 0) || (want != "" && !ran(calls, want)) {
			t.Errorf("%s: err %v, ran %q", body, err, *calls)
		}
	}
}

func TestSshdOpen(t *testing.T) {
	for settings, open := range map[string]bool{
		"port 22\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n": true,
		"AuthorizedKeysFile none\n":                                 false,
		"authorizedkeysfile /etc/webnoobs/sftp-keys/%u\n":           false,
		"authorizedkeysfile /etc/webnoobs/sftp-keys/%u %h/.ssh/k\n": true,
		"": false,
	} {
		if sshdOpen(settings) != open {
			t.Errorf("%q: want open=%v", settings, open)
		}
	}
}

func TestPassRefusesLinkedFolders(t *testing.T) {
	a, calls := setup(t, nil)
	elsewhere := t.TempDir()
	put(t, filepath.Join(elsewhere, "example.com.json"), []byte("{}"))
	os.MkdirAll(a.Generated, 0o755)
	if err := os.Symlink(elsewhere, filepath.Join(a.Generated, "removed")); err != nil {
		t.Skip(err) // needs a privilege on Windows
	}
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	if !exists(filepath.Join(elsewhere, "example.com.json")) || len(*calls) != 0 {
		t.Fatalf("worked although a folder is a link: %v", *calls)
	}
}

func TestSiteUser(t *testing.T) {
	a, calls := setup(t, map[string]error{"id -u": errors.New("no such user")})
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	user := siteUser("example.com")
	if len(user) > 32 || user == siteUser("example.org") {
		t.Fatalf("bad user name %q", user)
	}
	for _, want := range []string{
		"useradd --system --user-group --no-create-home --home-dir /var/www/vhosts/example.com --shell /usr/sbin/nologin " + user,
		"chown -hR " + user + ":" + user + " /var/www/vhosts/example.com",
		"setfacl -RP -d -m u:webnoobs:rwX,u:www-data:rX,u:" + user + ":rwX /var/www/vhosts/example.com",
	} {
		if !ran(calls, want) {
			t.Errorf("did not run %q; ran %q", want, *calls)
		}
	}
	pool, _ := os.ReadFile(filepath.Join(a.PHPDir, "8.3", "fpm", "pool.d", "webnoobs-example.com.conf"))
	if !strings.Contains(string(pool), "user = "+user+"\n") || !strings.Contains(string(pool), "listen.owner = www-data\n") {
		t.Errorf("pool does not run as the site user:\n%s", pool)
	}

	// The account goes away with the site.
	os.Remove(filepath.Join(a.Generated, "nginx", "example.com.conf"))
	put(t, filepath.Join(a.Generated, "removed", "example.com.json"), []byte("{}"))
	a.Pass()
	if !ran(calls, "userdel "+user) {
		t.Errorf("userdel not run; ran %q", *calls)
	}
}

func TestSiteUserFailureKeepsTheVhostOut(t *testing.T) {
	a, _ := setup(t, map[string]error{"id -u": errors.New("no such user"), "chown": errors.New("boom")})
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	if exists(a.vhostFile("example.com")) {
		t.Error("vhost installed although the site user could not be set up")
	}
	// Once the folder is the account's, root does not touch the tree again, even for a changed vhost.
	a2, calls := setup(t, nil)
	statOwner = siteUser("example.com")
	put(t, filepath.Join(a2.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a2.Pass()
	if !exists(a2.vhostFile("example.com")) || ran(calls, "chown -hR") || ran(calls, "setfacl") || ran(calls, "useradd") {
		t.Errorf("walked a site that was already handed over: %q", *calls)
	}
}

func TestCron(t *testing.T) {
	a, _ := setup(t, nil)
	user := siteUser("example.com")
	tab := filepath.Join(a.CronDir, user)
	list := filepath.Join(a.Generated, "cron", "example.com.json")
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	put(t, list, []byte(`{"jobs":[{"schedule":"*/5 * * * *","command":"php cron.php > /dev/null"},{"schedule":"0 3 1,15 * 1-5","command":"sh backup.sh"}]}`))
	// A task list for a site that does not exist is ignored.
	put(t, filepath.Join(a.Generated, "cron", "ghost.com.json"), []byte(`{"jobs":[{"schedule":"* * * * *","command":"id"}]}`))
	a.Pass()
	got, _ := os.ReadFile(tab)
	want := "# generated by webnoobs-agent\nSHELL=/bin/sh\nMAILTO=\"\"\n" +
		"*/5 * * * * " + user + " cd /var/www/vhosts/example.com/httpdocs && php cron.php > /dev/null\n" +
		"0 3 1,15 * 1-5 " + user + " cd /var/www/vhosts/example.com/httpdocs && sh backup.sh\n"
	if string(got) != want {
		t.Fatalf("cron file:\n%s\nwant:\n%s", got, want)
	}
	if files, _ := os.ReadDir(a.CronDir); len(files) != 1 {
		t.Errorf("expected exactly one cron file, got %d", len(files))
	}
	// Closed to other accounts, also a file from before that was the rule.
	os.Chmod(tab, 0o644)
	a.Pass()
	if st, _ := os.Stat(tab); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("cron file is %v", st.Mode().Perm())
	}

	// Anything that could smuggle in a second line or another user takes the whole file down.
	for _, bad := range []string{
		`{"jobs":[{"schedule":"* * * * *","command":"true\nroot rm -rf /"}]}`,
		`{"jobs":[{"schedule":"* * * * * root","command":"id"}]}`,
		`{"jobs":[{"schedule":"* * * * *\n* * * * * root","command":"id"}]}`,
		`{"jobs":[{"schedule":"@reboot","command":"id"}]}`,
		`{"jobs":[{"schedule":"* * * * *","command":"date +%H"}]}`,
		`{"jobs":[{"schedule":"* * * * *","command":""}]}`,
		`{"jobs":[]}`,
		`not json`,
	} {
		put(t, list, []byte(bad))
		a.Pass()
		if exists(tab) {
			t.Errorf("cron file survived %s", bad)
		}
		put(t, list, []byte(`{"jobs":[{"schedule":"* * * * *","command":"id"}]}`))
		a.Pass()
		if !exists(tab) {
			t.Fatalf("a valid list after %s was not installed", bad)
		}
	}

	// No list, no tasks.
	os.Remove(list)
	a.Pass()
	if exists(tab) {
		t.Error("cron file was not removed with its list")
	}
}

func TestBackup(t *testing.T) {
	a, calls := setup(t, nil)
	a.BackupDir, a.BackupKeep = filepath.Join(t.TempDir(), "backups"), 2
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	site := filepath.Join(a.BackupDir, "example.com")
	for _, day := range []string{"2026-01-01", "2026-01-02", "2026-01-03"} {
		put(t, filepath.Join(site, day+".tar.gz"), []byte("x"))
	}
	at := func(hour int) time.Time { return time.Date(2026, 1, 4, hour, 0, 0, 0, time.UTC) }

	a.backup(at(2))
	if len(*calls) != 0 {
		t.Fatalf("ran before 03:00: %q", *calls)
	}
	a.backup(at(4))
	for _, want := range []string{
		"tar --acls --anchored --exclude=example.com/backups -czf " + filepath.Join(site, "2026-01-04.tar.gz") + " -C /var/www/vhosts -- example.com",
		"mysqldump --single-transaction --all-databases --result-file=" + filepath.Join(a.BackupDir, "databases", "2026-01-04.sql"),
		"gzip -f " + filepath.Join(a.BackupDir, "databases", "2026-01-04.sql"),
		"mysqldump --single-transaction --result-file=" + filepath.Join(a.BackupDir, "databases", "alice_shop", "2026-01-04.sql") + " -- alice_shop",
	} {
		if !ran(calls, want) {
			t.Errorf("did not run %q; ran %q", want, *calls)
		}
	}
	// The fake tar wrote nothing, so the three old files are all there is: the oldest goes.
	if left, _ := filepath.Glob(filepath.Join(site, "*")); len(left) != 2 || exists(filepath.Join(site, "2026-01-01.tar.gz")) {
		t.Errorf("kept %q", left)
	}
	if list, _ := os.ReadFile(filepath.Join(a.StatusDir, "backups", "example.com.json")); string(list) != `["2026-01-02","2026-01-03"]` {
		t.Errorf("backup list for the panel: %s", list)
	}
	if ran(calls, "-- mysql") || ran(calls, "Bad-Name") || !exists(filepath.Join(a.StatusDir, "backups", "db", "alice_shop.json")) {
		t.Errorf("per-database dumps: %q", *calls)
	}
	n := len(*calls)
	a.backup(at(5))
	if len(*calls) != n {
		t.Error("ran twice on the same day")
	}

	a.BackupDir = ""
	a.backup(at(4).AddDate(0, 0, 1))
	if len(*calls) != n {
		t.Error("ran although backups are off")
	}
}

func TestStatusReport(t *testing.T) {
	a, _ := setup(t, map[string]error{"certbot": errors.New("dns does not resolve")})
	read := func() map[string]string {
		var s map[string]string
		raw, _ := os.ReadFile(a.statusFile("example.com"))
		json.Unmarshal(raw, &s)
		return s
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "ssl.conf"))
	a.Pass()
	if s := read(); s["state"] != "failed" || !strings.Contains(s["message"], "dns does not resolve") || s["config"] != sum(golden(t, "ssl.conf")) {
		t.Fatalf("failed certificate not reported: %v", s)
	}
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	if s := read(); s["state"] != "applied" || s["message"] != "" || s["config"] != sum(golden(t, "plain.conf")) {
		t.Fatalf("applied vhost not reported: %v", s)
	}
	// An agent that never reported catches up without touching nginx.
	os.Remove(a.statusFile("example.com"))
	a.Pass()
	if read()["state"] != "applied" {
		t.Error("status not written for an already installed vhost")
	}
	os.Remove(filepath.Join(a.Generated, "nginx", "example.com.conf"))
	a.Pass()
	if exists(a.statusFile("example.com")) {
		t.Error("status outlived the site")
	}
}

func TestRestore(t *testing.T) {
	a, calls := setup(t, map[string]error{"tar --acls -xzf": errors.New("corrupt")})
	a.Vhosts, a.BackupDir = filepath.Join(t.TempDir(), "vhosts"), filepath.Join(t.TempDir(), "backups")
	live := filepath.Join(a.Vhosts, "example.com", "httpdocs", "index.html")
	put(t, live, []byte("current"))
	put(t, filepath.Join(a.BackupDir, "example.com", "2026-01-03.tar.gz"), []byte("x"))
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	job := func(name, body string) string {
		f := filepath.Join(a.Generated, "restore", name)
		put(t, f, []byte(body))
		a.jobs("restore", a.restoreJob)
		return f
	}

	// Unpacking fails: the site is exactly as before.
	if f := job("1.json", `{"domain":"example.com","day":"2026-01-03"}`); !exists(f + ".failed") {
		t.Error("a failed restore was not marked failed")
	}
	if got, _ := os.ReadFile(live); string(got) != "current" {
		t.Fatalf("site lost after a failed restore: %q", got)
	}
	// Requests the agent must not act on never reach tar.
	n := len(*calls)
	for i, bad := range []string{
		`{"domain":"example.com","day":"2026-01-02"}`,
		`{"domain":"example.com","day":"../../etc"}`,
		`{"domain":"ghost.com","day":"2026-01-03"}`,
		`{"domain":"../example.com","day":"2026-01-03"}`,
	} {
		if f := job(string(rune('a'+i))+".json", bad); !exists(f+".failed") || len(*calls) != n {
			t.Errorf("acted on %s", bad)
		}
	}
}

func TestSFTPJob(t *testing.T) {
	a, calls := setup(t, nil)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	user := siteUser("example.com")
	job := func(name, body string) string {
		f := filepath.Join(a.Generated, "sftp", name)
		put(t, f, []byte(body))
		a.jobs("sftp", a.sftpJob)
		return f
	}
	job("1.json", `{"action":"set","domain":"example.com","password":"`+sealed+`"}`)
	for _, want := range []string{"groupadd -f webnoobs-sftp", "usermod -aG webnoobs-sftp " + user, "chpasswd", user + ":" + sealedPlain + "\n"} {
		if !ran(calls, want) {
			t.Errorf("did not run %q; ran %q", want, *calls)
		}
	}
	job("2.json", `{"action":"disable","domain":"example.com","password":null}`)
	if !ran(calls, "passwd -l "+user) {
		t.Errorf("account not locked; ran %q", *calls)
	}
	// Public keys: the whole list is written to root's file for the account; an empty list removes it.
	key := "ssh-ed25519 " + strings.Repeat("A", 68) + " alice@laptop"
	keyFile := filepath.Join(a.SFTPKeys, user)
	job("k1.json", `{"action":"keys","domain":"example.com","keys":["`+key+`"]}`)
	if got, _ := os.ReadFile(keyFile); string(got) != key+"\n" {
		t.Errorf("key file: %q", got)
	}
	for i, bad := range []string{`command=\"sh\" ` + key, key + "\\nssh-rsa AAAA", "ssh-dss " + strings.Repeat("A", 68), "-----BEGIN OPENSSH PRIVATE KEY-----"} {
		if f := job("kb"+string(rune('a'+i))+".json", `{"action":"keys","domain":"example.com","keys":["`+bad+`"]}`); !exists(f + ".failed") {
			t.Errorf("accepted the key %q", bad)
		}
	}
	if got, _ := os.ReadFile(keyFile); string(got) != key+"\n" {
		t.Errorf("a refused list changed the file: %q", got)
	}
	job("k2.json", `{"action":"keys","domain":"example.com","keys":[]}`)
	if exists(keyFile) {
		t.Error("the key file stayed after the last key was taken away")
	}
	n := len(*calls)
	for i, bad := range []string{
		`{"action":"set","domain":"ghost.com","password":"` + sealed + `"}`,
		`{"action":"set","domain":"example.com","password":null}`,
		`{"action":"set","domain":"example.com","password":"v1.broken"}`,
		`{"action":"shell","domain":"example.com"}`,
	} {
		if f := job(string(rune('a'+i))+".json", bad); !exists(f+".failed") || len(*calls) != n {
			t.Errorf("acted on %s", bad)
		}
	}
}

func TestDKIM(t *testing.T) {
	a, calls := setup(t, nil)
	a.DKIMUser = "opendkim"
	put(t, filepath.Join(a.MailDir, "domains"), []byte("example.com OK\nnot a domain OK\n"))
	a.syncDKIM()
	keyFile := filepath.Join(a.MailDir, "dkim", "example.com.key")
	key, _ := os.ReadFile(keyFile)
	record, _ := os.ReadFile(filepath.Join(a.StatusDir, "dkim", "example.com.txt"))
	if !strings.HasPrefix(string(key), "-----BEGIN RSA PRIVATE KEY-----") || !regexp.MustCompile(`^v=DKIM1; k=rsa; p=[A-Za-z0-9+/=]{300,500}$`).Match(record) {
		t.Fatalf("key or record wrong:\n%s\n%s", key[:40], record)
	}
	if !ran(calls, "chown opendkim "+keyFile) {
		t.Errorf("key not handed to the signer; ran %q", *calls)
	}
	keytable, _ := os.ReadFile(filepath.Join(a.MailDir, "dkim.keytable"))
	signing, _ := os.ReadFile(filepath.Join(a.MailDir, "dkim.signingtable"))
	if string(keytable) != "wn._domainkey.example.com example.com:wn:"+keyFile+"\n" || string(signing) != "*@example.com wn._domainkey.example.com\n" {
		t.Errorf("tables:\n%s%s", keytable, signing)
	}

	// The key is made once; a lost record is rebuilt from the same key.
	os.Remove(filepath.Join(a.StatusDir, "dkim", "example.com.txt"))
	a.syncDKIM()
	again, _ := os.ReadFile(keyFile)
	rebuilt, _ := os.ReadFile(filepath.Join(a.StatusDir, "dkim", "example.com.txt"))
	if string(again) != string(key) || string(rebuilt) != string(record) {
		t.Error("the key changed, or the record was not rebuilt from it")
	}
}

func TestForwards(t *testing.T) {
	a, calls := setup(t, nil)
	a.bad = map[string]string{}
	list := filepath.Join(a.Generated, "forwards", "example.com.json")
	table := filepath.Join(a.MailDir, "forwards")
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	put(t, filepath.Join(a.MailDir, "mailboxes"), []byte("info@example.com example.com/info/\n"))
	put(t, list, []byte(`{"forwards":[{"from":"sales","to":"a@other.org"},{"from":"info","to":"b@other.org"},{"from":"sales","to":"c+x@other.org"}]}`))
	put(t, filepath.Join(a.Generated, "forwards", "ghost.com.json"), []byte(`{"forwards":[{"from":"x","to":"a@other.org"}]}`))
	a.syncForwards()
	got, _ := os.ReadFile(table)
	// info is a mailbox, so it keeps a copy.
	if want := "info@example.com info@example.com, b@other.org\nsales@example.com a@other.org, c+x@other.org\n"; string(got) != want {
		t.Fatalf("alias table:\n%s\nwant:\n%s", got, want)
	}
	domains, _ := os.ReadFile(filepath.Join(a.MailDir, "forward-domains"))
	if string(domains) != "example.com OK\n" || !ran(calls, "postmap "+table) {
		t.Errorf("domains %q; ran %q", domains, *calls)
	}
	n := len(*calls)
	a.syncForwards()
	if len(*calls) != n {
		t.Error("postmap ran again although nothing changed")
	}

	// A catch-all must not swallow the mail of a mailbox that has no forward of its own.
	put(t, filepath.Join(a.MailDir, "mailboxes"), []byte("info@example.com example.com/info/\nshop@example.com example.com/shop/\nx@other.com other.com/x/\n"))
	put(t, list, []byte(`{"forwards":[{"from":"*","to":"all@other.org"},{"from":"info","to":"b@other.org"}]}`))
	a.syncForwards()
	got, _ = os.ReadFile(table)
	if want := "shop@example.com shop@example.com\n@example.com all@other.org\ninfo@example.com info@example.com, b@other.org\n"; string(got) != want {
		t.Fatalf("catch-all table:\n%s\nwant:\n%s", got, want)
	}

	// Anything that could add a line or another recipient list empties the domain's forwards.
	for _, bad := range []string{
		`{"forwards":[{"from":"x","to":"a@other.org\nroot@example.com b@evil.org"}]}`,
		`{"forwards":[{"from":"x y","to":"a@other.org"}]}`,
		`{"forwards":[{"from":"x","to":"a@other.org, b@evil.org"}]}`,
		`{"forwards":[{"from":"x","to":"|/bin/sh"}]}`,
		`{"forwards":[]}`,
		`not json`,
	} {
		put(t, list, []byte(bad))
		a.syncForwards()
		if got, _ := os.ReadFile(table); len(got) != 0 {
			t.Errorf("%s gave %q", bad, got)
		}
	}
	os.Remove(list)
	a.syncForwards()
	if got, _ := os.ReadFile(table); len(got) != 0 {
		t.Errorf("forwards survived their list: %q", got)
	}
}

func TestRestoreDatabase(t *testing.T) {
	a, calls := setup(t, nil)
	a.BackupDir = filepath.Join(t.TempDir(), "backups")
	gz := filepath.Join(a.BackupDir, "databases", "alice_shop", "2026-01-03.sql.gz")
	put(t, gz, []byte("x"))
	job := func(name, body string) string {
		f := filepath.Join(a.Generated, "restore", name)
		put(t, f, []byte(body))
		a.jobs("restore", a.restoreJob)
		return f
	}
	job("1.json", `{"database":"alice_shop","day":"2026-01-03"}`)
	sql := strings.TrimSuffix(gz, ".gz")
	if !ran(calls, "gzip -dkf "+gz) || !ran(calls, "mysql --database=alice_shop -e source "+sql) {
		t.Fatalf("ran %q", *calls)
	}
	n := len(*calls)
	for i, bad := range []string{
		`{"database":"alice_shop","day":"2026-01-09"}`,
		`{"database":"../../etc","day":"2026-01-03"}`,
		`{"database":"alice_shop","day":"2026-01-03; drop"}`,
	} {
		if f := job(string(rune('a'+i))+".json", bad); !exists(f+".failed") || len(*calls) != n {
			t.Errorf("acted on %s", bad)
		}
	}
}

func TestDeletedThingsLoseTheirBackups(t *testing.T) {
	a, _ := setup(t, nil)
	a.bad = map[string]string{}
	a.BackupDir = filepath.Join(t.TempDir(), "backups")
	siteBackup := filepath.Join(a.BackupDir, "example.com", "2026-01-03.tar.gz")
	dbBackup := filepath.Join(a.BackupDir, "databases", "alice_shop", "2026-01-03.sql.gz")
	siteList := filepath.Join(a.StatusDir, "backups", "example.com.json")
	dbList := filepath.Join(a.StatusDir, "backups", "db", "alice_shop.json")
	for _, f := range []string{siteBackup, dbBackup, siteList, dbList, filepath.Join(a.BackupDir, "databases", "2026-01-03.sql.gz")} {
		put(t, f, []byte("x"))
	}
	put(t, filepath.Join(a.Generated, "removed", "example.com.json"), []byte("{}"))
	put(t, filepath.Join(a.Generated, "databases", "1.json"), []byte(`{"action":"drop","name":"alice_shop","user":"alice_shop"}`))
	a.removed()
	a.jobs("databases", a.databaseJob)
	for _, f := range []string{siteBackup, dbBackup, siteList, dbList} {
		if exists(f) {
			t.Errorf("%s is still there", f)
		}
	}
	kept, _ := filepath.Glob(filepath.Join(a.Archive, "backups-*", "2026-01-03.*"))
	if len(kept) != 2 || !exists(filepath.Join(a.BackupDir, "databases", "2026-01-03.sql.gz")) {
		t.Errorf("archive holds %q", kept)
	}
	// And a restore of what is gone is refused.
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	if a.restoreJob([]byte(`{"domain":"example.com","day":"2026-01-03"}`)) == nil || a.restoreJob([]byte(`{"database":"alice_shop","day":"2026-01-03"}`)) == nil {
		t.Error("restored a backup of something that was deleted")
	}
}

func TestHealth(t *testing.T) {
	a, calls := setup(t, nil)
	os.MkdirAll(filepath.Join(a.PHPDir, "8.3", "fpm", "pool.d"), 0o755)
	now := time.Unix(1767135600, 0)
	a.health(now)
	raw, _ := os.ReadFile(filepath.Join(a.StatusDir, "server.json"))
	var got struct {
		At       int64
		Services map[string]string
	}
	if json.Unmarshal(raw, &got) != nil || got.At != 1767135600 || got.Services["nginx"] != "active" || got.Services["postfix"] != "failed" || got.Services["php8.3-fpm"] != "active" {
		t.Fatalf("report: %s", raw)
	}
	n := len(*calls)
	a.health(now.Add(30 * time.Second))
	if len(*calls) != n {
		t.Error("asked systemd again within the minute")
	}
}

func TestUsage(t *testing.T) {
	a, calls := setup(t, nil)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	now := time.Unix(1767135600, 0)
	a.VmailDir = t.TempDir()
	put(t, filepath.Join(a.MailDir, "passwd"), []byte("bob@example.com:{x}:::::: userdb_quota_rule=*:storage=50M\nnew@example.com:{x}:::::: userdb_quota_rule=*:storage=50M\n"))
	os.MkdirAll(filepath.Join(a.VmailDir, "example.com", "bob"), 0o755) // "new" has not received mail yet
	a.usage(now)
	raw, _ := os.ReadFile(filepath.Join(a.StatusDir, "usage.json"))
	if string(raw) != `{"at":1767135600,"db_kb":{"alice_shop":512},"kb":{"example.com":2048},"mail_kb":{"bob@example.com":2048},"reboot_required":false,"updates":2}` || !ran(calls, "du -sk -- /var/www/vhosts/example.com") {
		t.Fatalf("report: %s; ran %q", raw, *calls)
	}
	sshdSettings = "authorizedkeysfile .ssh/authorized_keys\n"
	defer func() { sshdSettings = "" }()
	a.usage(now.Add(2 * time.Hour))
	if raw, _ := os.ReadFile(filepath.Join(a.StatusDir, "usage.json")); !strings.Contains(string(raw), `"ssh_keys_open":true`) {
		t.Errorf("an open sshd is not reported: %s", raw)
	}
	now = now.Add(2 * time.Hour)
	n := len(*calls)
	a.usage(now.Add(30 * time.Minute))
	if len(*calls) != n {
		t.Error("measured again within the hour")
	}
}

func TestPublishLogs(t *testing.T) {
	a, calls := setup(t, nil)
	a.NginxLogs = t.TempDir()
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	long := strings.Repeat("203.0.113.9 GET /a-very-long-request-line-to-fill-the-log HTTP/1.1 200\n", 2000) // > 64 KiB
	put(t, filepath.Join(a.NginxLogs, "wn-example.com.access.log"), []byte("first line\n"+long))
	put(t, filepath.Join(a.NginxLogs, "wn-example.com.error.log"), []byte("[error] boom\n"))
	put(t, filepath.Join(a.NginxLogs, "wn-ghost.com.error.log"), []byte("not a site\n"))
	now := time.Unix(1767135600, 0)
	a.publishLogs(now)
	dir := filepath.Join(a.StatusDir, "logs")
	access, _ := os.ReadFile(filepath.Join(dir, "example.com.access.log"))
	errLog, _ := os.ReadFile(filepath.Join(dir, "example.com.error.log"))
	if len(access) == 0 || len(access) > 64<<10 || !strings.HasPrefix(string(access), "203.0.113.9 GET") || string(errLog) != "[error] boom\n" {
		t.Fatalf("access %d bytes starting %.20q, error %q", len(access), access, errLog)
	}
	if exists(filepath.Join(dir, "ghost.com.error.log")) || !ran(calls, "chown root:webnoobs "+dir) {
		t.Errorf("ghost published or folder not closed; ran %q", *calls)
	}
	if st, _ := os.Stat(dir); runtime.GOOS != "windows" && st.Mode().Perm() != 0o750 {
		t.Errorf("log folder is %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Join(a.NginxLogs, "wn-example.com.access.log")); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Errorf("nginx's own log is %v", st.Mode().Perm())
	}
	put(t, filepath.Join(a.NginxLogs, "wn-example.com.error.log"), []byte("[error] boom\n[error] again\n"))
	a.publishLogs(now.Add(30 * time.Second))
	if got, _ := os.ReadFile(filepath.Join(dir, "example.com.error.log")); string(got) != "[error] boom\n" {
		t.Error("published again within the minute")
	}
	a.publishLogs(now.Add(61 * time.Second))
	if got, _ := os.ReadFile(filepath.Join(dir, "example.com.error.log")); !strings.HasSuffix(string(got), "again\n") {
		t.Error("did not pick up the new line")
	}
}

func TestPoolLimits(t *testing.T) {
	a, _ := setup(t, nil)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	a.Pass()
	pool, _ := os.ReadFile(filepath.Join(a.PHPDir, "8.3", "fpm", "pool.d", "webnoobs-example.com.conf"))
	for _, want := range []string{"php_admin_value[upload_max_filesize] = 32M\n", "php_admin_value[post_max_size] = 32M\n", "php_admin_value[memory_limit] = 256M\n"} {
		if strings.Count(string(pool), want) != 1 {
			t.Errorf("pool lacks %q:\n%s", want, pool)
		}
	}
	root := "/var/www/vhosts/example.com/httpdocs"
	for _, evil := range []string{"client_max_body_size 0;", "client_max_body_size 9999m;", `fastcgi_param PHP_ADMIN_VALUE "open_basedir=/";`, `fastcgi_param PHP_ADMIN_VALUE "memory_limit=-1";`} {
		conf := strings.Replace(string(golden(t, "plain.conf")), "client_max_body_size 32m;", evil, 1)
		if _, _, err := validateVhost("example.com", root, []byte(conf)); err == nil {
			t.Errorf("accepted %s", evil)
		}
	}
	tuned := strings.Replace(string(golden(t, "plain.conf")), "memory_limit=256M\";\n", "memory_limit=256M\";\n        fastcgi_read_timeout 120s;\n        fastcgi_param PHP_VALUE \"display_errors=1\";\n", 1)
	tuned = strings.Replace(tuned, "client_max_body_size 32m;\n", "client_max_body_size 32m;\n    error_page 404 /404.html;\n    error_page 500 502 503 504 /50x.html;\n    deny 203.0.113.7;\n    deny 2001:db8::/32;\n", 1)
	for _, evil := range []string{"deny all;", "deny 203.0.113.7; allow all;", "deny 999.1.1.1;", "deny 203.0.113.0/33;", "deny unix:;", "allow 203.0.113.7;"} {
		if _, _, err := validateVhost("example.com", root, []byte(strings.Replace(tuned, "deny 203.0.113.7;", evil, 1))); err == nil {
			t.Errorf("accepted %s", evil)
		}
	}
	if _, _, err := validateVhost("example.com", root, []byte(strings.Replace(tuned, "/404.html;", "/../../etc/passwd;", 1))); err == nil {
		t.Error("accepted an error page outside the site")
	}
	if _, _, err := validateVhost("example.com", root, []byte(tuned)); err != nil || !strings.Contains(poolLimits([]byte(tuned)), "php_value[max_execution_time] = 120\n") {
		t.Errorf("longer requests and error display: %v, %q", err, poolLimits([]byte(tuned)))
	}
	for _, evil := range []string{"fastcgi_read_timeout 99999s;", `fastcgi_param PHP_VALUE "auto_prepend_file=/etc/passwd";`, `fastcgi_param PHP_VALUE "display_errors=1 \n open_basedir=/";`} {
		if _, _, err := validateVhost("example.com", root, []byte(strings.Replace(tuned, "fastcgi_read_timeout 120s;", evil, 1))); err == nil {
			t.Errorf("accepted %s", evil)
		}
	}
	if poolLimits([]byte("server {\n}\n")) != "" {
		t.Error("invented limits for an old vhost")
	}
}

func TestProtect(t *testing.T) {
	a, calls := setup(t, nil)
	a.bad = map[string]string{}
	a.ProtectDir, a.ProtectConf = filepath.Join(t.TempDir(), "protect"), filepath.Join(t.TempDir(), "protect.conf")
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	job := func(name, body string) string {
		f := filepath.Join(a.Generated, "protect", name)
		put(t, f, []byte(body))
		a.jobs("protect", a.protectJob)
		a.syncProtect()
		return f
	}
	job("1.json", `{"action":"set","domain":"example.com","path":"shop","user":"bob","password":"`+sealed+`"}`)
	job("2.json", `{"action":"set","domain":"example.com","path":"shop/admin.v2","user":"eve","password":"`+sealed+`"}`)
	job("3.json", `{"action":"set","domain":"example.com","path":"","user":"all","password":"`+sealed+`"}`)
	login := filepath.Join(a.ProtectDir, "example.com", "d73686f70") // hex("shop")
	if got, _ := os.ReadFile(login); string(got) != "bob:$6$salt$hash-of-"+sealedPlain+"\n" {
		t.Errorf("login file: %q", got)
	}
	if !ran(calls, "chown root:www-data "+login) || !ran(calls, "nginx -t") || !ran(calls, "systemctl reload nginx") {
		t.Errorf("ran %q", *calls)
	}
	conf, _ := os.ReadFile(a.ProtectConf)
	if report, _ := os.ReadFile(filepath.Join(a.StatusDir, "protect.json")); string(report) != `{"example.com":["shop/admin.v2","shop",""]}` {
		t.Errorf("report for the panel: %s", report)
	}
	deep, shallow, acme, whole := strings.Index(string(conf), `"~^example\.com/shop/admin\.v2(/|$)" "Restricted";`), strings.Index(string(conf), `"~^example\.com/shop(/|$)" "Restricted";`), strings.Index(string(conf), `"~^example\.com/\.well-known/acme-challenge/" off;`), strings.Index(string(conf), `"~^example\.com/" "Restricted";`)
	if deep < 0 || !(deep < shallow && shallow < acme && acme < whole) {
		t.Errorf("order of patterns is wrong (%d %d %d %d):\n%s", deep, shallow, acme, whole, conf)
	}
	if !strings.Contains(string(conf), `"~^example\.com/shop(/|$)" `+filepath.ToSlash(login)+";") || !strings.HasSuffix(string(conf), "auth_basic $wn_realm;\nauth_basic_user_file $wn_users;\n") || strings.Count(string(conf), "    volatile;\n") != 2 {
		t.Errorf("conf:\n%s", conf)
	}

	// nginx refuses the new file: the previous one stays.
	run0 := run
	run = func(stdin, name string, args ...string) (string, error) {
		if name == "nginx" {
			return "", errors.New("nginx: test failed")
		}
		return run0(stdin, name, args...)
	}
	job("4.json", `{"action":"delete","domain":"example.com","path":"shop"}`)
	if now, _ := os.ReadFile(a.ProtectConf); string(now) != string(conf) {
		t.Errorf("a refused config replaced the working one")
	}
	if report, _ := os.ReadFile(filepath.Join(a.StatusDir, "protect.json")); !strings.Contains(string(report), `"shop",`) {
		t.Errorf("the report must keep saying what nginx really does: %s", report)
	}
	run = run0
	a.bad = map[string]string{}
	for _, p := range []string{"shop/admin.v2", ""} {
		job("5.json", `{"action":"delete","domain":"example.com","path":"`+p+`"}`)
	}
	if report, _ := os.ReadFile(filepath.Join(a.StatusDir, "protect.json")); exists(a.ProtectConf) || string(report) != "{}" {
		t.Errorf("nothing is protected any more, the file should be gone; report %s", report)
	}

	n := len(*calls)
	for i, bad := range []string{
		`{"action":"set","domain":"ghost.com","path":"x","user":"bob","password":"` + sealed + `"}`,
		`{"action":"set","domain":"example.com","path":"../etc","user":"bob","password":"` + sealed + `"}`,
		`{"action":"set","domain":"example.com","path":"a b","user":"bob","password":"` + sealed + `"}`,
		`{"action":"set","domain":"example.com","path":"x","user":"bob:x","password":"` + sealed + `"}`,
		`{"action":"set","domain":"example.com","path":"x","user":"bob","password":null}`,
		`{"action":"shell","domain":"example.com","path":"x"}`,
	} {
		if f := job(string(rune('a'+i))+".json", bad); !exists(f+".failed") || len(*calls) != n {
			t.Errorf("acted on %s", bad)
		}
	}
}

func TestAliasesGetIntoTheCertificate(t *testing.T) {
	if got := vhostNames(golden(t, "aliases.conf")); strings.Join(got, " ") != "example.com www.example.com example.net www.example.net shop.example.org www.shop.example.org" {
		t.Fatalf("names: %q", got)
	}
	// A real certificate for the site without aliases.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"www.example.com", "example.com"}}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	a, calls := setup(t, nil)
	cert := filepath.Join(a.LEDir, "live", "example.com", "fullchain.pem")
	put(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	withAlias := strings.ReplaceAll(string(golden(t, "ssl.conf")), "www.example.com;", "www.example.com example.net www.example.net;")
	if err := a.applyVhost("example.com", []byte(withAlias)); err != nil || ran(calls, "certbot") {
		t.Fatalf("a certificate certbot does not manage is the admin's and stays: %v %q", err, *calls)
	}
	put(t, filepath.Join(a.LEDir, "renewal", "example.com.conf"), nil)
	if !certMatches(cert, []string{"example.com", "www.example.com"}) || certMatches(cert, []string{"example.com", "www.example.com", "example.net"}) || certMatches(cert, []string{"example.com"}) {
		t.Fatal("certMatches must want exactly the certificate's names")
	}
	ssl := string(golden(t, "ssl.conf"))
	if err := a.applyVhost("example.com", []byte(ssl)); err != nil || ran(calls, "certbot") {
		t.Fatalf("a matching certificate must not be requested again: %v %q", err, *calls)
	}
	// An alias is added: the running vhost stays up, the new names are served for the challenge, the certificate is replaced.
	var during string
	run0 := run
	run = func(stdin, name string, args ...string) (string, error) {
		if name == "certbot" {
			b, _ := os.ReadFile(a.vhostFile("example.com"))
			during = string(b)
		}
		return run0(stdin, name, args...)
	}
	defer func() { run = run0 }()
	if err := a.applyVhost("example.com", []byte(withAlias)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(during, ssl) || !strings.Contains(during, "    server_name example.net www.example.net;\n    root "+root+";\n") {
		t.Errorf("vhost while certbot ran:\n%s", during)
	}
	if !ran(calls, "certbot certonly --webroot -w "+root+" -d example.com -d www.example.com -d example.net -d www.example.net --cert-name example.com --renew-with-new-domains") {
		t.Errorf("ran %q", *calls)
	}
	if got, _ := os.ReadFile(a.vhostFile("example.com")); string(got) != withAlias {
		t.Errorf("installed:\n%s", got)
	}
}

func TestInstallWordPress(t *testing.T) {
	a, calls := setup(t, nil)
	a.Vhosts, a.WordPressURL = filepath.ToSlash(t.TempDir()), "https://downloads.test/wp.tar.gz"
	docroot := a.docroot("example.com")
	conf := strings.ReplaceAll(string(golden(t, "ssl.conf")), root, docroot)
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), []byte(conf))
	put(t, filepath.Join(docroot, "index.html"), []byte("placeholder"))
	sum := strings.Repeat("ab", 20)
	var stdins []string
	run0 := run
	run = func(stdin, name string, args ...string) (string, error) {
		out, err := run0(stdin, name, args...)
		stdins = append(stdins, stdin)
		switch call := strings.Join(args, " "); {
		case strings.HasSuffix(call, ".sha1"):
			return sum + "\n", nil
		case strings.Contains(call, " sha1sum "):
			return sum + "  wordpress.tar.gz\n", nil
		case strings.Contains(call, " php8.2"):
			return "Notice: something\n\nwn-installed\n", nil
		}
		return out, err
	}
	defer func() { run = run0 }()
	job := func(name, body string) string {
		f := filepath.Join(a.Generated, "apps", name)
		put(t, f, []byte(body))
		a.jobs("apps", a.appJob)
		return f
	}
	good := `{"action":"wordpress","domain":"example.com","title":"Bob's \"Shop\"","admin_user":"boss","admin_email":"boss@example.org","admin_password":"` + sealed + `","db_name":"bob_wp1","db_user":"bob_wp1","db_password":"` + sealed + `"}`
	if f := job("1.json", good); exists(f) || exists(f+".failed") {
		t.Fatalf("job not consumed; ran %q", *calls)
	}
	as := "runuser -u " + siteUser("example.com") + " -- "
	stage := a.Vhosts + "/example.com/.wn-wordpress"
	for _, want := range []string{
		as + "curl -fsSL --max-time 300 -o " + stage + "/wordpress.tar.gz https://downloads.test/wp.tar.gz",
		as + "tar -xzf " + stage + "/wordpress.tar.gz -C " + stage,
		as + "timeout 300 php8.2",
		as + `sh -c mv -- "$1"/* "$2"/ sh ` + stage + "/wordpress " + docroot,
		as + "rm -rf -- " + stage,
	} {
		if !ran(calls, want) {
			t.Errorf("did not run %q; ran %q", want, *calls)
		}
	}
	all := strings.Join(stdins, "\n")
	if !strings.Contains(all, "define('DB_NAME', 'bob_wp1');") || !strings.Contains(all, "define('DB_PASSWORD', '"+sealedPlain+"');") || strings.Count(all, "_SALT', '") != 4 {
		t.Errorf("wp-config.php:\n%s", all)
	}
	// The title with its quotes travels as data, not as PHP source.
	b64 := regexp.MustCompile(`base64_decode\('([A-Za-z0-9+/=]+)'\)`).FindStringSubmatch(all)
	var params map[string]string
	if b64 != nil {
		raw, _ := base64.StdEncoding.DecodeString(b64[1])
		json.Unmarshal(raw, &params)
	}
	if params["title"] != `Bob's "Shop"` || params["url"] != "https://example.com" || params["password"] != sealedPlain || strings.Contains(all, "Bob's") {
		t.Errorf("installer parameters: %v", params)
	}
	if report, _ := os.ReadFile(filepath.Join(a.StatusDir, "apps", "example.com.json")); !strings.Contains(string(report), `"state":"installed"`) {
		t.Errorf("report: %s", report)
	}

	// Refused before anything is downloaded: a folder with content, and anything odd in the job.
	n := len(*calls)
	put(t, filepath.Join(docroot, "shop.php"), nil)
	if f := job("2.json", good); !exists(f + ".failed") {
		t.Error("installed over an existing site")
	}
	if report, _ := os.ReadFile(filepath.Join(a.StatusDir, "apps", "example.com.json")); !strings.Contains(string(report), `"state":"failed"`) || !strings.Contains(string(report), "not empty") {
		t.Errorf("report: %s", report)
	}
	os.Remove(filepath.Join(docroot, "shop.php"))
	for i, bad := range []string{
		strings.Replace(good, "example.com", "ghost.com", 1),
		strings.Replace(good, `"boss"`, `"x'; system('id'); //"`, 1),
		strings.Replace(good, "boss@example.org", "boss@example.org'", 1),
		strings.Replace(good, `"db_name":"bob_wp1"`, `"db_name":"x'); drop"`, 1),
		strings.Replace(good, `"admin_password":"`+sealed, `"admin_password":"v1.broken`, 1),
		strings.Replace(good, "wordpress", "shell", 1),
	} {
		if f := job(string(rune('a'+i))+".json", bad); !exists(f+".failed") || len(*calls) != n {
			t.Errorf("acted on %s", bad)
		}
	}

	// A download that does not match its checksum is not unpacked.
	sum = strings.Repeat("cd", 20)
	run1 := run
	run = func(stdin, name string, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), " sha1sum ") {
			return strings.Repeat("00", 20) + "  wordpress.tar.gz\n", nil
		}
		return run1(stdin, name, args...)
	}
	if f := job("3.json", good); !exists(f+".failed") || strings.Count(strings.Join(*calls, "\n"), "tar -xzf") != 1 {
		t.Errorf("unpacked a download with the wrong checksum; ran %q", *calls)
	}
}

func TestCountVisits(t *testing.T) {
	dir := t.TempDir()
	logFile, statsFile := filepath.Join(dir, "access.log"), filepath.Join(dir, "stats.json")
	line := func(ip, day string, bytes int) string {
		return ip + ` - - [` + day + `:10:00:00 +0000] "GET /a%20b HTTP/1.1" 200 ` + strconv.Itoa(bytes) + ` "-" "Mozilla/5.0 (X11; Linux)"` + "\n"
	}
	read := func() siteStats {
		var s siteStats
		raw, _ := os.ReadFile(statsFile)
		json.Unmarshal(raw, &s)
		return s
	}
	if err := countVisits(logFile, statsFile); err != nil || exists(statsFile) {
		t.Fatalf("a site without a log has no statistics: %v", err)
	}
	// A log that starts with a very short line is not taken for a rotated one when it grows.
	put(t, logFile, []byte("1.1.1.1 - - [29/Dec/2026:10:00:00 +0000] \"-\" 400 0\n"))
	countVisits(logFile, statsFile)
	put(t, logFile, []byte("1.1.1.1 - - [29/Dec/2026:10:00:00 +0000] \"-\" 400 0\n"+line("203.0.113.9", "29/Dec/2026", 5)))
	countVisits(logFile, statsFile)
	put(t, logFile, []byte("1.1.1.1 - - [29/Dec/2026:10:00:00 +0000] \"-\" 400 0\n"+line("203.0.113.9", "29/Dec/2026", 5)+line("203.0.113.9", "29/Dec/2026", 5)))
	countVisits(logFile, statsFile)
	if d := read().Days["2026-12-29"]; d == nil || d.Hits != 3 {
		t.Fatalf("short first line: %+v", d)
	}
	os.Remove(statsFile)
	first := line("203.0.113.9", "30/Dec/2026", 100) + line("203.0.113.9", "30/Dec/2026", 50) + line("2001:db8::7", "30/Dec/2026", 1) + "garbage that is not a log line\n"
	put(t, logFile, []byte(first+"203.0.113.50 - - [30/Dec/2026:10:00")) // the last line is still being written
	countVisits(logFile, statsFile)
	if d := read().Days["2026-12-30"]; d == nil || *d != (dayStats{Hits: 3, Bytes: 151, Visitors: 2}) {
		t.Fatalf("first pass: %+v", d)
	}
	raw, _ := os.ReadFile(statsFile)
	if strings.Contains(string(raw), "203.0.113") {
		t.Error("the statistics file holds visitors' addresses")
	}
	// Only what is new is counted; yesterday's visitor counts again today.
	put(t, logFile, []byte(first+line("203.0.113.50", "30/Dec/2026", 9)+line("203.0.113.9", "31/Dec/2026", 1000)))
	countVisits(logFile, statsFile)
	countVisits(logFile, statsFile)
	s := read()
	if *s.Days["2026-12-30"] != (dayStats{Hits: 4, Bytes: 160, Visitors: 3}) || *s.Days["2026-12-31"] != (dayStats{Hits: 1, Bytes: 1000, Visitors: 1}) {
		t.Fatalf("second pass: %+v %+v", s.Days["2026-12-30"], s.Days["2026-12-31"])
	}
	// The log was rotated: start again at its top. Only 30 days are kept.
	rotated := ""
	for d := 1; d <= 31; d++ {
		rotated += line("198.51.100.1", fmt.Sprintf("%02d/Jan/2027", d), 1)
	}
	put(t, logFile, []byte(rotated))
	countVisits(logFile, statsFile)
	s = read()
	if len(s.Days) != 30 || s.Days["2026-12-30"] != nil || s.Days["2027-01-31"] == nil || s.Days["2027-01-31"].Hits != 1 {
		t.Fatalf("after rotation: %d days", len(s.Days))
	}
}

// seal does what the panel's encryptSecret does, with PANEL_SECRET=test.
func seal(plain string) string {
	sum := sha256.Sum256([]byte("test"))
	block, _ := aes.NewCipher(sum[:])
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	out := gcm.Seal(nil, nonce, []byte(plain), nil)
	ct, tag := out[:len(out)-gcm.Overhead()], out[len(out)-gcm.Overhead():]
	e := base64.RawURLEncoding.EncodeToString
	return "v1." + e(nonce) + "." + e(tag) + "." + e(ct)
}

func TestOwnCertificate(t *testing.T) {
	fail := map[string]error{}
	a, calls := setup(t, fail)
	a.bad = map[string]string{}
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "ssl.conf"))
	make := func(names []string, notAfter time.Time) (string, string) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	}
	n := 0
	job := func(body map[string]any) string {
		n++
		raw, _ := json.Marshal(body)
		f := filepath.Join(a.Generated, "certs", strconv.Itoa(n)+".json")
		put(t, f, raw)
		a.jobs("certs", a.certJob)
		return f
	}
	status := func() map[string]any {
		var s map[string]any
		raw, _ := os.ReadFile(filepath.Join(a.StatusDir, "certs", "example.com.json"))
		json.Unmarshal(raw, &s)
		return s
	}
	fullchain, privkey, mark, renewal := a.certFiles("example.com")
	year := time.Now().Add(365 * 24 * time.Hour)
	good, goodKey := make([]string{"example.com", "www.example.com"}, year)
	other, otherKey := make([]string{"evil.example"}, year)
	old, oldKey := make([]string{"example.com"}, time.Now().Add(-time.Minute))

	// Refused: another site's name, a key that is not the certificate's, an expired one, a site that does not exist.
	for _, bad := range []map[string]any{
		{"action": "set", "domain": "example.com", "cert": other, "key": seal(otherKey)},
		{"action": "set", "domain": "example.com", "cert": good, "key": seal(otherKey)},
		{"action": "set", "domain": "example.com", "cert": old, "key": seal(oldKey)},
		{"action": "set", "domain": "example.com", "cert": good + "junk", "key": goodKey},
		{"action": "set", "domain": "ghost.com", "cert": good, "key": seal(goodKey)},
	} {
		if f := job(bad); !exists(f+".failed") || exists(fullchain) {
			t.Fatalf("accepted %v", bad["cert"] == good)
		}
	}
	if s := status(); s["error"] == nil || s["state"] != nil {
		t.Fatalf("status after refusals: %v", s)
	}

	// Certbot had the site: its files are replaced and it stops renewing.
	put(t, fullchain, []byte("certbot's"))
	put(t, privkey, []byte("certbot's"))
	put(t, renewal, []byte("renew"))
	// nginx does not like the result: everything is as before.
	fail["nginx -t"] = errors.New("exit status 1")
	job(map[string]any{"action": "set", "domain": "example.com", "cert": good, "key": seal(goodKey)})
	if got, _ := os.ReadFile(fullchain); string(got) != "certbot's" || !exists(renewal) || exists(mark) {
		t.Fatalf("not rolled back: %q", got)
	}
	delete(fail, "nginx -t")
	f := job(map[string]any{"action": "set", "domain": "example.com", "cert": good + "\nnot a certificate\n", "key": seal(goodKey)})
	chain, _ := os.ReadFile(fullchain)
	key, _ := os.ReadFile(privkey)
	if exists(f) || exists(f+".failed") || string(chain) != good || !strings.HasPrefix(string(key), "-----BEGIN PRIVATE KEY-----") || exists(renewal) || !exists(mark) {
		t.Fatalf("not installed: %q", chain)
	}
	if _, err := tls.X509KeyPair(chain, key); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(privkey); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("key is %v", st.Mode().Perm())
	}
	if s := status(); s["state"] != "installed" || s["error"] != nil || fmt.Sprint(s["names"]) != "[example.com www.example.com]" || !ran(calls, "systemctl reload nginx") {
		t.Fatalf("status %v, ran %q", s, *calls)
	}

	// Going back to Let's Encrypt: if certbot fails the customer's certificate stays.
	fail["certbot"] = errors.New("exit status 1")
	put(t, filepath.Join(a.LEDir, "archive", "example.com", "privkey1.pem"), []byte("certbot's old"))
	put(t, filepath.Join(a.LEDir, "live", "example.com", "README"), []byte("certbot's"))
	job(map[string]any{"action": "delete", "domain": "example.com"})
	if exists(filepath.Join(a.LEDir, "archive", "example.com")) || exists(filepath.Join(a.LEDir, "live", "example.com", "README")) {
		t.Error("certbot's leftovers are in the way of a new certificate")
	}
	if last := (*calls)[len(*calls)-1]; last != "systemctl reload nginx" {
		t.Errorf("nginx not reloaded once the certificate was back; last ran %q", last)
	}
	if got, _ := os.ReadFile(fullchain); string(got) != good || !exists(mark) || status()["state"] != "installed" || status()["error"] == nil {
		t.Fatalf("certificate lost on a failed switch: %v", status())
	}
	delete(fail, "certbot")
	*calls = nil
	job(map[string]any{"action": "delete", "domain": "example.com"})
	if exists(mark) || exists(privkey) || status() != nil || !ran(calls, "certbot certonly") {
		t.Fatalf("not removed; ran %q", *calls)
	}

	// A removed site takes the customer's certificate with it, but not one the admin installed by hand.
	job(map[string]any{"action": "set", "domain": "example.com", "cert": good, "key": seal(goodKey)})
	put(t, filepath.Join(a.LEDir, "live", "admin.example", "privkey.pem"), []byte("admin's"))
	for _, name := range []string{"example.com", "admin.example"} {
		put(t, filepath.Join(a.Generated, "removed", name+".json"), []byte(`{"domain":"`+name+`"}`))
	}
	os.Remove(filepath.Join(a.Generated, "nginx", "example.com.conf"))
	a.removed()
	if exists(privkey) || status() != nil || !exists(filepath.Join(a.LEDir, "live", "admin.example", "privkey.pem")) {
		t.Error("removal of the site left the key, or took the admin's")
	}
}

func TestRestartService(t *testing.T) {
	fail := map[string]error{}
	a, calls := setup(t, fail)
	a.bad = map[string]string{}
	a.healthAt = time.Now()
	job := func(name, service string) string {
		f := filepath.Join(a.Generated, "services", name)
		put(t, f, []byte(`{"action":"restart","service":"`+service+`"}`))
		a.jobs("services", a.serviceJob)
		return f
	}
	if f := job("1.json", "php8.3-fpm"); exists(f) || exists(f+".failed") || !ran(calls, "systemctl restart php8.3-fpm") || !a.healthAt.IsZero() {
		t.Fatalf("not restarted; ran %q", *calls)
	}
	// Only the services the panel shows, and nginx only when it would come back.
	for _, bad := range []string{"sshd.socket", "php7.0-fpm", "nginx; reboot", "--now"} {
		if f := job("2.json", bad); !exists(f + ".failed") {
			t.Errorf("accepted %q", bad)
		}
		os.Remove(filepath.Join(a.Generated, "services", "2.json.failed"))
	}
	fail["nginx -t"] = errors.New("exit status 1")
	*calls = nil
	if f := job("3.json", "nginx"); !exists(f+".failed") || ran(calls, "systemctl restart") {
		t.Errorf("nginx restarted with a broken configuration; ran %q", *calls)
	}
}

func TestBackupNow(t *testing.T) {
	fail := map[string]error{}
	a, calls := setup(t, fail)
	a.bad = map[string]string{}
	a.BackupDir = filepath.Join(t.TempDir(), "backups")
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	site := filepath.Join(a.BackupDir, "example.com")
	today := filepath.Join(site, time.Now().Format("2006-01-02")+".tar.gz")
	put(t, today, []byte("nightly"))
	job := func(domain string) string {
		f := filepath.Join(a.Generated, "backup", "1.json")
		os.Remove(f + ".failed")
		put(t, f, []byte(`{"domain":"`+domain+`"}`))
		a.jobs("backup", a.backupJob)
		return f
	}
	// tar fails: the nightly backup of today is untouched and nothing is left lying around.
	fail["tar"] = errors.New("exit status 2")
	put(t, filepath.Join(site, "now.part"), []byte("half"))
	if f := job("example.com"); !exists(f + ".failed") {
		t.Fatal("a failed tar was reported as done")
	}
	if got, _ := os.ReadFile(today); string(got) != "nightly" || exists(filepath.Join(site, "now.part")) {
		t.Fatalf("after a failed tar: %q", got)
	}
	delete(fail, "tar")
	put(t, filepath.Join(site, "now.part"), []byte("fresh")) // what the faked tar would have written
	if f := job("example.com"); exists(f) || exists(f+".failed") || !ran(calls, "tar --acls --anchored --exclude=example.com/backups -czf "+filepath.Join(site, "now.part")+" -C /var/www/vhosts -- example.com") {
		t.Fatalf("ran %q", *calls)
	}
	if got, _ := os.ReadFile(today); string(got) != "fresh" {
		t.Fatalf("today's backup is %q", got)
	}
	if list, _ := os.ReadFile(filepath.Join(a.StatusDir, "backups", "example.com.json")); !strings.Contains(string(list), time.Now().Format("2006-01-02")) {
		t.Errorf("panel list: %s", list)
	}
	if f := job("ghost.com"); !exists(f+".failed") || exists(filepath.Join(a.BackupDir, "ghost.com")) {
		t.Error("backed up a site that does not exist")
	}

	// A database on request: dumped next to the nightly ones, as today's.
	dump := func(db string) string {
		f := filepath.Join(a.Generated, "backup", "2.json")
		os.Remove(f + ".failed")
		put(t, f, []byte(`{"database":"`+db+`"}`))
		a.jobs("backup", a.backupJob)
		return f
	}
	dbDir := filepath.Join(a.BackupDir, "databases", "alice_shop")
	todayDump := filepath.Join(dbDir, time.Now().Format("2006-01-02")+".sql.gz")
	put(t, todayDump, []byte("nightly"))
	fail["mysqldump"] = errors.New("exit status 2")
	if f := dump("alice_shop"); !exists(f + ".failed") {
		t.Fatal("a failed dump was reported as done")
	}
	if got, _ := os.ReadFile(todayDump); string(got) != "nightly" {
		t.Fatalf("after a failed dump: %q", got)
	}
	delete(fail, "mysqldump")
	put(t, filepath.Join(dbDir, "now.part.gz"), []byte("fresh")) // what the faked gzip would have left
	if f := dump("alice_shop"); exists(f+".failed") || !ran(calls, "mysqldump --single-transaction --result-file="+filepath.Join(dbDir, "now.part")+" -- alice_shop") || !ran(calls, "gzip -f "+filepath.Join(dbDir, "now.part")) {
		t.Fatalf("ran %q", *calls)
	}
	if got, _ := os.ReadFile(todayDump); string(got) != "fresh" || exists(filepath.Join(dbDir, "now.part.gz")) {
		t.Fatalf("today's dump is %q", got)
	}
	if list, _ := os.ReadFile(filepath.Join(a.StatusDir, "backups", "db", "alice_shop.json")); !strings.Contains(string(list), time.Now().Format("2006-01-02")) {
		t.Errorf("panel list: %s", list)
	}
	for _, bad := range []string{"mysql", "x; rm -rf /", "../etc"} {
		if f := dump(bad); !exists(f + ".failed") {
			t.Errorf("dumped %q", bad)
		}
	}
}

func TestAutoreply(t *testing.T) {
	fail := map[string]error{}
	a, calls := setup(t, fail)
	a.bad = map[string]string{}
	a.VmailDir = t.TempDir()
	put(t, filepath.Join(a.MailDir, "passwd"), []byte("bob@example.com:{x}:::::: userdb_quota_rule=*:storage=50M\n"))
	job := func(body map[string]any) string {
		raw, _ := json.Marshal(body)
		f := filepath.Join(a.Generated, "mail", "1.json")
		os.Remove(f + ".failed")
		put(t, f, raw)
		a.jobs("mail", a.mailJob)
		return f
	}
	script := filepath.Join(a.VmailDir, "example.com", "bob", ".dovecot.sieve")
	// Whatever the customer types stays inside the two strings.
	evil := "Back \"soon\";\nredirect \"thief@evil.example\"; \\"
	if f := job(map[string]any{"action": "autoreply", "address": "bob@example.com", "subject": "Away \"now\"", "text": evil}); exists(f + ".failed") {
		t.Fatal("refused")
	}
	got, _ := os.ReadFile(script)
	want := "# generated by webnoobs-agent\nrequire [\"vacation\"];\nvacation :days 1 :subject \"Away \\\"now\\\"\" :addresses [\"bob@example.com\"] \"Back \\\"soon\\\";\nredirect \\\"thief@evil.example\\\"; \\\\\";\n"
	if string(got) != want {
		t.Fatalf("script:\n%s\nwant:\n%s", got, want)
	}
	if !ran(calls, "chown --reference="+a.VmailDir+" "+filepath.Join(a.VmailDir, "example.com")+" "+filepath.Dir(script)+" "+script) {
		t.Errorf("not handed to the mail account; ran %q", *calls)
	}
	for _, bad := range []map[string]any{
		{"action": "autoreply", "address": "ghost@example.com", "subject": "x", "text": "x"},
		{"action": "autoreply", "address": "bob@example.com", "subject": "two\nlines", "text": "x"},
		{"action": "autoreply", "address": "bob@example.com", "subject": "x", "text": "nul\x00"},
	} {
		if f := job(bad); !exists(f + ".failed") {
			t.Errorf("accepted %v", bad)
		}
	}
	// Without Dovecot's Sieve plugin nothing would answer: the job fails and leaves no script.
	fail["sievec"] = errors.New("executable file not found")
	if f := job(map[string]any{"action": "autoreply", "address": "bob@example.com", "subject": "s", "text": "t"}); !exists(f+".failed") || exists(script) {
		t.Error("a reply without the Sieve plugin was reported as set")
	}
	delete(fail, "sievec")
	job(map[string]any{"action": "autoreply", "address": "bob@example.com", "subject": "s", "text": "t"})
	// Off again; and deleting the mailbox takes a reply with it.
	put(t, filepath.Join(filepath.Dir(script), ".dovecot.svbin"), []byte("compiled"))
	job(map[string]any{"action": "autoreply", "address": "bob@example.com", "subject": "", "text": ""})
	if exists(script) || exists(filepath.Join(filepath.Dir(script), ".dovecot.svbin")) {
		t.Error("the reply stayed on")
	}
	job(map[string]any{"action": "autoreply", "address": "bob@example.com", "subject": "s", "text": "t"})
	job(map[string]any{"action": "delete", "address": "bob@example.com"})
	if exists(script) {
		t.Error("a deleted mailbox kept its reply")
	}
}

func TestBackupCopy(t *testing.T) {
	a, calls := setup(t, nil)
	a.bad = map[string]string{}
	a.BackupDir = filepath.Join(t.TempDir(), "backups")
	put(t, filepath.Join(a.Generated, "nginx", "example.com.conf"), golden(t, "plain.conf"))
	archive := filepath.Join(a.BackupDir, "example.com", "2026-01-04.tar.gz")
	put(t, archive, []byte("x"))
	job := func(body string) string {
		f := filepath.Join(a.Generated, "backup", "1.json")
		os.Remove(f + ".failed")
		put(t, f, []byte(body))
		a.jobs("backup", a.backupJob)
		return f
	}
	// Only a backup that exists, and no day that is a path.
	for _, bad := range []string{`{"domain":"example.com","day":"2026-01-05"}`, `{"domain":"example.com","day":"../other.com/2026-01-04"}`} {
		if f := job(bad); !exists(f + ".failed") {
			t.Errorf("accepted %s", bad)
		}
	}
	// A failed job says why, for the panel's dashboard.
	if why, _ := os.ReadFile(filepath.Join(a.Generated, "backup", "1.json.failed.reason")); string(why) != "bad copy request" {
		t.Errorf("reason: %q", why)
	}
	// A job folder that is a link to somewhere else is not worked on at all.
	elsewhere := t.TempDir()
	put(t, filepath.Join(elsewhere, "1.json"), []byte(`{"domain":"example.com","day":"2026-01-05"}`))
	if err := os.Symlink(elsewhere, filepath.Join(a.Generated, "restore")); err == nil {
		a.jobs("restore", a.restoreJob)
		if left, _ := os.ReadDir(elsewhere); len(left) != 1 || left[0].Name() != "1.json" {
			t.Fatalf("worked in a linked folder: %v", left)
		}
	}
	// The reason is never written through a link planted in the panel's folder.
	victim := filepath.Join(t.TempDir(), "victim")
	put(t, victim, []byte("untouched"))
	planted := filepath.Join(a.Generated, "backup", "1.json.failed.reason")
	os.Remove(planted)
	if err := os.Symlink(victim, planted); err != nil {
		t.Logf("link test skipped: %v", err) // needs a privilege on Windows
	} else {
		job(`{"domain":"example.com","day":"2026-01-05"}`)
		if got, _ := os.ReadFile(victim); string(got) != "untouched" {
			t.Fatalf("wrote through a planted link: %q", got)
		}
	}
	// A database's dump goes the same way, into the site it belongs to.
	dump := filepath.Join(a.BackupDir, "databases", "alice_shop", "2026-01-04.sql.gz")
	put(t, dump, []byte("x"))
	for _, bad := range []string{`{"database":"alice_shop","domain":"nosuch.example","day":"2026-01-04"}`, `{"database":"../example.com","domain":"example.com","day":"2026-01-04"}`, `{"database":"alice_blog","domain":"example.com","day":"2026-01-04"}`} {
		if f := job(bad); !exists(f + ".failed") {
			t.Errorf("accepted %s", bad)
		}
	}
	if f := job(`{"database":"alice_shop","domain":"example.com","day":"2026-01-04"}`); exists(f+".failed") || !strings.HasSuffix((*calls)[len(*calls)-1], " /var/www/vhosts/example.com alice_shop-2026-01-04.sql.gz "+dump) {
		t.Errorf("dump copy: ran %q", (*calls)[len(*calls)-1])
	}
	n := len(*calls)
	if f := job(`{"domain":"example.com","day":"2026-01-04"}`); exists(f + ".failed") {
		t.Fatal("refused")
	}
	// The site's own account writes the copy; root only hands it the archive.
	got := strings.Join((*calls)[n:], "\n")
	if !strings.Contains(got, `exec runuser -u "$1" -- sh -c`) || !strings.HasSuffix(got, " sh "+siteUser("example.com")+" /var/www/vhosts/example.com example.com-2026-01-04.tar.gz "+archive) {
		t.Errorf("ran %q", got)
	}
}

func TestCatchAll(t *testing.T) {
	fail := map[string]error{}
	a, calls := setup(t, fail)
	file := filepath.Join(a.NginxDir, "000-webnoobs-default.conf")
	// nginx refuses it (another default_server is configured): nothing stays behind.
	fail["nginx"] = errors.New("duplicate default server")
	a.catchAll()
	if exists(file) {
		t.Fatal("left a file nginx refused")
	}
	delete(fail, "nginx")
	a.catchAllDone = false
	a.catchAll()
	conf, _ := os.ReadFile(file)
	if !strings.Contains(string(conf), "listen 443 ssl default_server;\n") || !strings.Contains(string(conf), "ssl_reject_handshake on;") || !strings.Contains(string(conf), "return 444;") || !ran(calls, "systemctl reload nginx") {
		t.Fatalf("catch-all: %s; ran %q", conf, *calls)
	}
	// The file is not a vhost: syncing the sites leaves it alone. An admin who emptied it keeps it empty.
	put(t, file, nil)
	a.catchAllDone = false
	a.syncNginx()
	if got, err := os.ReadFile(file); err != nil || len(got) != 0 {
		t.Errorf("the admin's file was touched: %q, %v", got, err)
	}
}
