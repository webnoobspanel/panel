// webnoobs-agent: the one privileged component. It watches the directory the
// panel writes into, treats every file there as untrusted input, re-validates
// it and applies it to the system (nginx, PHP-FPM, certbot, MySQL, mail).
// Anything it does not know is handed to a plugin (see README.md).
package main

import (
	"bytes"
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
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Agent struct {
	Generated, Vhosts, KeyFile, NginxDir, PHPDir, LEDir, Archive, Plugins, MailDir, ACMEEmail, WebUser, PanelUser, CronDir, BackupDir, StatusDir, DKIMUser, DovecotGroup, PostfixGroup, VmailDir, NginxLogs, ProtectDir, ProtectConf, WordPressURL, SFTPKeys string
	BackupKeep                                                                                                                                                                                                                                               int

	healthAt     time.Time
	usageAt      time.Time
	catchAllDone bool
	statusClosed bool
	mailClosed   bool

	logsAt   time.Time
	bad      map[string]string // input path -> content that already failed, so a broken file is logged once
	badSince time.Time
}

// run executes a command without a shell. Tests replace it.
var run = func(stdin, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func main() {
	a := &Agent{}
	flag.StringVar(&a.Generated, "generated", "/var/lib/webnoobs/generated", "directory the panel writes into (PANEL_GENERATED_DIR)")
	flag.StringVar(&a.Vhosts, "vhosts", "/var/www/vhosts", "web root of all sites (PANEL_VHOSTS_ROOT)")
	flag.StringVar(&a.KeyFile, "key", "/var/lib/webnoobs/secret.key", "panel secret key; PANEL_SECRET in the environment wins")
	flag.StringVar(&a.NginxDir, "nginx-dir", "/etc/nginx/sites-enabled", "where vhost files are installed")
	flag.StringVar(&a.PHPDir, "php-dir", "/etc/php", "PHP config root, one directory per version")
	flag.StringVar(&a.LEDir, "letsencrypt-dir", "/etc/letsencrypt", "certbot config directory")
	flag.StringVar(&a.Archive, "archive", "/var/lib/webnoobs-agent/archive", "where removed sites are archived")
	flag.StringVar(&a.StatusDir, "status", "/var/lib/webnoobs-agent/status", "where the agent reports per site whether its config is live (PANEL_STATUS_DIR)")
	flag.StringVar(&a.Plugins, "plugins", "/etc/webnoobs/plugins", "plugin directory")
	flag.StringVar(&a.VmailDir, "vmail-dir", "/var/vmail", "where Dovecot keeps the mailboxes, as <dir>/<domain>/<user> (only measured)")
	flag.StringVar(&a.MailDir, "mail-dir", "/etc/webnoobs/mail", "where the Dovecot/Postfix maps are written")
	flag.StringVar(&a.ACMEEmail, "acme-email", "", "contact address for Let's Encrypt")
	flag.StringVar(&a.WebUser, "web-user", "www-data", "user that nginx runs as")
	flag.StringVar(&a.PanelUser, "panel-user", "webnoobs", "user that the panel runs as (its file manager writes into the sites)")
	flag.StringVar(&a.CronDir, "cron-dir", "/etc/cron.d", "where the sites' scheduled tasks are installed")
	flag.StringVar(&a.BackupDir, "backup-dir", "/var/lib/webnoobs-agent/backups", "where the nightly backups go; empty turns them off")
	flag.IntVar(&a.BackupKeep, "backup-keep", 7, "how many nightly backups to keep")
	flag.StringVar(&a.DKIMUser, "dkim-user", "opendkim", "user that must be able to read the DKIM keys; empty leaves them to root")
	flag.StringVar(&a.PostfixGroup, "postfix-group", "postfix", "group that must be able to read the lists of mailboxes and forwards; empty leaves them readable by everyone")
	flag.StringVar(&a.DovecotGroup, "dovecot-group", "dovecot", "group that must be able to read the mailbox password file; empty leaves it to root")
	flag.StringVar(&a.ProtectDir, "protect-dir", "/etc/webnoobs/protect", "where the logins of password-protected folders are kept")
	flag.StringVar(&a.SFTPKeys, "sftp-keys-dir", "/etc/webnoobs/sftp-keys", "where the public SSH keys of the sites' SFTP logins are kept, one file per account (sshd's AuthorizedKeysFile points here)")
	flag.StringVar(&a.ProtectConf, "protect-conf", "/etc/nginx/conf.d/webnoobs-protect.conf", "nginx file (http level) that switches the password protection on")
	flag.StringVar(&a.WordPressURL, "wordpress-url", "https://wordpress.org/latest.tar.gz", "what \"Install WordPress\" downloads; its SHA-1 is expected at the same address plus .sha1")
	flag.StringVar(&a.NginxLogs, "nginx-logs", "/var/log/nginx", "where nginx writes the per-site logs named in the vhosts")
	interval := flag.Duration("interval", 5*time.Second, "time between passes")
	once := flag.Bool("once", false, "run one pass and exit")
	flag.Parse()

	log.SetFlags(0) // journald adds the time
	for {
		a.Pass()
		if *once {
			return
		}
		// shortcut: polling, changes take up to -interval to apply; switch to inotify if that is too slow.
		time.Sleep(*interval)
	}
}

// sshdOpen reports whether sshd, by its own account of its settings for a site account, would read
// keys from that account's folder. The folder is the account's: PHP can write a key there.
func sshdOpen(settings string) bool {
	for _, line := range strings.Split(strings.ToLower(settings), "\n") {
		if strings.HasPrefix(line, "authorizedkeysfile ") {
			for _, f := range strings.Fields(line)[1:] {
				if f != "none" && !strings.HasPrefix(f, "/etc/") {
					return true
				}
			}
		}
	}
	return false
}

func (a *Agent) Pass() {
	// The panel's folders are read, renamed in and deleted from as root: none of them may be a link to elsewhere.
	entries, _ := os.ReadDir(a.Generated)
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			log.Printf("%s is a link: nothing is applied until it is removed", filepath.Join(a.Generated, e.Name()))
			return
		}
	}
	// A failed input is retried hourly: DNS for a certificate may resolve later.
	if a.bad == nil || time.Since(a.badSince) > time.Hour {
		a.bad, a.badSince = map[string]string{}, time.Now()
	}
	// What the agent reports names every customer's sites, mailboxes and databases: for the panel only.
	// Without the panel's group the folder stays as it is, or the panel could not read it either.
	if !a.statusClosed {
		a.statusClosed = true
		// 0755 here: the folders above stay open, and so does this one if the next step fails.
		if err := os.MkdirAll(a.StatusDir, 0o755); err != nil {
			log.Printf("status: %v", err)
		} else if _, err := run("", "chown", "root:"+a.PanelUser, a.StatusDir); err != nil {
			log.Printf("status: %v (%s stays readable for every account on the server)", err, a.StatusDir)
		} else {
			os.Chmod(a.StatusDir, 0o750)
		}
	}
	a.syncNginx()
	if !a.mailClosed {
		a.mailClosed = true
		a.closeMailLists() // lists written before this was the rule
	}
	a.syncCron()
	a.jobs("databases", a.databaseJob)
	a.jobs("mail", a.mailJob)
	a.syncForwards()
	a.syncDKIM()
	a.jobs("restore", a.restoreJob)
	a.jobs("sftp", a.sftpJob)
	a.jobs("protect", a.protectJob)
	a.jobs("apps", a.appJob)
	a.jobs("certs", a.certJob)
	a.jobs("extract", a.extractJob)
	a.jobs("services", a.serviceJob)
	a.jobs("backup", a.backupJob)
	a.removed()
	a.syncProtect()
	a.pluginJobs()
	a.backup(time.Now())
	a.health(time.Now())
	a.usage(time.Now())
	a.publishLogs(time.Now())
}

// health tells the panel once a minute that the agent is alive and which of
// the services it depends on are running, for the admin's dashboard.
func (a *Agent) health(now time.Time) {
	if now.Sub(a.healthAt) < time.Minute {
		return
	}
	a.healthAt = now
	services := map[string]string{}
	for _, name := range a.serviceNames() {
		out, _ := run("", "systemctl", "is-active", name) // exits non-zero for anything but "active"; the word is what counts
		state, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		if state == "" {
			state = "unknown"
		}
		services[name] = state
	}
	raw, _ := json.Marshal(map[string]any{"at": now.Unix(), "services": services})
	if err := writeAtomic(filepath.Join(a.StatusDir, "server.json"), raw, 0o644); err != nil {
		log.Printf("status: %v", err)
	}
}

// serviceNames are the services the panel shows and may restart.
func (a *Agent) serviceNames() []string {
	names := []string{"nginx", "mariadb", "postfix", "dovecot", "opendkim", "cron", "ssh"}
	versions, _ := os.ReadDir(a.PHPDir)
	for _, v := range versions {
		if exists(filepath.Join(a.PHPDir, v.Name(), "fpm", "pool.d")) {
			names = append(names, "php"+v.Name()+"-fpm")
		}
	}
	return names
}

// extractJob unpacks an archive the customer uploaded, into the folder it lies in.
// It runs as the site's own account, so an archive reaches nothing the site's
// PHP could not reach either. Files that exist are kept.
func (a *Agent) extractJob(raw []byte) error {
	var job struct{ Domain, Path string }
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	for _, seg := range strings.Split(job.Path, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "\x00\n\\") || len(job.Path) > 1000 {
			return errors.New("not a path inside the site")
		}
	}
	file := a.docroot(job.Domain) + "/" + job.Path
	dir := file[:strings.LastIndex(file, "/")]
	var unpack []string
	switch lower := strings.ToLower(job.Path); {
	case strings.HasSuffix(lower, ".zip"):
		unpack = []string{"unzip", "-n", "-q", file, "-d", dir}
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		unpack = []string{"tar", "-xzf", file, "-C", dir, "--skip-old-files", "--no-same-owner"}
	default:
		return errors.New("not an archive the server can unpack (zip, tar.gz)")
	}
	// shortcut: stopped after five minutes, and nothing tells the customer when it is done; report to status/ if they ask.
	_, err := run("", "runuser", append([]string{"-u", siteUser(job.Domain), "--", "timeout", "300"}, unpack...)...)
	return err
}

// serviceJob restarts one of those services for an admin.
func (a *Agent) serviceJob(raw []byte) error {
	var job struct{ Action, Service string }
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if job.Action != "restart" || !slices.Contains(a.serviceNames(), job.Service) {
		return fmt.Errorf("cannot %q %q", job.Action, job.Service)
	}
	// nginx does not come back with a broken configuration, and every site would be down.
	if job.Service == "nginx" {
		if _, err := run("", "nginx", "-t"); err != nil {
			return fmt.Errorf("nginx not restarted, its configuration has an error: %v", err)
		}
	}
	_, err := run("", "systemctl", "restart", job.Service)
	a.healthAt = time.Time{} // the panel sees the new state after this pass
	return err
}

// usage measures once an hour how much disk each site takes, for the panel.
// du only reads, and does not follow the symlinks a customer may have placed.
func (a *Agent) usage(now time.Time) {
	if now.Sub(a.usageAt) < time.Hour {
		return
	}
	a.usageAt = now
	kb := map[string]int64{}
	sites, _ := filepath.Glob(filepath.Join(a.Generated, "nginx", "*.conf"))
	for _, f := range sites {
		name := strings.TrimSuffix(filepath.Base(f), ".conf")
		if !validHostname(name) {
			continue
		}
		out, err := run("", "du", "-sk", "--", a.Vhosts+"/"+name)
		if n, perr := strconv.ParseInt(strings.Split(strings.TrimSpace(out)+"\t", "\t")[0], 10, 64); err == nil && perr == nil {
			kb[name] = n
		}
	}
	report := map[string]any{"at": now.Unix(), "kb": kb}
	// What each mailbox holds, where the README's Dovecot setup keeps it.
	mailKB := map[string]int64{}
	for addr := range a.loadMailboxes() {
		local, domain, ok := strings.Cut(addr, "@")
		dir := filepath.Join(a.VmailDir, domain, local)
		if !ok || !localRe.MatchString(local) || !validHostname(domain) || !exists(dir) {
			continue
		}
		out, err := run("", "du", "-sk", "--", dir)
		if n, perr := strconv.ParseInt(strings.Split(strings.TrimSpace(out)+"\t", "\t")[0], 10, 64); err == nil && perr == nil {
			mailKB[addr] = n
		}
	}
	if len(mailKB) > 0 {
		report["mail_kb"] = mailKB
	}
	// What each database holds, by MariaDB's own count of data and indexes (an estimate for InnoDB).
	if out, err := run("SELECT table_schema, CEIL(SUM(data_length + index_length) / 1024) FROM information_schema.tables GROUP BY table_schema", "mysql", "-N", "-B"); err == nil {
		dbKB := map[string]int64{}
		for _, line := range strings.Split(out, "\n") {
			name, size, _ := strings.Cut(strings.TrimSpace(line), "\t")
			if n, perr := strconv.ParseInt(size, 10, 64); perr == nil && identRe.MatchString(name) {
				dbKB[name] = n
			}
		}
		if len(dbKB) > 0 {
			report["db_kb"] = dbKB
		}
	}
	// Package updates that wait, by the lists apt last fetched (its own daily timer does that). -s only simulates.
	if out, err := run("", "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade"); err == nil {
		report["updates"] = strings.Count("\n"+out, "\nInst ")
		report["reboot_required"] = exists("/var/run/reboot-required")
	}
	// The sshd wiring from the README, missing or older than its second block: said hourly until it is fixed.
	if out, err := run("", "sshd", "-T", "-C", "user=wn-000000000000,host=localhost,addr=127.0.0.1"); err == nil && sshdOpen(out) {
		log.Print("WARNING: sshd accepts SSH keys from a site's own folder, so a customer can sign in with a key of their own and forward ports. Add the block 'Match User wn-*' from the agent's README to sshd's configuration.")
		report["ssh_keys_open"] = true
	}
	raw, _ := json.Marshal(report)
	if err := writeAtomic(filepath.Join(a.StatusDir, "usage.json"), raw, 0o644); err != nil {
		log.Printf("status: %v", err)
	}
}

// tail returns the last max bytes of a file, starting at a line boundary.
func tail(file string, max int64) []byte {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	cut := st.Size() > max
	if cut {
		f.Seek(-max, io.SeekEnd)
	}
	data, _ := io.ReadAll(io.LimitReader(f, max))
	if i := bytes.IndexByte(data, '\n'); cut && i >= 0 {
		data = data[i+1:]
	}
	return data
}

// publishLogs copies the end of each site's access and error log to where the
// panel can read it, once a minute. Logs hold visitors' addresses, so the
// folder is closed to everybody but the panel's group.
func (a *Agent) publishLogs(now time.Time) {
	if now.Sub(a.logsAt) < time.Minute {
		return
	}
	dir := filepath.Join(a.StatusDir, "logs")
	if a.logsAt.IsZero() {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			log.Printf("logs: %v", err)
			return
		}
		os.Chmod(dir, 0o750)
		if _, err := run("", "chown", "root:"+a.PanelUser, dir); err != nil {
			log.Printf("logs: %v (the panel cannot show logs until its group may read %s)", err, dir)
		}
	}
	a.logsAt = now
	sites, _ := filepath.Glob(filepath.Join(a.Generated, "nginx", "*.conf"))
	for _, f := range sites {
		name := strings.TrimSuffix(filepath.Base(f), ".conf")
		if !validHostname(name) {
			continue
		}
		for _, kind := range []string{"access", "error"} {
			// nginx creates its logs readable by everyone: visitors of one site are not for another site's account.
			// shortcut: a new log stays open until this runs (up to a minute), close /var/log/nginx itself if that matters.
			os.Chmod(filepath.Join(a.NginxLogs, "wn-"+name+"."+kind+".log"), 0o640)
			data := tail(filepath.Join(a.NginxLogs, "wn-"+name+"."+kind+".log"), 64<<10)
			dst := filepath.Join(dir, name+"."+kind+".log")
			if old, err := os.ReadFile(dst); (err == nil && bytes.Equal(old, data)) || (err != nil && len(data) == 0) {
				continue
			}
			if err := writeAtomic(dst, data, 0o644); err != nil {
				log.Printf("logs: %v", err)
			}
		}
		if err := countVisits(filepath.Join(a.NginxLogs, "wn-"+name+".access.log"), filepath.Join(dir, name+".stats.json")); err != nil {
			log.Printf("stats: %v", err)
		}
	}
}

// siteStats is what the panel shows as a site's statistics, plus what the
// agent needs to carry on counting where it stopped.
type siteStats struct {
	Offset  int64                `json:"offset"` // how far the access log has been read
	Head    string               `json:"head"`   // hash of the log's first bytes: another one means the log was rotated
	Days    map[string]*dayStats `json:"days"`
	SeenDay string               `json:"seen_day"`
	Seen    []string             `json:"seen"` // the day's visitors, hashed
}

type dayStats struct {
	Hits     int64 `json:"hits"`
	Bytes    int64 `json:"bytes"`
	Visitors int64 `json:"visitors"`
}

var accessRe = regexp.MustCompile(`^(\S+) \S+ \S+ \[(\d{2}/[A-Z][a-z]{2}/\d{4}):[^\]]*\] "[^"]*" \d{3} (\d+)`)

const maxSeen = 20000 // shortcut: a day's count of visitors stops here; use a sketch (HyperLogLog) if a site gets more

// countVisits reads what is new in a site's access log (nginx's default
// "combined" format) and adds it to the per-day totals, keeping 30 days.
// shortcut: the lines written between the last read and a log rotation (under a minute) are not counted.
func countVisits(logFile, statsFile string) error {
	var s siteStats
	if raw, err := os.ReadFile(statsFile); err == nil {
		json.Unmarshal(raw, &s)
	}
	if s.Days == nil {
		s.Days = map[string]*dayStats{}
	}
	f, err := os.Open(logFile)
	if err != nil {
		return nil // no visit yet
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil
	}
	first := make([]byte, 64)
	n, _ := io.ReadFull(f, first)
	sum := sha256.Sum256(first[:n])
	if head := hex.EncodeToString(sum[:8]); st.Size() < s.Offset || s.Head != "" && n == 64 && head != s.Head {
		s.Offset, s.Head = 0, head
	} else if n == 64 {
		s.Head = head
	}
	if st.Size() == s.Offset {
		return nil
	}
	if _, err := f.Seek(s.Offset, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 32<<20)) // the rest follows on the next pass
	if err != nil {
		return err
	}
	end := bytes.LastIndexByte(data, '\n') + 1 // a half-written last line waits for the next pass
	if end == 0 {
		return nil
	}
	seen := make(map[string]bool, len(s.Seen))
	for _, h := range s.Seen {
		seen[h] = true
	}
	for _, line := range bytes.Split(data[:end], []byte("\n")) {
		m := accessRe.FindSubmatch(line)
		if m == nil {
			continue
		}
		when, err := time.Parse("02/Jan/2006", string(m[2]))
		if err != nil {
			continue
		}
		day := when.Format("2006-01-02")
		if day != s.SeenDay {
			s.SeenDay, seen = day, map[string]bool{}
		}
		d := s.Days[day]
		if d == nil {
			d = &dayStats{}
			s.Days[day] = d
		}
		size, _ := strconv.ParseInt(string(m[3]), 10, 64)
		d.Hits++
		d.Bytes += size
		// Hashed with the day, so the file does not hold addresses and a visitor cannot be followed across days.
		sum := sha256.Sum256(append([]byte(day+" "), m[1]...))
		if h := hex.EncodeToString(sum[:6]); !seen[h] && len(seen) < maxSeen {
			seen[h] = true
			d.Visitors++
		}
	}
	s.Offset += int64(end)
	s.Seen = slices.Sorted(maps.Keys(seen))
	days := slices.Sorted(maps.Keys(s.Days))
	for len(days) > 30 {
		delete(s.Days, days[0])
		days = days[1:]
	}
	out, _ := json.Marshal(s)
	return writeAtomic(statsFile, out, 0o644)
}

// ---- validation -----------------------------------------------------------

var (
	labelRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tldRe    = regexp.MustCompile(`^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	identRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
	dbPassRe = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)
	localRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	kindRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// Same rules as the panel's hostname validator.
func validHostname(v string) bool {
	if len(v) < 4 || len(v) > 253 {
		return false
	}
	labels := strings.Split(v, ".")
	if len(labels) < 2 || !tldRe.MatchString(labels[len(labels)-1]) {
		return false
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return false
		}
	}
	return true
}

// readInput reads a file written by the panel. Symlinks and big files are refused.
func readInput(file string) ([]byte, error) {
	st, err := os.Lstat(file)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return nil, fmt.Errorf("%s: not a small regular file", file)
	}
	return os.ReadFile(file)
}

// closeMailLists takes every customer's addresses and forward targets out of
// other accounts' reach: Postfix's group reads them, nobody else. A list whose
// group cannot be set stays open, or mail would stop.
// shortcut: a rewritten list is open for the moment before this runs, write it closed from the start if that matters.
func (a *Agent) closeMailLists() {
	if a.PostfixGroup == "" {
		return
	}
	for _, m := range []string{"mailboxes", "domains", "forwards", "forward-domains"} {
		for _, file := range []string{filepath.Join(a.MailDir, m), filepath.Join(a.MailDir, m+".db")} {
			if !exists(file) {
				continue
			}
			if _, err := run("", "chown", "root:"+a.PostfixGroup, file); err != nil {
				log.Printf("mail: %v (%s stays readable for every account on the server)", err, file)
				continue
			}
			os.Chmod(file, 0o640)
		}
	}
}

func writeAtomic(file string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// failedOnce reports whether this exact content already failed, and remembers it.
func (a *Agent) failedOnce(file string, content []byte) bool {
	if prev, ok := a.bad[file]; ok && prev == string(content) {
		return true
	}
	a.bad[file] = string(content)
	return false
}

// ---- secrets --------------------------------------------------------------

// open decrypts a value sealed by the panel: v1.<iv>.<tag>.<ciphertext>, AES-256-GCM.
func (a *Agent) open(sealed string) (string, error) {
	var key []byte
	if s := os.Getenv("PANEL_SECRET"); s != "" {
		sum := sha256.Sum256([]byte(s))
		key = sum[:]
	} else {
		raw, err := os.ReadFile(a.KeyFile)
		if err != nil {
			return "", err
		}
		if key, err = base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err != nil || len(key) != 32 {
			return "", errors.New("secret key must be 32 base64-encoded bytes")
		}
	}
	p := strings.Split(sealed, ".")
	if len(p) != 4 || p[0] != "v1" {
		return "", errors.New("unknown secret format")
	}
	var b [3][]byte
	for i := range b {
		var err error
		if b[i], err = base64.RawURLEncoding.DecodeString(p[i+1]); err != nil {
			return "", err
		}
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if len(b[0]) != gcm.NonceSize() {
		return "", errors.New("bad nonce")
	}
	plain, err := gcm.Open(nil, b[0], append(b[2], b[1]...), nil)
	return string(plain), err
}

// ---- nginx, PHP-FPM, certificates -----------------------------------------

func (a *Agent) docroot(name string) string { return a.Vhosts + "/" + name + "/httpdocs" }
func (a *Agent) vhostFile(name string) string {
	return filepath.Join(a.NginxDir, "webnoobs-"+name+".conf")
}

// validateVhost accepts only the exact lines the panel's generator can emit
// for this domain. It is strict on purpose: a new directive in the panel
// template must be reviewed and added here before the agent will apply it.
func validateVhost(name, root string, conf []byte) (php string, ssl bool, err error) {
	n := regexp.QuoteMeta(name)
	limitRe := regexp.MustCompile(`^(client_max_body_size (8|32|64|128|256)m;|fastcgi_param PHP_ADMIN_VALUE "memory_limit=(128|256|512|1024)M";|fastcgi_read_timeout (60|120|300)s;|fastcgi_param PHP_VALUE "display_errors=1";)$`)
	phpRe := regexp.MustCompile(`^fastcgi_pass unix:/run/php/php([0-9]\.[0-9])-fpm-` + n + `\.sock;$`)
	// A site that sends its visitors elsewhere: an address and nothing nginx would read as more.
	redirectRe := regexp.MustCompile(`^location / \{ return 301 https?://([a-z0-9.-]+)(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?\$request_uri; \}$`)
	denyRe := regexp.MustCompile(`^deny ([0-9a-f.:]{2,45})(/[0-9]{1,3})?;$`)
	allowed := map[string]bool{}
	for _, l := range []string{
		"server {", "}", "listen 80;", "listen [::]:80;", "return 503;",
		"root " + root + ";",
		"index index.php index.html;",
		"error_page 404 /404.html;", "error_page 500 502 503 504 /50x.html;",
		"access_log /var/log/nginx/wn-" + name + ".access.log;",
		"error_log /var/log/nginx/wn-" + name + ".error.log;",
		"add_header X-Content-Type-Options nosniff always;",
		"add_header Referrer-Policy strict-origin-when-cross-origin always;",
		`location ~ /\.(?!well-known) { deny all; }`,
		"location / {",
		"try_files $uri $uri/ /index.php?$args;",
		`location ~ \.php$ {`,
		"try_files $uri =404;",
		"include fastcgi_params;",
		"fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;",
		"location /.well-known/acme-challenge/ { root " + root + "; }",
		"location / { return 301 https://$host$request_uri; }",
		"location / { return 503; }",
		// The preferred one of the site's own two names; nothing else can stand in either place.
		"if ($host = www." + name + ") { return 301 $scheme://" + name + "$request_uri; }",
		"if ($host = " + name + ") { return 301 $scheme://www." + name + "$request_uri; }",
		"listen 443 ssl;", "listen [::]:443 ssl;", "http2 on;",
		"ssl_certificate /etc/letsencrypt/live/" + name + "/fullchain.pem;",
		"ssl_certificate_key /etc/letsencrypt/live/" + name + "/privkey.pem;",
		"ssl_protocols TLSv1.2 TLSv1.3;",
		`add_header Strict-Transport-Security "max-age=31536000" always;`,
	} {
		allowed[l] = true
	}
	serverName := ""
	for i, line := range strings.Split(string(conf), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// The site's own name and its www first, then the aliases; every server block has the same line.
		if rest, ok := strings.CutPrefix(line, "server_name "+name+" www."+name); ok && strings.HasSuffix(rest, ";") {
			aliases := strings.Fields(strings.TrimSuffix(rest, ";"))
			seen, canonical := map[string]bool{name: true, "www." + name: true}, ""
			for _, alias := range aliases {
				if !validHostname(alias) || seen[alias] {
					return "", false, fmt.Errorf("line %d: bad alias %q", i+1, alias)
				}
				seen[alias] = true
				canonical += " " + alias
			}
			if serverName != "" && serverName != line || len(aliases) > 2*maxAliases || rest != canonical+";" {
				return "", false, fmt.Errorf("line %d: unexpected server_name", i+1)
			}
			serverName = line
			continue
		}
		if m := phpRe.FindStringSubmatch(line); m != nil {
			if php != "" && php != m[1] {
				return "", false, errors.New("two PHP versions in one vhost")
			}
			php = m[1]
			continue
		}
		if limitRe.MatchString(line) {
			continue
		}
		// Visitors the site turns away: one address or network per line, nothing else.
		if m := denyRe.FindStringSubmatch(line); m != nil {
			if _, _, err := net.ParseCIDR(m[1] + m[2]); (m[2] == "" && net.ParseIP(m[1]) != nil) || (m[2] != "" && err == nil) {
				continue
			}
		}
		if m := redirectRe.FindStringSubmatch(line); m != nil && validHostname(m[1]) {
			continue
		}
		if !allowed[line] {
			return "", false, fmt.Errorf("line %d is not allowed: %q", i+1, line)
		}
		if line == "listen 443 ssl;" {
			ssl = true
		}
	}
	return php, ssl, nil
}

const maxAliases = 20

var serverNameRe = regexp.MustCompile(`(?m)^\s*server_name ([a-z0-9. -]+);\r?$`)

// vhostNames lists every name a vhost answers to: the site's own, its www, and its aliases.
func vhostNames(conf []byte) []string {
	if m := serverNameRe.FindSubmatch(conf); m != nil {
		return strings.Fields(string(m[1]))
	}
	return nil
}

// certMatches reports whether the certificate is for exactly these names. More
// names would do for visitors, but renewal fails once a removed alias no longer points here.
func certMatches(file string, names []string) bool {
	raw, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return true // not something we can read (a test stand-in); nginx -t judges it
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return true
	}
	have, want := slices.Clone(cert.DNSNames), slices.Clone(names)
	slices.Sort(have)
	slices.Sort(want)
	return slices.Equal(have, want)
}

// catchAll keeps names this server does not host away from the customers' sites.
// Without it nginx answers https://<a site without HTTPS> with the first HTTPS
// site in the folder: somebody else's pages. Installed once; a file that is
// already there (even an empty one, to opt out) is the admin's and stays.
func (a *Agent) catchAll() {
	file := filepath.Join(a.NginxDir, "000-webnoobs-default.conf")
	if a.catchAllDone || exists(file) {
		a.catchAllDone = true
		return
	}
	a.catchAllDone = true
	head := "# generated by webnoobs-agent — empty this file to opt out\n"
	plain := "server {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    return 444;\n}\n"
	tls := "server {\n    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n    ssl_reject_handshake on;\n}\n"
	// Debian's own default site already takes port 80; then only HTTPS, where the wrong answer is somebody's site.
	for _, conf := range []string{head + plain + tls, head + tls} {
		if writeAtomic(file, []byte(conf), 0o644) != nil {
			break
		}
		if _, err := run("", "nginx", "-t"); err == nil {
			run("", "systemctl", "reload", "nginx")
			log.Printf("nginx: installed the catch-all for names this server does not host")
			return
		}
	}
	os.Remove(file)
	log.Printf("nginx: no catch-all installed: the configuration already has a default_server for HTTPS, or nginx is older than 1.19.4")
}

func (a *Agent) syncNginx() {
	a.catchAll()
	want := map[string]bool{}
	changed := false
	files, _ := filepath.Glob(filepath.Join(a.Generated, "nginx", "*.conf"))
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".conf")
		if !validHostname(name) {
			continue
		}
		want[name] = true
		conf, err := readInput(f)
		if err != nil {
			log.Printf("nginx: %v", err)
			continue
		}
		if old, _ := os.ReadFile(a.vhostFile(name)); string(old) == string(conf) {
			if !exists(a.statusFile(name)) { // applied by an agent that did not report yet
				a.report(name, conf, nil)
			}
			continue
		}
		if a.failedOnce(f, conf) {
			continue
		}
		if err := a.applyVhost(name, conf); err != nil {
			log.Printf("nginx: %s not applied: %v", name, err)
			a.report(name, conf, err)
			continue
		}
		a.report(name, conf, nil)
		delete(a.bad, f)
		changed = true
		log.Printf("nginx: applied %s", name)
		a.hook("domain-applied", map[string]any{"domain": name, "docroot": a.docroot(name)})
	}
	installed, _ := filepath.Glob(filepath.Join(a.NginxDir, "webnoobs-*.conf"))
	for _, f := range installed {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "webnoobs-"), ".conf")
		if !want[name] && os.Remove(f) == nil {
			changed = true
			os.Remove(a.statusFile(name))
			if err := a.setPool(name, "", "", ""); err != nil {
				log.Printf("php: %v", err)
			}
			log.Printf("nginx: removed %s", name)
		}
	}
	if changed {
		if _, err := run("", "systemctl", "reload", "nginx"); err != nil {
			log.Printf("nginx: %v", err)
		}
	}
}

// ownCertMark lies next to a certificate the customer brought through the
// panel. Certbot's certificates have a renewal file instead; one with neither
// was put there by the admin and is left alone.
const ownCertMark = "webnoobs-own"

// keep remembers files (or symlinks, as certbot makes them) and returns a
// function that puts them back as they were.
func keep(files ...string) func() {
	type was struct {
		link string
		data []byte
		mode os.FileMode
		kind int // 0 missing, 1 symlink, 2 file
	}
	old := make([]was, len(files))
	for i, f := range files {
		if st, err := os.Lstat(f); err != nil {
			continue
		} else if st.Mode()&os.ModeSymlink != 0 {
			link, _ := os.Readlink(f)
			old[i] = was{link: link, kind: 1}
		} else {
			data, _ := os.ReadFile(f)
			old[i] = was{data: data, mode: st.Mode().Perm(), kind: 2}
		}
	}
	return func() {
		for i, f := range files {
			os.Remove(f)
			switch old[i].kind {
			case 1:
				os.Symlink(old[i].link, f)
			case 2:
				writeAtomic(f, old[i].data, old[i].mode)
			}
		}
	}
}

// certJob installs a certificate the customer brought for their site, or
// removes it again so the site goes back to Let's Encrypt. What the panel
// shows comes from status/certs/<domain>.json.
// shortcut: nothing renews such a certificate; the panel warns its owner 30 days before it runs out.
func (a *Agent) certJob(raw []byte) error {
	var job struct {
		Action, Domain, Cert string
		Key                  *string
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	var report map[string]any
	var err error
	switch job.Action {
	case "set":
		report, err = a.installCert(job.Domain, job.Cert, job.Key)
	case "delete":
		err = a.dropCert(job.Domain)
	default:
		return fmt.Errorf("unknown action %q", job.Action)
	}
	statusFile := filepath.Join(a.StatusDir, "certs", job.Domain+".json")
	if err != nil {
		// What is installed stays installed, so keep saying so next to the error.
		report = map[string]any{}
		if old, rerr := os.ReadFile(statusFile); rerr == nil {
			json.Unmarshal(old, &report)
		}
		report["error"] = err.Error()
	}
	if report == nil {
		os.Remove(statusFile)
		return nil
	}
	report["at"] = time.Now().UTC().Format(time.RFC3339)
	out, _ := json.Marshal(report)
	if werr := writeAtomic(statusFile, out, 0o644); werr != nil {
		log.Printf("certs: %v", werr)
	}
	if err == nil {
		a.hook("cert-installed", map[string]any{"domain": job.Domain})
	}
	return err
}

func (a *Agent) certFiles(name string) (fullchain, privkey, mark, renewal string) {
	live := filepath.Join(a.LEDir, "live", name)
	return filepath.Join(live, "fullchain.pem"), filepath.Join(live, "privkey.pem"), filepath.Join(live, ownCertMark), filepath.Join(a.LEDir, "renewal", name+".conf")
}

func (a *Agent) installCert(name, certPEM string, sealedKey *string) (map[string]any, error) {
	if sealedKey == nil || len(certPEM) > 64<<10 {
		return nil, errors.New("bad job")
	}
	keyPEM, err := a.open(*sealedKey)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, fmt.Errorf("certificate and key cannot be read or do not belong together: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return nil, fmt.Errorf("the certificate is not for %s", name)
	}
	if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("the certificate is only valid from %s to %s", leaf.NotBefore.Format("2006-01-02"), leaf.NotAfter.Format("2006-01-02"))
	}
	if len(pair.Certificate) > 8 {
		return nil, errors.New("more than 8 certificates in the chain")
	}
	// Written out again from what was parsed: nothing but certificates and one key reaches the files nginx reads.
	var chain bytes.Buffer
	for _, der := range pair.Certificate {
		pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	fullchain, privkey, mark, renewal := a.certFiles(name)
	undo := keep(fullchain, privkey, mark, renewal)
	os.Remove(fullchain) // certbot's are symlinks; write files of our own instead of through them
	os.Remove(privkey)
	err = writeAtomic(privkey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	if err == nil {
		err = writeAtomic(fullchain, chain.Bytes(), 0o644)
	}
	if err == nil {
		err = writeAtomic(mark, nil, 0o644)
	}
	if err == nil {
		os.Remove(renewal) // certbot must not renew over it
		_, err = run("", "nginx", "-t")
	}
	if err != nil {
		undo()
		// The customer reads this message; what nginx printed may name other sites.
		log.Printf("certs: %s: %v", name, err)
		return nil, errors.New("the server could not install the certificate; its log has the reason")
	}
	if _, err := run("", "systemctl", "reload", "nginx"); err != nil {
		log.Printf("certs: %v", err)
	}
	return map[string]any{"state": "installed", "names": leaf.DNSNames, "not_after": leaf.NotAfter.UTC().Format(time.RFC3339), "issuer": leaf.Issuer.CommonName}, nil
}

// dropCert removes the customer's certificate. A site served over HTTPS gets
// one from Let's Encrypt in the same step; if that fails theirs stays.
func (a *Agent) dropCert(name string) error {
	fullchain, privkey, mark, renewal := a.certFiles(name)
	if !exists(mark) {
		return nil
	}
	undo := keep(fullchain, privkey, mark)
	// Also what certbot left from before the customer's certificate: it refuses to issue into a folder that exists.
	os.RemoveAll(filepath.Dir(fullchain))
	os.RemoveAll(filepath.Join(a.LEDir, "archive", name))
	conf, err := readInput(filepath.Join(a.Generated, "nginx", name+".conf"))
	if err == nil {
		if _, ssl, verr := validateVhost(name, a.docroot(name), conf); verr == nil && ssl {
			err = a.applyVhost(name, conf)
		}
	}
	if err != nil {
		if !exists(renewal) {
			undo()
			// The failed attempt left nginx serving the site without HTTPS; the files are back, so is the vhost.
			run("", "systemctl", "reload", "nginx")
		}
		log.Printf("certs: %s: %v", name, err)
		return errors.New("Let's Encrypt gave no certificate, so yours stays; the server's log has the reason")
	}
	if _, err := run("", "systemctl", "reload", "nginx"); err != nil {
		log.Printf("certs: %v", err)
	}
	return nil
}

func (a *Agent) statusFile(name string) string { return filepath.Join(a.StatusDir, name+".json") }

// report tells the panel what became of a vhost, so people see "live" or the
// reason it is not, instead of guessing. "config" names the exact file this is
// about; the panel shows "waiting" when it has written a newer one since.
// The directory must not be writable by the panel user: root writes here.
func (a *Agent) report(name string, conf []byte, problem error) {
	sum := sha256.Sum256(conf)
	status := map[string]string{"state": "applied", "config": hex.EncodeToString(sum[:]), "at": time.Now().UTC().Format(time.RFC3339)}
	if problem != nil {
		status["state"], status["message"] = "failed", problem.Error()
	}
	raw, _ := json.Marshal(status)
	if err := writeAtomic(a.statusFile(name), raw, 0o644); err != nil {
		log.Printf("status: %v", err)
	}
}

func (a *Agent) applyVhost(name string, conf []byte) error {
	php, ssl, err := validateVhost(name, a.docroot(name), conf)
	if err != nil {
		return err
	}
	dst := a.vhostFile(name)
	old, _ := os.ReadFile(dst)
	restore := func() {
		if old == nil {
			os.Remove(dst)
		} else {
			writeAtomic(dst, old, 0o644)
		}
	}
	install := func(c []byte) error {
		if err := writeAtomic(dst, c, 0o644); err != nil {
			return err
		}
		if _, err := run("", "nginx", "-t"); err != nil {
			restore()
			return err
		}
		return nil
	}

	names := vhostNames(conf)
	// A certificate without certbot's renewal file was put there by the admin: it is theirs to keep right.
	ours := exists(filepath.Join(a.LEDir, "renewal", name+".conf"))
	if certFile := filepath.Join(a.LEDir, "live", name, "fullchain.pem"); ssl && (!exists(certFile) || ours && !certMatches(certFile, names)) {
		// The real vhost cannot load without its certificate, so serve the
		// docroot over plain HTTP for the ACME challenge first. If there is a
		// certificate already (an alias came or went), the running vhost stays
		// and only the names it does not serve yet are added for the challenge.
		boot, missing := "", names
		if exists(certFile) {
			boot = string(old)
			missing = slices.DeleteFunc(slices.Clone(names), func(n string) bool { return slices.Contains(vhostNames(old), n) })
		}
		if len(missing) > 0 {
			boot += fmt.Sprintf("server {\n    listen 80;\n    listen [::]:80;\n    server_name %s;\n    root %s;\n}\n", strings.Join(missing, " "), a.docroot(name))
			if err := install([]byte(boot)); err != nil {
				return err
			}
			run("", "systemctl", "reload", "nginx")
		}
		args := []string{"certonly", "--webroot", "-w", a.docroot(name)}
		for _, n := range names {
			args = append(args, "-d", n)
		}
		args = append(args, "--cert-name", name, "--renew-with-new-domains", "-n", "--agree-tos", "--config-dir", a.LEDir)
		if a.ACMEEmail != "" {
			args = append(args, "-m", a.ACMEEmail)
		} else {
			args = append(args, "--register-unsafely-without-email")
		}
		if _, err := run("", "certbot", args...); err != nil {
			restore()
			run("", "systemctl", "reload", "nginx")
			return err
		}
	}
	user, err := a.ensureSiteUser(name)
	if err != nil {
		return err
	}
	if err := a.setPool(name, php, user, poolLimits(conf)); err != nil {
		return err
	}
	return install(conf)
}

// siteUser is the Unix account a site's PHP runs as: one per domain, so one
// customer's code cannot read another customer's files.
func siteUser(name string) string {
	sum := sha256.Sum256([]byte(name)) // domain names are longer than Linux allows for user names
	return "wn-" + hex.EncodeToString(sum[:6])
}

// ensureSiteUser creates the site's account and hands it the site's folder.
// The panel's file manager and nginx get in through ACLs, so no service has
// to be restarted to pick up a new group. Needs the acl package.
func (a *Agent) ensureSiteUser(name string) (string, error) {
	user, site := siteUser(name), a.Vhosts+"/"+name
	if _, err := run("", "id", "-u", user); err != nil {
		if _, err := run("", "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", site, "--shell", "/usr/sbin/nologin", user); err != nil {
			return "", err
		}
	}
	// The folder is handed over while it is not the account's yet: a new site
	// holds only what the panel put there. Once it is, root never walks the
	// tree again, because from then on a customer can fill it.
	if owner, _ := run("", "stat", "-c", "%U", site); strings.TrimSpace(owner) == user {
		return user, nil
	}
	acl := "u:" + a.PanelUser + ":rwX,u:" + a.WebUser + ":rX"
	for _, c := range [][]string{
		// -h / -P: never follow a symlink.
		{"chmod", "750", site},
		{"setfacl", "-RP", "-m", acl, site},
		{"setfacl", "-RP", "-d", "-m", acl + ",u:" + user + ":rwX", site},
		// Last, because the owner is what marks the handover as done: a failure before this is retried.
		{"chown", "-hR", user + ":" + user, site},
	} {
		if _, err := run("", c[0], c[1:]...); err != nil {
			return "", err
		}
	}
	return user, nil
}

var (
	uploadRe = regexp.MustCompile(`(?m)^\s*client_max_body_size ([0-9]+)m;$`)
	memoryRe = regexp.MustCompile(`(?m)^\s*fastcgi_param PHP_ADMIN_VALUE "memory_limit=([0-9]+)M";$`)
	timeRe   = regexp.MustCompile(`(?m)^\s*fastcgi_read_timeout ([0-9]+)s;$`)
)

// poolLimits reads the site's limits from its (already validated) vhost, so
// PHP accepts what nginx lets through. A vhost from an older panel has none.
func poolLimits(conf []byte) string {
	out := ""
	if m := uploadRe.FindSubmatch(conf); m != nil {
		out += fmt.Sprintf("php_admin_value[upload_max_filesize] = %sM\nphp_admin_value[post_max_size] = %sM\n", m[1], m[1])
	}
	if m := memoryRe.FindSubmatch(conf); m != nil {
		out += fmt.Sprintf("php_admin_value[memory_limit] = %sM\n", m[1])
	}
	// nginx waits this long for PHP, so PHP may work this long.
	if m := timeRe.FindSubmatch(conf); m != nil {
		// php_value, not admin: an application may still ask for more or less (WordPress does for updates).
		out += fmt.Sprintf("php_value[max_execution_time] = %s\n", m[1])
	}
	return out
}

// setPool makes sure the site has a PHP-FPM pool for exactly one version
// (or none when php is ""), and reloads the services it touched.
func (a *Agent) setPool(name, php, user, limits string) error {
	if php != "" && !exists(filepath.Join(a.PHPDir, php, "fpm", "pool.d")) {
		return fmt.Errorf("PHP %s is not installed", php)
	}
	versions, _ := os.ReadDir(a.PHPDir)
	for _, v := range versions {
		file := filepath.Join(a.PHPDir, v.Name(), "fpm", "pool.d", "webnoobs-"+name+".conf")
		if v.Name() != php {
			if os.Remove(file) != nil {
				continue // there was no pool for this version
			}
		} else {
			pool := fmt.Sprintf(`; generated by webnoobs-agent
[%s]
user = %s
group = %s
listen = /run/php/php%s-fpm-%s.sock
listen.owner = %s
listen.group = %s
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 30s
php_admin_value[open_basedir] = %s/%s/:/tmp/
%s`, name, user, user, php, name, a.WebUser, a.WebUser, a.Vhosts, name, limits)
			if old, _ := os.ReadFile(file); string(old) == pool {
				continue
			}
			if err := writeAtomic(file, []byte(pool), 0o644); err != nil {
				return err
			}
		}
		if _, err := run("", "systemctl", "reload", "php"+v.Name()+"-fpm"); err != nil {
			return err
		}
	}
	return nil
}

// ---- jobs -----------------------------------------------------------------

// jobs runs every *.json in generated/<kind>, oldest first. A finished job is
// deleted; a failed one is renamed to *.failed so it is not retried forever.
func (a *Agent) jobs(kind string, handle func(raw []byte) error) {
	// The folder is the panel's. A link in its place would have root rename and create files somewhere else.
	if st, err := os.Lstat(filepath.Join(a.Generated, kind)); err != nil || !st.IsDir() {
		return
	}
	files, _ := filepath.Glob(filepath.Join(a.Generated, kind, "*.json"))
	sort.Strings(files)
	for _, f := range files {
		raw, err := readInput(f)
		if err == nil {
			err = handle(raw)
		}
		if err != nil {
			log.Printf("%s: %s failed: %v", kind, filepath.Base(f), err)
			os.Rename(f, f+".failed")
			// Why, for the admin's dashboard in the panel. The log has the same line.
			reason := err.Error()
			if len(reason) > 500 {
				reason = reason[:500]
			}
			// The folder is the panel's: O_EXCL never writes through a link somebody put there.
			os.Remove(f + ".failed.reason")
			if out, err := os.OpenFile(f+".failed.reason", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644); err == nil {
				out.WriteString(strings.ToValidUTF8(reason, "?"))
				out.Close()
			}
			continue
		}
		os.Remove(f)
		log.Printf("%s: %s done", kind, filepath.Base(f))
	}
}

func databaseSQL(action, name, user, password string) (string, error) {
	if !identRe.MatchString(name) || !identRe.MatchString(user) {
		return "", errors.New("bad identifier")
	}
	if action != "drop" && !dbPassRe.MatchString(password) {
		return "", errors.New("bad password")
	}
	account := "'" + user + "'@'localhost'"
	switch action {
	case "create":
		// "_" is a wildcard in GRANT and would also match other databases.
		pattern := strings.ReplaceAll(name, "_", `\_`)
		return fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET utf8mb4;\n"+
			"CREATE USER IF NOT EXISTS %s IDENTIFIED BY '%s';\n"+
			"ALTER USER %s IDENTIFIED BY '%s';\n"+
			"GRANT ALL PRIVILEGES ON `%s`.* TO %s;\n", name, account, password, account, password, pattern, account), nil
	case "password":
		return fmt.Sprintf("ALTER USER %s IDENTIFIED BY '%s';\n", account, password), nil
	case "drop":
		return fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\nDROP USER IF EXISTS %s;\n", name, account), nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func (a *Agent) databaseJob(raw []byte) error {
	var job struct {
		Action, Name, User string
		Password           *string
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	password := ""
	if job.Password != nil {
		var err error
		if password, err = a.open(*job.Password); err != nil {
			return err
		}
	}
	sql, err := databaseSQL(job.Action, job.Name, job.User, password)
	if err != nil {
		return err
	}
	// Debian's root@localhost authenticates over the unix socket, so no password is stored here.
	if _, err := run(sql, "mysql", "--batch"); err != nil {
		return err
	}
	if job.Action == "drop" {
		a.retireBackups(filepath.Join("databases", job.Name), filepath.Join("db", job.Name+".json"))
	}
	a.hook("database-"+job.Action, map[string]any{"name": job.Name, "user": job.User})
	return nil
}

// ---- mail -----------------------------------------------------------------

type mailbox struct {
	hash  string
	quota int
}

func (a *Agent) loadMailboxes() map[string]mailbox {
	boxes := map[string]mailbox{}
	raw, _ := os.ReadFile(filepath.Join(a.MailDir, "passwd"))
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.SplitN(line, ":", 8)
		if len(f) != 8 {
			continue
		}
		box := mailbox{hash: f[1]}
		fmt.Sscanf(f[7], "userdb_quota_rule=*:storage=%dM", &box.quota)
		boxes[f[0]] = box
	}
	return boxes
}

// setAutoreply writes the mailbox's Sieve script: one "vacation" rule, which
// Dovecot's Sieve plugin answers with at most once a day per sender, and never
// to mailing lists or other automatic mail. An empty text removes it.
func (a *Agent) setAutoreply(local, domain, subject, text string) error {
	if a.VmailDir == "" {
		return errors.New("-vmail-dir is not set")
	}
	dir := filepath.Join(a.VmailDir, domain, local)
	script := filepath.Join(dir, ".dovecot.sieve")
	os.Remove(filepath.Join(dir, ".dovecot.svbin")) // compiled from the old script
	if text == "" {
		if err := os.Remove(script); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	oneLine := func(r rune) bool { return unicode.IsControl(r) }
	lines := func(r rune) bool { return unicode.IsControl(r) && r != '\n' }
	if len(subject) > 400 || len(text) > 8000 || !utf8.ValidString(subject) || !utf8.ValidString(text) || strings.ContainsFunc(subject, oneLine) || strings.ContainsFunc(text, lines) {
		return errors.New("bad automatic reply")
	}
	// Sieve's quoted strings end at an unescaped quote: nothing the customer types leaves the string.
	q := func(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }
	body := "# generated by webnoobs-agent\nrequire [\"vacation\"];\nvacation :days 1 :subject " + q(subject) + " :addresses [" + q(local+"@"+domain) + "] " + q(text) + ";\n"
	if err := writeAtomic(script, []byte(body), 0o600); err != nil {
		return err
	}
	// sievec comes with Dovecot's Sieve plugin. Without the plugin the mail would be
	// delivered and never answered, so the job fails where the admin sees it.
	check := script + ".check"
	_, err := run("", "sievec", script, check)
	os.Remove(check)
	if err != nil {
		os.Remove(script)
		return fmt.Errorf("Dovecot's Sieve plugin (package dovecot-sieve) is missing or refused the reply: %v", err)
	}
	// The folders may be new (no mail yet); all of it belongs to the account Dovecot delivers as.
	_, err = run("", "chown", "--reference="+a.VmailDir, filepath.Join(a.VmailDir, domain), dir, script)
	return err
}

// mailFiles renders the Dovecot passwd-file and the two Postfix maps.
func mailFiles(boxes map[string]mailbox) (passwd, mailboxes, domains string) {
	addrs := make([]string, 0, len(boxes))
	for addr := range boxes {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	seen := map[string]bool{}
	for _, addr := range addrs {
		local, domain, _ := strings.Cut(addr, "@")
		// Both spellings of the quota: Dovecot 2.3 reads the first and 2.4 the second; each ignores the other.
		passwd += fmt.Sprintf("%s:%s::::::userdb_quota_rule=*:storage=%dM userdb_quota_storage_size=%dM\n", addr, boxes[addr].hash, boxes[addr].quota, boxes[addr].quota)
		mailboxes += fmt.Sprintf("%s %s/%s/\n", addr, domain, local)
		if !seen[domain] {
			seen[domain] = true
			domains += domain + " OK\n"
		}
	}
	return
}

// syncDKIM gives every mail domain a signing key and writes the two tables
// OpenDKIM reads (see README). The public half goes to the status folder, so
// the panel can show the DNS record the customer has to add. Keys are kept
// when a domain loses its last mailbox: the DNS record may still be out there.
func (a *Agent) syncDKIM() {
	raw, _ := os.ReadFile(filepath.Join(a.MailDir, "domains"))
	keys, signing := "", ""
	for _, line := range strings.Split(string(raw), "\n") {
		domain, _, _ := strings.Cut(line, " ")
		if !validHostname(domain) {
			continue
		}
		keyFile := filepath.Join(a.MailDir, "dkim", domain+".key")
		record := filepath.Join(a.StatusDir, "dkim", domain+".txt")
		if !exists(keyFile) || !exists(record) {
			if err := a.dkimKey(keyFile, record); err != nil {
				log.Printf("dkim: %s: %v", domain, err)
				continue
			}
			log.Printf("dkim: key for %s is ready", domain)
		}
		keys += fmt.Sprintf("wn._domainkey.%s %s:wn:%s\n", domain, domain, keyFile)
		signing += fmt.Sprintf("*@%s wn._domainkey.%s\n", domain, domain)
	}
	for file, content := range map[string]string{"dkim.keytable": keys, "dkim.signingtable": signing} {
		file = filepath.Join(a.MailDir, file)
		if old, err := os.ReadFile(file); (err == nil && string(old) == content) || (err != nil && content == "") {
			continue
		}
		if err := writeAtomic(file, []byte(content), 0o644); err != nil {
			log.Printf("dkim: %v", err)
		}
	}
}

// dkimKey makes the private key if there is none yet and (re)writes the DNS record for it.
func (a *Agent) dkimKey(keyFile, record string) error {
	var key *rsa.PrivateKey
	if raw, err := os.ReadFile(keyFile); err == nil {
		block, _ := pem.Decode(raw)
		if block == nil {
			return errors.New("key file is not PEM")
		}
		if key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return err
		}
	} else {
		if key, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return err
		}
		pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		if err := writeAtomic(keyFile, pemKey, 0o600); err != nil {
			return err
		}
		if a.DKIMUser != "" {
			if _, err := run("", "chown", a.DKIMUser, keyFile); err != nil {
				log.Printf("dkim: %v (the signer cannot read the key until this is fixed)", err)
			}
		}
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	return writeAtomic(record, []byte("v=DKIM1; k=rsa; p="+base64.StdEncoding.EncodeToString(pub)), 0o644)
}

func (a *Agent) mailJob(raw []byte) error {
	var job struct {
		Action, Address string
		Password        *string
		QuotaMB         int    `json:"quota_mb"`
		Subject, Text   string // autoreply
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	local, domain, _ := strings.Cut(job.Address, "@")
	if !localRe.MatchString(local) || strings.Contains(local, "..") || !validHostname(domain) {
		return errors.New("bad address")
	}
	boxes := a.loadMailboxes()
	box, known := boxes[job.Address]
	switch job.Action {
	case "set":
		if job.Password != nil {
			password, err := a.open(*job.Password)
			if err != nil {
				return err
			}
			if password == "" || strings.ContainsAny(password, "\r\n") {
				return errors.New("bad password")
			}
			out, err := run(password+"\n", "openssl", "passwd", "-6", "-stdin")
			if err != nil {
				return err
			}
			if box.hash = "{SHA512-CRYPT}" + strings.TrimSpace(out); !strings.HasPrefix(box.hash, "{SHA512-CRYPT}$6$") || strings.Contains(box.hash, ":") {
				return errors.New("unexpected openssl output")
			}
		} else if !known {
			return errors.New("new mailbox without a password")
		}
		if job.QuotaMB < 1 || job.QuotaMB > 1<<20 {
			return errors.New("bad quota")
		}
		box.quota = job.QuotaMB
		boxes[job.Address] = box
	case "autoreply":
		if !known {
			return errors.New("no such mailbox")
		}
		return a.setAutoreply(local, domain, job.Subject, job.Text)
	case "delete":
		// The maildir stays on disk; removing mail is left to the admin.
		// Its automatic reply goes, so a mailbox made again under the name starts silent.
		if a.VmailDir != "" {
			a.setAutoreply(local, domain, "", "")
		}
		delete(boxes, job.Address)
	default:
		return fmt.Errorf("unknown action %q", job.Action)
	}
	passwd, mailboxes, domains := mailFiles(boxes)
	for file, content := range map[string]string{"passwd": passwd, "mailboxes": mailboxes, "domains": domains} {
		mode := os.FileMode(0o644)
		if file == "passwd" {
			mode = 0o640
		}
		if err := writeAtomic(filepath.Join(a.MailDir, file), []byte(content), mode); err != nil {
			return err
		}
	}
	// Dovecot 2.4 checks passwords as its own user, not as root.
	if a.DovecotGroup != "" {
		if _, err := run("", "chown", "root:"+a.DovecotGroup, filepath.Join(a.MailDir, "passwd")); err != nil {
			log.Printf("mail: %v (Dovecot cannot read the passwords until this is fixed)", err)
		}
	}
	for _, m := range []string{"mailboxes", "domains"} {
		if _, err := run("", "postmap", filepath.Join(a.MailDir, m)); err != nil {
			return err
		}
	}
	a.closeMailLists()
	a.hook("mail-"+job.Action, map[string]any{"address": job.Address})
	return nil
}

// ---- removed domains ------------------------------------------------------

func (a *Agent) removed() {
	markers, _ := filepath.Glob(filepath.Join(a.Generated, "removed", "*.json"))
	for _, m := range markers {
		name := strings.TrimSuffix(filepath.Base(m), ".json")
		if !validHostname(name) {
			continue
		}
		// The domain was added again before we got here: its files are live, keep them.
		if exists(filepath.Join(a.Generated, "nginx", name+".conf")) {
			os.Remove(m)
			continue
		}
		if a.failedOnce(m, nil) {
			continue
		}
		site := filepath.Join(a.Vhosts, name)
		if st, err := os.Lstat(site); err == nil && st.IsDir() {
			tarball := filepath.Join(a.Archive, name+"-"+time.Now().UTC().Format("20060102T150405Z")+".tar.gz")
			if err := os.MkdirAll(a.Archive, 0o700); err != nil {
				log.Printf("removed: %v", err)
				continue
			}
			if _, err := run("", "tar", "-czf", tarball, "-C", a.Vhosts, "--", name); err != nil {
				log.Printf("removed: %s kept, archive failed: %v", name, err)
				continue
			}
			if err := os.RemoveAll(site); err != nil {
				log.Printf("removed: %v", err)
				continue
			}
			log.Printf("removed: %s archived to %s", name, tarball)
		}
		a.retireBackups(name, name+".json")
		os.Remove(filepath.Join(a.StatusDir, "logs", name+".access.log"))
		os.Remove(filepath.Join(a.StatusDir, "logs", name+".error.log"))
		os.Remove(filepath.Join(a.StatusDir, "logs", name+".stats.json"))
		os.RemoveAll(filepath.Join(a.ProtectDir, name))
		os.Remove(filepath.Join(a.StatusDir, "apps", name+".json"))
		os.Remove(filepath.Join(a.SFTPKeys, siteUser(name)))
		// The next owner of the name must not be served with a key the last one holds.
		if live := filepath.Join(a.LEDir, "live", name); exists(filepath.Join(live, ownCertMark)) {
			os.RemoveAll(live)
		}
		os.Remove(filepath.Join(a.StatusDir, "certs", name+".json"))
		run("", "userdel", siteUser(name)) // fails if the site never had an account; nothing to do then
		os.Remove(m)
		delete(a.bad, m)
		a.hook("domain-removed", map[string]any{"domain": name})
	}
}

// retireBackups moves the backups of something that was deleted into the
// archive and takes them off the panel's list. Whoever gets the same domain or
// database name later must not be able to restore the previous owner's data.
func (a *Agent) retireBackups(dir, status string) {
	os.Remove(filepath.Join(a.StatusDir, "backups", status))
	src := filepath.Join(a.BackupDir, dir)
	if a.BackupDir == "" || !exists(src) {
		return
	}
	dst := filepath.Join(a.Archive, "backups-"+filepath.Base(dir)+"-"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(a.Archive, 0o700); err == nil {
		err = os.Rename(src, dst)
		if err == nil {
			return
		}
	}
	// Could not be moved (another filesystem, say): gone is safer than restorable by a stranger.
	log.Printf("backups of %s could not be archived and were deleted", dir)
	os.RemoveAll(src)
}

// ---- scheduled tasks ------------------------------------------------------

var cronScheduleRe = regexp.MustCompile(`^[0-9*/,-]{1,20}( [0-9*/,-]{1,20}){4}$`)

// cronTab turns a site's task list into a cron.d file. Each task runs as the
// site's own account in its web root, so a command can do no more than the
// site's PHP already can. Anything that could start a second line is refused.
func cronTab(user, dir string, raw []byte) (string, error) {
	var list struct {
		Jobs []struct{ Schedule, Command string }
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return "", err
	}
	if len(list.Jobs) == 0 || len(list.Jobs) > 20 {
		return "", errors.New("between 1 and 20 tasks expected")
	}
	tab := "# generated by webnoobs-agent\nSHELL=/bin/sh\nMAILTO=\"\"\n"
	for _, j := range list.Jobs {
		bad := j.Command == "" || len(j.Command) > 2000 || strings.ContainsFunc(j.Command, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '%' || r == 0x85 || r == 0x2028 || r == 0x2029 })
		if bad || !cronScheduleRe.MatchString(j.Schedule) {
			return "", fmt.Errorf("task not allowed: %q %q", j.Schedule, j.Command)
		}
		tab += fmt.Sprintf("%s %s cd %s && %s\n", j.Schedule, user, dir, j.Command)
	}
	return tab, nil
}

func (a *Agent) syncCron() {
	want := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(a.Generated, "cron", "*.json"))
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		// Only for sites that exist: the account is created with the vhost.
		if !validHostname(name) || !exists(filepath.Join(a.Generated, "nginx", name+".conf")) {
			continue
		}
		dst := filepath.Join(a.CronDir, siteUser(name)) // cron ignores file names with a dot, so not the domain
		want[dst] = true
		raw, err := readInput(f)
		if err != nil || a.failedOnce(f, raw) {
			continue
		}
		tab, err := cronTab(siteUser(name), a.docroot(name), raw)
		if err != nil {
			want[dst] = false // a list that is no longer valid must not keep running
			log.Printf("cron: %s: %v", name, err)
			continue
		}
		delete(a.bad, f)
		// A customer's commands are nobody else's to read; cron itself reads as root.
		if old, _ := os.ReadFile(dst); string(old) == tab {
			os.Chmod(dst, 0o600) // files written before this was the rule
			continue
		}
		if err := writeAtomic(dst, []byte(tab), 0o600); err != nil {
			log.Printf("cron: %v", err)
			continue
		}
		log.Printf("cron: %s has %d task(s)", name, strings.Count(tab, "\n")-3)
	}
	installed, _ := filepath.Glob(filepath.Join(a.CronDir, "wn-*"))
	for _, f := range installed {
		if !want[f] && !strings.HasSuffix(f, ".tmp") && os.Remove(f) == nil {
			log.Printf("cron: removed %s", filepath.Base(f))
		}
	}
}

// ---- mail forwards ----------------------------------------------------------

var forwardToRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}@([a-z0-9.-]{4,253})$`)

// forwardLines turns one domain's list into Postfix virtual alias lines. An
// address that is also a mailbox keeps receiving its own mail. The address "*"
// is the catch-all: everything that has no mailbox or forward of its own.
func forwardLines(domain string, raw []byte, boxes []string) (string, error) {
	isMailbox := func(addr string) bool { return slices.Contains(boxes, addr) }
	var list struct {
		Forwards []struct{ From, To string }
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return "", err
	}
	if len(list.Forwards) == 0 || len(list.Forwards) > 100 {
		return "", errors.New("between 1 and 100 forwards expected")
	}
	to := map[string][]string{}
	for _, f := range list.Forwards {
		m := forwardToRe.FindStringSubmatch(f.To)
		if (f.From != "*" && !localRe.MatchString(f.From)) || m == nil || !validHostname(m[1]) {
			return "", fmt.Errorf("bad forward %q -> %q", f.From, f.To)
		}
		to[f.From] = append(to[f.From], f.To)
	}
	locals := make([]string, 0, len(to))
	for local := range to {
		locals = append(locals, local)
	}
	sort.Strings(locals)
	out := ""
	if catchAll := to["*"]; catchAll != nil {
		// Postfix asks the catch-all for every address without a line of its own, mailboxes included.
		for _, box := range boxes {
			if local, d, _ := strings.Cut(box, "@"); d == domain && to[local] == nil {
				out += box + " " + box + "\n"
			}
		}
	}
	for _, local := range locals {
		if local == "*" {
			out += "@" + domain + " " + strings.Join(to[local], ", ") + "\n"
			continue
		}
		addr := local + "@" + domain
		if isMailbox(addr) {
			to[local] = append([]string{addr}, to[local]...)
		}
		out += addr + " " + strings.Join(to[local], ", ") + "\n"
	}
	return out, nil
}

// syncForwards rebuilds the alias table from generated/forwards/<domain>.json.
// A list that is missing, invalid or for a site that does not exist forwards nothing.
func (a *Agent) syncForwards() {
	raw, _ := os.ReadFile(filepath.Join(a.MailDir, "mailboxes"))
	var boxes []string
	for _, line := range strings.Split(string(raw), "\n") {
		if addr, _, ok := strings.Cut(line, " "); ok {
			boxes = append(boxes, addr)
		}
	}
	aliases, domains := "", ""
	files, _ := filepath.Glob(filepath.Join(a.Generated, "forwards", "*.json"))
	sort.Strings(files)
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		if !validHostname(name) || !exists(filepath.Join(a.Generated, "nginx", name+".conf")) {
			continue
		}
		raw, err := readInput(f)
		if err != nil {
			continue
		}
		lines, err := forwardLines(name, raw, boxes)
		if err != nil {
			if !a.failedOnce(f, raw) {
				log.Printf("forwards: %s: %v", name, err)
			}
			continue
		}
		delete(a.bad, f)
		aliases += lines
		domains += name + " OK\n"
	}
	changed := false
	for file, content := range map[string]string{"forwards": aliases, "forward-domains": domains} {
		file = filepath.Join(a.MailDir, file)
		if old, err := os.ReadFile(file); (err == nil && string(old) == content) || (err != nil && content == "") {
			continue
		}
		if err := writeAtomic(file, []byte(content), 0o644); err != nil {
			log.Printf("forwards: %v", err)
			return
		}
		changed = true
	}
	if !changed {
		return
	}
	defer a.closeMailLists()
	for _, m := range []string{"forwards", "forward-domains"} {
		if _, err := run("", "postmap", filepath.Join(a.MailDir, m)); err != nil {
			log.Printf("forwards: %v", err)
			return
		}
	}
	log.Printf("forwards: %d address(es)", strings.Count(aliases, "\n"))
}

// ---- backups --------------------------------------------------------------

// backup runs once a day, after 03:00: one archive per site and one dump of
// all databases, keeping the newest -backup-keep of each. Backups of a site
// that was deleted are left alone.
// shortcut: runs inside the pass, so panel changes wait while a large site is archived; give it its own timer unit if that hurts.
// shortcut: mailboxes are not included (the agent does not know where Dovecot stores them), back up the mail directory yourself.
// publishBackups tells the panel which days a site has a backup for, so it can offer them for a restore.
func (a *Agent) publishBackups(name string) {
	days := []string{}
	kept, _ := filepath.Glob(filepath.Join(a.BackupDir, name, "20*.tar.gz"))
	for _, k := range kept {
		days = append(days, strings.TrimSuffix(filepath.Base(k), ".tar.gz"))
	}
	raw, _ := json.Marshal(days)
	if err := writeAtomic(filepath.Join(a.StatusDir, "backups", name+".json"), raw, 0o644); err != nil {
		log.Printf("backup: %v", err)
	}
}

// publishDumps does the same for a database.
func (a *Agent) publishDumps(db string) {
	days := []string{}
	kept, _ := filepath.Glob(filepath.Join(a.BackupDir, "databases", db, "20*.sql.gz"))
	for _, k := range kept {
		days = append(days, strings.TrimSuffix(filepath.Base(k), ".sql.gz"))
	}
	raw, _ := json.Marshal(days)
	if err := writeAtomic(filepath.Join(a.StatusDir, "backups", "db", db+".json"), raw, 0o644); err != nil {
		log.Printf("backup: %v", err)
	}
}

// dumpNow makes today's dump of one database right now.
func (a *Agent) dumpNow(db string) error {
	switch db {
	case "mysql", "sys", "information_schema", "performance_schema":
		return errors.New("not a customer's database")
	}
	if !identRe.MatchString(db) {
		return errors.New("bad database name")
	}
	dir := filepath.Join(a.BackupDir, "databases", db)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	part := filepath.Join(dir, "now.part")
	_, err := run("", "mysqldump", "--single-transaction", "--result-file="+part, "--", db)
	if err == nil {
		_, err = run("", "gzip", "-f", part)
	}
	if err == nil {
		err = os.Rename(part+".gz", filepath.Join(dir, time.Now().Format("2006-01-02")+".sql.gz"))
	}
	os.Remove(part)
	os.Remove(part + ".gz")
	if err == nil {
		a.publishDumps(db)
	}
	return err
}

// backupJob makes today's backup of one site's files right now, for someone
// about to change the site. Today's nightly one, if there is one, is replaced
// only once the new archive is complete.
func (a *Agent) backupJob(raw []byte) error {
	var job struct{ Domain, Database, Day string }
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if a.BackupDir == "" {
		return errors.New("backups are off")
	}
	if job.Day != "" {
		// A copy for the customer to fetch over SFTP: <site>/backups/<name>-<day>.tar.gz, or .sql.gz for a database.
		if !dayRe.MatchString(job.Day) || !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
			return errors.New("bad copy request")
		}
		archive, name := filepath.Join(a.BackupDir, job.Domain, job.Day+".tar.gz"), job.Domain+"-"+job.Day+".tar.gz"
		if job.Database != "" {
			if !identRe.MatchString(job.Database) {
				return errors.New("bad database name")
			}
			archive, name = filepath.Join(a.BackupDir, "databases", job.Database, job.Day+".sql.gz"), job.Database+"-"+job.Day+".sql.gz"
		}
		if !exists(archive) {
			return errors.New("no such backup")
		}
		// Root only opens the archive; the site's account writes the copy. Whatever
		// the customer put at "backups" (a link, say) leads nowhere they could not write anyway.
		_, err := run("", "sh", "-c", `exec runuser -u "$1" -- sh -c 'umask 077; mkdir -p "$1/backups" && cat > "$1/backups/$2.part" && mv "$1/backups/$2.part" "$1/backups/$2"' sh "$2" "$3" < "$4"`,
			"sh", siteUser(job.Domain), a.Vhosts+"/"+job.Domain, name, archive)
		return err
	}
	if job.Database != "" {
		return a.dumpNow(job.Database)
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	dir := filepath.Join(a.BackupDir, job.Domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	part := filepath.Join(dir, "now.part")
	if _, err := run("", "tar", "--acls", "--anchored", "--exclude="+job.Domain+"/backups", "-czf", part, "-C", a.Vhosts, "--", job.Domain); err != nil {
		os.Remove(part)
		return err
	}
	if err := os.Rename(part, filepath.Join(dir, time.Now().Format("2006-01-02")+".tar.gz")); err != nil {
		return err
	}
	a.publishBackups(job.Domain)
	return nil
}

func (a *Agent) backup(now time.Time) {
	day := now.Format("2006-01-02")
	stamp := filepath.Join(a.BackupDir, "last-run")
	if last, _ := os.ReadFile(stamp); a.BackupDir == "" || now.Hour() < 3 || string(last) == day {
		return
	}
	// Written first: a backup that fails is logged and tried again tomorrow, not every few seconds.
	if err := writeAtomic(stamp, []byte(day), 0o600); err != nil {
		log.Printf("backup: %v", err)
		return
	}
	one := func(dir string, cmds ...[]string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			log.Printf("backup: %v", err)
			return
		}
		for _, c := range cmds {
			if _, err := run("", c[0], c[1:]...); err != nil {
				log.Printf("backup: %v", err)
				return
			}
		}
		old, _ := filepath.Glob(filepath.Join(dir, "20*"))   // named by date, so sorted oldest first
		for i := 0; i < len(old)-max(a.BackupKeep, 1); i++ { // never prune down to nothing
			os.Remove(old[i])
		}
	}
	sites, _ := filepath.Glob(filepath.Join(a.Generated, "nginx", "*.conf"))
	for _, f := range sites {
		if name := strings.TrimSuffix(filepath.Base(f), ".conf"); validHostname(name) {
			dir := filepath.Join(a.BackupDir, name)
			// --acls: the panel and nginx reach a site through ACLs, a restore must bring them back.
			// The copies of backups a customer asked for (<site>/backups) are not backed up again.
			one(dir, []string{"tar", "--acls", "--anchored", "--exclude=" + name + "/backups", "-czf", filepath.Join(dir, day+".tar.gz"), "-C", a.Vhosts, "--", name})
			a.publishBackups(name)
		}
	}
	dump := filepath.Join(a.BackupDir, "databases", day+".sql")
	one(filepath.Dir(dump),
		[]string{"mysqldump", "--single-transaction", "--all-databases", "--result-file=" + dump},
		[]string{"gzip", "-f", dump})
	// One dump per database as well, so a single one can be put back from the panel.
	names, err := run("SHOW DATABASES", "mysql", "-N", "-B")
	if err != nil {
		log.Printf("backup: %v", err)
	}
	for _, db := range strings.Fields(names) {
		switch db {
		case "mysql", "sys", "information_schema", "performance_schema":
			continue
		}
		if !identRe.MatchString(db) {
			continue
		}
		dir := filepath.Join(a.BackupDir, "databases", db)
		file := filepath.Join(dir, day+".sql")
		one(dir, []string{"mysqldump", "--single-transaction", "--result-file=" + file, "--", db}, []string{"gzip", "-f", file})
		a.publishDumps(db)
	}
	log.Printf("backup: done for %s", day)
}

// sftpGroup is what sshd matches on to allow password logins that can only do SFTP (see README).
const sftpGroup = "webnoobs-sftp"

// sftpJob gives a site's account a password and puts it in the SFTP group, or
// locks it again. The account keeps its nologin shell either way.
func (a *Agent) sftpJob(raw []byte) error {
	var job struct {
		Action, Domain string
		Password       *string
		Keys           []string
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	user := siteUser(job.Domain)
	var steps [][]string
	stdin := ""
	switch job.Action {
	case "set":
		if job.Password == nil {
			return errors.New("password missing")
		}
		password, err := a.open(*job.Password)
		if err != nil {
			return err
		}
		if !dbPassRe.MatchString(password) { // same alphabet as generated database passwords: no ":" or newline for chpasswd
			return errors.New("bad password")
		}
		stdin = user + ":" + password + "\n"
		steps = [][]string{{"groupadd", "-f", sftpGroup}, {"usermod", "-aG", sftpGroup, user}, {"chpasswd"}}
	case "keys":
		// The whole list each time. The file is root's: the account cannot add keys or options to it.
		// sshd reads it only for members of the SFTP group, so the keys work while SFTP is on.
		if len(job.Keys) > 10 {
			return errors.New("too many keys")
		}
		for _, k := range job.Keys {
			if !sshKeyRe.MatchString(k) {
				return errors.New("not a public SSH key")
			}
		}
		file := filepath.Join(a.SFTPKeys, user)
		if len(job.Keys) == 0 {
			os.Remove(file)
			return nil
		}
		return writeAtomic(file, []byte(strings.Join(job.Keys, "\n")+"\n"), 0o644)
	case "disable":
		steps = [][]string{{"passwd", "-l", user}, {"gpasswd", "-d", user, sftpGroup}}
	default:
		return fmt.Errorf("unknown action %q", job.Action)
	}
	for _, s := range steps {
		in := ""
		if s[0] == "chpasswd" {
			in = stdin
		}
		if _, err := run(in, s[0], s[1:]...); err != nil && s[0] != "gpasswd" { // gpasswd fails if it was not a member
			return err
		}
	}
	a.hook("sftp-"+job.Action, map[string]any{"domain": job.Domain, "user": user})
	return nil
}

// A key line with nothing in front of the type: no options such as command= or permitopen=.
var sshKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/]{60,1000}={0,2}( [A-Za-z0-9@._+-]{1,64})?$`)

var dayRe = regexp.MustCompile(`^20[0-9]{2}-[0-9]{2}-[0-9]{2}$`)

// restoreJob puts a site's files back as they were in a nightly backup. The
// current files are set aside first and come back if unpacking fails.
// Databases and mail are not touched.
func (a *Agent) restoreJob(raw []byte) error {
	var job struct{ Domain, Database, Day string }
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if job.Database != "" {
		return a.restoreDatabase(job.Database, job.Day)
	}
	if !validHostname(job.Domain) || !dayRe.MatchString(job.Day) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("bad restore request")
	}
	archive := filepath.Join(a.BackupDir, job.Domain, job.Day+".tar.gz")
	if a.BackupDir == "" || !exists(archive) {
		return errors.New("no such backup")
	}
	site := filepath.Join(a.Vhosts, job.Domain)
	aside := site + ".before-restore" // not a valid domain name, so it cannot collide with a site
	os.RemoveAll(aside)
	if err := os.Rename(site, aside); err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := run("", "tar", "--acls", "-xzf", archive, "-C", a.Vhosts, "--", job.Domain); err != nil {
		os.RemoveAll(site)
		os.Rename(aside, site)
		return err
	}
	os.RemoveAll(aside)
	a.hook("domain-restored", map[string]any{"domain": job.Domain, "day": job.Day})
	return nil
}

// restoreDatabase loads a database's nightly dump back into it. Tables in the
// dump are replaced; tables created since stay.
func (a *Agent) restoreDatabase(db, day string) error {
	if !identRe.MatchString(db) || !dayRe.MatchString(day) {
		return errors.New("bad restore request")
	}
	sql := filepath.Join(a.BackupDir, "databases", db, day+".sql")
	if a.BackupDir == "" || !exists(sql+".gz") {
		return errors.New("no such backup")
	}
	defer os.Remove(sql)
	if _, err := run("", "gzip", "-dkf", sql+".gz"); err != nil {
		return err
	}
	// The path holds only [a-z0-9_/.-] plus the configured backup dir, so it is safe inside the client command.
	if _, err := run("", "mysql", "--database="+db, "-e", "source "+sql); err != nil {
		return err
	}
	a.hook("database-restored", map[string]any{"name": db, "day": day})
	return nil
}

// ---- plugins --------------------------------------------------------------

// plugin runs <plugins>/<name> with the payload on stdin. Plugins run as root,
// so one that anybody but its owner can modify is refused.
func (a *Agent) plugin(name string, payload []byte) error {
	path := filepath.Join(a.Plugins, name)
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("plugin %s must be a regular file that is not group- or world-writable", name)
	}
	_, err = run(string(payload), path)
	return err
}

// hook tells an optional on-<event> plugin about something the agent just did.
func (a *Agent) hook(event string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	if err := a.plugin("on-"+event, raw); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("hook on-%s: %v", event, err)
	}
}

// pluginJobs hands generated/<kind>/*.json to the plugin named <kind>.
// ---- password-protected folders -------------------------------------------

var (
	protectPathRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$`)
	protectUserRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

func validProtectPath(p string) bool {
	return p == "" || len(p) <= 100 && protectPathRe.MatchString(p) // "" is the whole site
}

// protectJob puts a login on a folder of a site or takes it off again. Each
// folder has one file holding its login; syncProtect turns the files into nginx config.
func (a *Agent) protectJob(raw []byte) error {
	var job struct {
		Action, Domain, Path, User string
		Password                   *string
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	if !validProtectPath(job.Path) {
		return errors.New("bad path")
	}
	file := filepath.Join(a.ProtectDir, job.Domain, "d"+hex.EncodeToString([]byte(job.Path)))
	switch job.Action {
	case "set":
		if !protectUserRe.MatchString(job.User) || job.Password == nil {
			return errors.New("bad user or no password")
		}
		password, err := a.open(*job.Password)
		if err != nil {
			return err
		}
		if password == "" || strings.ContainsAny(password, "\r\n") {
			return errors.New("bad password")
		}
		out, err := run(password+"\n", "openssl", "passwd", "-6", "-stdin")
		if err != nil {
			return err
		}
		hash := strings.TrimSpace(out)
		if !strings.HasPrefix(hash, "$6$") || strings.ContainsAny(hash, ":\n") {
			return errors.New("unexpected openssl output")
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if err := writeAtomic(file, []byte(job.User+":"+hash+"\n"), 0o640); err != nil {
			return err
		}
		// nginx reads the file per request as its own user; nobody else may.
		if _, err := run("", "chown", "root:"+a.WebUser, file); err != nil {
			return err
		}
	case "delete":
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			return err
		}
	default:
		return fmt.Errorf("unknown action %q", job.Action)
	}
	a.hook("protect-"+job.Action, map[string]any{"domain": job.Domain, "path": job.Path})
	return nil
}

// protectConf is the nginx config for the login files: two maps from
// "<site>/<request path>" to the realm and the login file, used by every
// vhost because the two auth_basic lines sit at http level. "volatile" makes
// nginx look again after an internal redirect: without it a missing path in an
// open folder would hand out the protected index.php.
func protectConf(files []string) (conf string, active map[string][]string) {
	type entry struct{ domain, path, file string }
	var entries []entry
	for _, f := range files {
		domain := filepath.Base(filepath.Dir(f))
		path, err := hex.DecodeString(strings.TrimPrefix(filepath.Base(f), "d"))
		if err != nil || !validHostname(domain) || !validProtectPath(string(path)) {
			continue
		}
		entries = append(entries, entry{domain, string(path), f})
	}
	active = map[string][]string{}
	if len(entries) == 0 {
		return "", active
	}
	// nginx takes the first pattern that matches: the deeper folder has to come first.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].domain != entries[j].domain {
			return entries[i].domain < entries[j].domain
		}
		return len(entries[i].path) > len(entries[j].path)
	})
	var realm, users strings.Builder
	for _, e := range entries {
		pattern := "\"~^" + regexp.QuoteMeta(e.domain) + "/" + regexp.QuoteMeta(e.path) + "(/|$)\""
		if e.path == "" {
			// The whole site, except what Let's Encrypt has to fetch to renew the certificate.
			realm.WriteString("    \"~^" + regexp.QuoteMeta(e.domain) + "/\\.well-known/acme-challenge/\" off;\n")
			pattern = "\"~^" + regexp.QuoteMeta(e.domain) + "/\""
		}
		active[e.domain] = append(active[e.domain], e.path)
		realm.WriteString("    " + pattern + " \"Restricted\";\n")
		users.WriteString("    " + pattern + " " + filepath.ToSlash(e.file) + ";\n")
	}
	return "# generated by webnoobs-agent — do not edit\n" +
		"map $server_name$uri $wn_realm {\n    volatile;\n    default off;\n" + realm.String() + "}\n" +
		"map $server_name$uri $wn_users {\n    volatile;\n    default /dev/null;\n" + users.String() + "}\n" +
		"auth_basic $wn_realm;\nauth_basic_user_file $wn_users;\n", active
}

func (a *Agent) syncProtect() {
	files, _ := filepath.Glob(filepath.Join(a.ProtectDir, "*", "d*"))
	want, active := protectConf(files)
	have, _ := os.ReadFile(a.ProtectConf)
	// The panel shows a folder as protected only once nginx really asks for the login.
	defer func() {
		if now, _ := os.ReadFile(a.ProtectConf); string(now) != want {
			return
		}
		report, _ := json.Marshal(active)
		if old, _ := os.ReadFile(filepath.Join(a.StatusDir, "protect.json")); string(old) != string(report) {
			if err := writeAtomic(filepath.Join(a.StatusDir, "protect.json"), report, 0o644); err != nil {
				log.Printf("protect: %v", err)
			}
		}
	}()
	if string(have) == want || a.failedOnce(a.ProtectConf, []byte(want)) {
		return
	}
	put := func(content string) error {
		if content == "" {
			os.Remove(a.ProtectConf)
			return nil
		}
		return writeAtomic(a.ProtectConf, []byte(content), 0o644)
	}
	err := put(want)
	if err == nil {
		_, err = run("", "nginx", "-t")
	}
	if err != nil {
		put(string(have))
		log.Printf("protect: not applied, folders keep their previous protection: %v", err)
		return
	}
	delete(a.bad, a.ProtectConf)
	if _, err := run("", "systemctl", "reload", "nginx"); err != nil {
		log.Printf("protect: %v", err)
	}
	log.Printf("protect: %d folder(s)", strings.Count(want, "\"Restricted\""))
}

// ---- applications ---------------------------------------------------------

var (
	wpUserRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)
	wpEmailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[a-z0-9.-]{4,253}$`)
	sha1Re    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type wordPress struct {
	Domain, Title string
	AdminUser     string  `json:"admin_user"`
	AdminEmail    string  `json:"admin_email"`
	AdminPassword *string `json:"admin_password"`
	DBName        string  `json:"db_name"`
	DBUser        string  `json:"db_user"`
	DBPassword    *string `json:"db_password"`
}

// appJob installs an application into a site and tells the panel how it went.
func (a *Agent) appJob(raw []byte) error {
	var job struct {
		Action string
		wordPress
	}
	if err := json.Unmarshal(raw, &job); err != nil {
		return err
	}
	if job.Action != "wordpress" {
		return fmt.Errorf("unknown action %q", job.Action)
	}
	if !validHostname(job.Domain) || !exists(filepath.Join(a.Generated, "nginx", job.Domain+".conf")) {
		return errors.New("no such site")
	}
	err := a.installWordPress(job.wordPress)
	report := map[string]any{"app": "wordpress", "state": "installed", "at": time.Now().UTC().Format(time.RFC3339)}
	if err != nil {
		report["state"], report["message"] = "failed", err.Error()
	}
	out, _ := json.Marshal(report)
	if werr := writeAtomic(filepath.Join(a.StatusDir, "apps", job.Domain+".json"), out, 0o644); werr != nil {
		log.Printf("apps: %v", werr)
	}
	if err == nil {
		a.hook("app-installed", map[string]any{"domain": job.Domain, "app": "wordpress"})
	}
	return err
}

// installWordPress downloads WordPress, connects it to the database the panel
// created and sets up the admin account. Everything runs as the site's own
// account, in a staging folder; the files move into the web root only once the
// installation worked, so a failure leaves the site as it was.
func (a *Agent) installWordPress(w wordPress) error {
	if n := len([]rune(w.Title)); n < 1 || n > 100 || strings.ContainsFunc(w.Title, unicode.IsControl) {
		return errors.New("bad title")
	}
	if !wpUserRe.MatchString(w.AdminUser) || !wpEmailRe.MatchString(w.AdminEmail) || !identRe.MatchString(w.DBName) || !identRe.MatchString(w.DBUser) || w.AdminPassword == nil || w.DBPassword == nil {
		return errors.New("bad job")
	}
	adminPassword, err := a.open(*w.AdminPassword)
	if err != nil {
		return err
	}
	dbPassword, err := a.open(*w.DBPassword)
	if err != nil {
		return err
	}
	if !dbPassRe.MatchString(adminPassword) || !dbPassRe.MatchString(dbPassword) { // the alphabet of generated passwords: safe inside PHP quotes
		return errors.New("bad password")
	}
	root := a.docroot(w.Domain)
	conf, err := readInput(filepath.Join(a.Generated, "nginx", w.Domain+".conf"))
	if err != nil {
		return err
	}
	php, ssl, err := validateVhost(w.Domain, root, conf)
	if err != nil || php == "" {
		return errors.New("the site is suspended or its config is not valid")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != "index.html" && e.Name() != ".well-known" {
			return errors.New("the site's folder is not empty")
		}
	}
	user := siteUser(w.Domain)
	as := func(stdin string, args ...string) (string, error) {
		return run(stdin, "runuser", append([]string{"-u", user, "--"}, args...)...)
	}
	stage := a.Vhosts + "/" + w.Domain + "/.wn-wordpress"
	tarball, dir := stage+"/wordpress.tar.gz", stage+"/wordpress"
	defer as("", "rm", "-rf", "--", stage)
	for _, step := range [][]string{{"rm", "-rf", "--", stage}, {"mkdir", "-m", "700", "--", stage}, {"curl", "-fsSL", "--max-time", "300", "-o", tarball, a.WordPressURL}} {
		if _, err := as("", step...); err != nil {
			return err
		}
	}
	want, err := as("", "curl", "-fsSL", "--max-time", "60", a.WordPressURL+".sha1")
	if err != nil {
		return err
	}
	got, err := as("", "sha1sum", "--", tarball)
	if err != nil {
		return err
	}
	if want = strings.TrimSpace(want); !sha1Re.MatchString(want) || !strings.HasPrefix(got, want+" ") {
		return errors.New("the download does not match its checksum")
	}
	if _, err := as("", "tar", "-xzf", tarball, "-C", stage); err != nil {
		return err
	}
	salts := make([]byte, 8*48)
	rand.Read(salts)
	config := "<?php\n// written by webnoobs-agent\n" +
		"define('DB_NAME', '" + w.DBName + "');\ndefine('DB_USER', '" + w.DBUser + "');\ndefine('DB_PASSWORD', '" + dbPassword + "');\n" +
		"define('DB_HOST', 'localhost');\ndefine('DB_CHARSET', 'utf8mb4');\ndefine('DB_COLLATE', '');\n"
	for i, key := range []string{"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"} {
		config += "define('" + key + "', '" + base64.RawURLEncoding.EncodeToString(salts[i*48:(i+1)*48]) + "');\n"
	}
	config += "$table_prefix = 'wp_';\ndefine('WP_DEBUG', false);\nif (!defined('ABSPATH')) {\n    define('ABSPATH', __DIR__ . '/');\n}\nrequire_once ABSPATH . 'wp-settings.php';\n"
	// It holds the database password. Besides the site, only the panel and nginx get in, through the folder's ACLs like everywhere else.
	if _, err := as(config, "sh", "-c", `umask 077 && cat > "$1"`, "sh", dir+"/wp-config.php"); err != nil {
		return err
	}
	url := "http://" + w.Domain
	if ssl {
		url = "https://" + w.Domain
	}
	params, _ := json.Marshal(map[string]string{"dir": dir, "url": url, "host": w.Domain, "title": w.Title, "user": w.AdminUser, "email": w.AdminEmail, "password": adminPassword})
	// What WordPress's own installer page does, without leaving the page open for whoever finds it first.
	script := "<?php\n$p = json_decode(base64_decode('" + base64.StdEncoding.EncodeToString(params) + "'), true);\n" +
		"define('WP_INSTALLING', true);\ndefine('WP_SITEURL', $p['url']);\ndefine('WP_HOME', $p['url']);\n$_SERVER['HTTP_HOST'] = $p['host'];\n" +
		// No welcome mail: the panel shows the login, and sendmail blocks for good when the mail server is down.
		"function wp_new_blog_notification() {}\n" +
		"require $p['dir'] . '/wp-load.php';\nrequire ABSPATH . 'wp-admin/includes/upgrade.php';\n" +
		"if (is_blog_installed()) {\n    fwrite(STDERR, 'the database already holds a WordPress');\n    exit(1);\n}\n" +
		"wp_install($p['title'], $p['user'], $p['email'], true, '', $p['password']);\necho \"\\nwn-installed\\n\";\n"
	out, err := as(script, "timeout", "300", "php"+php)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "wn-installed") {
		return fmt.Errorf("the WordPress installer did not finish: %.300s", strings.TrimSpace(out))
	}
	_, err = as("", "sh", "-c", `mv -- "$1"/* "$2"/`, "sh", dir, root)
	return err
}

func (a *Agent) pluginJobs() {
	dirs, _ := os.ReadDir(a.Generated)
	for _, d := range dirs {
		kind := d.Name()
		switch kind {
		case "nginx", "databases", "mail", "removed", "cron", "restore", "sftp", "forwards", "protect", "apps", "certs", "services", "backup", "extract":
			continue
		}
		if !d.IsDir() || !kindRe.MatchString(kind) || !exists(filepath.Join(a.Plugins, kind)) {
			continue
		}
		a.jobs(kind, func(raw []byte) error {
			// A sealed top-level "password" is opened here, so plugins never need the panel key.
			var job map[string]any
			if err := json.Unmarshal(raw, &job); err != nil {
				return err
			}
			if sealed, ok := job["password"].(string); ok && strings.HasPrefix(sealed, "v1.") {
				plain, err := a.open(sealed)
				if err != nil {
					return err
				}
				job["password"] = plain
			}
			payload, _ := json.Marshal(job)
			return a.plugin(kind, payload)
		})
	}
}
