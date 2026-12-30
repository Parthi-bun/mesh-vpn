//go:build lab

package lab

import (
	"flag"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parthi-bun/mesh-vpn/lab/netlab"
)

var demo = flag.String("demo", "", "where TestDemo writes the animation for the README")

// TestDemo records the animation in the README. It shows what the programs really print, at the time
// when they do:
//
//	lab/vm.sh run go test -tags lab -count=1 -run '^TestDemo$' ./lab -demo ../docs/demo.svg
func TestDemo(t *testing.T) {
	if *demo == "" {
		t.Skip("this needs -demo FILE")
	}
	h := newHeadquarters(t)
	h.setPolicy(t, `{"from": ["laptop"], "to": ["web"], "allow": ["icmp", "tcp:22"]}`)
	home, hotspot := h.internet.Behind(t, netlab.PortRestricted), h.internet.Behind(t, netlab.CarrierGrade)
	web := h.joinFrom(t, h.internet.Join(t, netlab.PortRestricted), "web")
	laptop := &member{Host: home.Host(t), name: "laptop", state: t.TempDir()}
	t.Cleanup(func() { laptop.Try(laptop.command("down")...) })
	for _, computer := range []*netlab.Host{h.Host, laptop.Host, web.Host} {
		computer.Impair(t, "delay", accessDelay.String())
	}
	key := meshURL.FindString(h.admin(t, "invite", "laptop"))

	r := &recording{computer: laptop, home: serveSSH(t, web), start: time.Now()}
	r.comment("This laptop and a computer named web are in different homes, each behind a NAT.")
	r.answer = key
	r.run(t, "sudo meshctl up")
	r.run(t, "sudo meshctl ping -count 3 web")
	r.run(t, "sudo meshctl status")
	session := r.begin(t, "ssh "+web.ip.String()+" 'for i in {1..16}; do date +%T.%1N; sleep 0.5; done'")
	time.Sleep(4 * time.Second)
	r.comment("Now the laptop leaves home, and joins the hotspot of a phone.")
	laptop.MoveTo(t, hotspot)
	r.end(t, session)
	laptop.mustConnectDirectly(t, web, time.Second)
	r.comment("The session went on, and the new path is direct as well.")
	r.run(t, "sudo meshctl status")

	if err := os.WriteFile(*demo, []byte(r.picture()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// serveSSH runs an SSH server on a computer. It returns the home directory of a user who may log in.
func serveSSH(t *testing.T, m *member) string {
	t.Helper()
	home := t.TempDir()
	keys := filepath.Join(home, ".ssh")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "config"), []byte("StrictHostKeyChecking no\nLogLevel ERROR\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(keys, "id_ed25519") // Of both the user and the server.
	m.Run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	m.Start(t, "/usr/sbin/sshd", "-D", "-f", "/dev/null", "-h", key, "-o", "AuthorizedKeysFile="+key+".pub", "-o", "StrictModes=no", "-o", "PidFile=none")
	return home
}

// recording is what somebody sees in a terminal.
type recording struct {
	computer *member
	home     string // The user's home directory.
	answer   string // To the first question of a program.
	start    time.Time

	mu         sync.Mutex
	lines      []line
	incomplete bool // Whether a program is going to continue the last line.
}

type line struct {
	kind string // How it looks: comment, command or output.
	text string
	at   time.Duration // When it appears.
}

func (r *recording) show(kind, text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.add(kind, text)
}

// add expects mu to be held.
func (r *recording) add(kind, text string) {
	r.lines = append(r.lines, line{kind, text, time.Since(r.start)})
}

// comment explains what happens next, and leaves a moment to read it.
func (r *recording) comment(text string) {
	r.show("comment", "# "+text)
	time.Sleep(1500 * time.Millisecond)
}

// Write records output. If that stops in the middle of a line, it may be a question.
func (r *recording) Write(output []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for text := range strings.Lines(string(output)) {
		content, complete := strings.CutSuffix(text, "\n")
		if !complete && r.answer != "" {
			content, complete = content+r.answer[:40]+"...", true
			r.answer = ""
		}
		if r.incomplete {
			r.lines[len(r.lines)-1].text += content
		} else {
			r.add("output", content)
		}
		r.incomplete = !complete
	}
	return len(output), nil
}

// likeInstalled runs a command as if the programs were installed, and used the directories that they
// normally do. Nobody else sees these mounts, or the name, which sudo wants to look up.
const likeInstalled = `
	hostname localhost && mount -t tmpfs none /var/lib && mkdir /var/lib/meshvpn &&
	mount --bind "$1" /var/lib/meshvpn && mount --bind "$2" /root && mount --bind "$3" /usr/local/bin &&
	exec bash -c "$4"`

// begin shows a command, and runs it after a moment.
func (r *recording) begin(t *testing.T, command string) *exec.Cmd {
	t.Helper()
	r.show("command", command)
	time.Sleep(time.Second)
	cmd := exec.Command("ip", "netns", "exec", r.computer.Name, "unshare", "--uts", "sh", "-c", likeInstalled, "sh",
		r.computer.state, r.home, filepath.Dir(meshctl), command)
	cmd.Stdin = strings.NewReader(r.answer)
	cmd.Stdout, cmd.Stderr = r, r
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// end waits until a command is done, and leaves a moment to read what it has printed.
func (r *recording) end(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%s: %v\n%v", cmd, err, r.lines)
	}
	time.Sleep(2 * time.Second)
	r.show("output", "")
}

func (r *recording) run(t *testing.T, command string) {
	t.Helper()
	r.end(t, r.begin(t, command))
}

const (
	rows       = 24 // That fit on the screen. Older lines leave it at the top.
	lineHeight = 18
	lastLook   = 4 * time.Second // Until the animation starts again.
)

// picture turns the recording into an animated SVG. Whoever has switched animations off sees the end.
func (r *recording) picture() string {
	length := r.lines[len(r.lines)-1].at + lastLook
	columns := 0
	var appear, scroll, text strings.Builder
	for i, l := range r.lines {
		columns = max(columns, len(l.text))
		at := 100 * l.at.Seconds() / length.Seconds()
		fmt.Fprintf(&appear, "@keyframes l%d { 0%% { opacity: 0 } %.2f%% { opacity: 1 } }\n", i, at)
		fmt.Fprintf(&scroll, " %.2f%% { transform: translateY(%dpx) }", at, scrolled(i+1))
		content := strings.ReplaceAll(html.EscapeString(l.text), " ", "\u00a0") // A browser would join ordinary spaces.
		if l.kind == "command" {
			content = `<tspan class="prompt">laptop$</tspan> ` + content
		}
		fmt.Fprintf(&text, "<text y=\"%d\" class=\"%s\" style=\"animation-name: l%d\">%s</text>\n", i*lineHeight+13, l.kind, i, content)
	}
	width, height := columns*38/5, rows*lineHeight // Letters are a little wider than 0.6 of their height.
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="-20 -15 %[1]d %[2]d" width="%[1]d" height="%[2]d">
<style>
svg { font: 12.5px ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace; fill: #d1d7e0 }
.command { fill: #ffffff }
.prompt { fill: #7ee787 }
.comment { fill: #e3b341 }
text, #lines { animation: %.2[3]fs step-end infinite }
@media (prefers-reduced-motion) { text, #lines { animation: none } }
#lines { animation-name: scroll; transform: translateY(%[4]dpx) }
@keyframes scroll {%[5]s }
%[6]s</style>
<rect x="-20" y="-15" width="%[1]d" height="%[2]d" rx="8" fill="#151b23"/>
<svg width="%[7]d" height="%[8]d">
<g id="lines">
%[9]s</g>
</svg>
</svg>
`, width+40, height+30, length.Seconds(), scrolled(len(r.lines)), &scroll, &appear, width, height, &text)
}

// scrolled returns where the first line is once the screen has shown this many.
func scrolled(lines int) int { return min(0, rows-lines) * lineHeight }
