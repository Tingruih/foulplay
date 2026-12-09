package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Tingruih/foulplay/internal/fairplay/decrypt"
	"github.com/Tingruih/foulplay/internal/fairplay/retrieve"
	"github.com/Tingruih/foulplay/internal/ssh"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// Device-side paths. The keybag is kept between runs (it is device-level and
// reusable, DESIGN.md / extraction-path §5); everything else is cleaned up.
const (
	tweakDir         = "/var/jb/usr/lib/TweakInject"
	deviceDylib      = "/tmp/fp_retrieve.dylib"
	devicePlist      = "/tmp/fp_retrieve.plist"
	deviceConvert    = "/tmp/fp_convert"
	deviceKeybag     = "/tmp/fp_keybag_plain.bin"
	deviceCredential = "/tmp/fp_credential.bin"
	deviceInjectLog  = "/tmp/fp_inject.log"

	// The installed fairplayd helper. deployInject installs these two files and
	// cleanupDevice removes them, so both must name exactly the same paths: a
	// mismatch would leave the helper loaded into every later fairplayd start
	// without any error (rm -f stays silent about a missing file).
	tweakDylib = tweakDir + "/fp_retrieve.dylib"
	tweakPlist = tweakDir + "/fp_retrieve.plist"
)

// restartFairplayd restarts the FairPlay daemons so they load (or drop) the
// helper. "|| true" is there only for a daemon that is not running. Always put
// it on a line of its own: joined to earlier commands with "&&" it would also
// swallow their failures.
const restartFairplayd = "killall -TERM fairplayd.A2 fairplayd.H2 2>/dev/null || true"

// cleanupDeviceTimeout bounds the best-effort device cleanup, which runs even
// after the command's context is cancelled.
const cleanupDeviceTimeout = 30 * time.Second

// errAborted is returned when the user abandons the interactive app picker.
var errAborted = errors.New("retrieve aborted")

// deviceApp is one installed App Store app found on the device: a FairPlay
// app (it has a SINF) whose main executable and SINF were located together.
type deviceApp struct {
	Name string // the bundle directory basename, e.g. "Dcard.app"
	Exe  string // absolute path to the main executable on the device
	Sinf string // absolute path to the main executable's SINF on the device
}

//nolint:wrapcheck
func retrieveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "retrieve",
		Short: "Extract the account's FairPlay credential from the device",
		Long: `Extract the signed-in account's 16-byte FairPlay credential from a
jailbroken iOS 18 device and store it in the keychain, so "decrypt" and "get"
can run offline afterwards.

retrieve injects a helper into fairplayd, triggers a FairPlay decryption by
launching an installed App Store app, steals the plaintext keybag, and turns it
into the credential on the device. It is interactive: you choose which installed
app to use. That app MUST have been purchased and downloaded with the same Apple
ID you are signed into with "foulplay auth login", or the recovered credential
will be wrong.

The device is never rebooted; only fairplayd is restarted.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRetrieve(cmd)
		},
	}
}

//nolint:wrapcheck
func runRetrieve(cmd *cobra.Command) error {
	// Ctrl-C or SIGTERM cancels ctx instead of killing foulplay, so the
	// deferred cleanupDevice and client.Close still run: killed outright,
	// foulplay would leave the helper installed in TweakInject and its
	// temporary ssh_config behind. stop is deferred first, so it runs last: a
	// second Ctrl-C during cleanup is ignored (cleanupDeviceTimeout bounds it).
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	interactive, _ := ctx.Value(interactiveKey).(bool)
	if !interactive || !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New(`"foulplay retrieve" needs an interactive terminal: you must choose which installed App Store app to use on the device`)
	}

	// Which account are we recovering the credential for? Show it so the user
	// can pick an app that belongs to the same Apple ID.
	info, err := dependencies.AppStore.AccountInfo()
	if err != nil {
		return err
	}
	account := info.Account

	fmt.Fprintf(os.Stderr,
		"foulplay is signed in as %s.\nThe App Store app you pick on the device MUST have been purchased and downloaded\nwith this same Apple ID, or the recovered credential will be wrong.\n\n",
		account.Email)

	client, err := openDevice()
	if err != nil {
		return err
	}
	defer client.Close() //nolint:errcheck

	// Reuse an already-captured keybag when one is present: it is device-level
	// and does not need re-capturing (extraction-path §5). We still need an app
	// SINF below, but we can skip injecting fairplayd and triggering an app.
	keybagReady := false
	if exists, err := deviceFileExists(ctx, client, deviceKeybag); err != nil {
		return err
	} else if exists {
		reuse, err := promptYesNo(ctx, "A previously captured keybag was found on the device ("+deviceKeybag+"). Reuse it and skip re-triggering fairplayd?", true)
		if err != nil {
			return err
		}
		keybagReady = reuse
	}

	// Registered before the first upload so an interrupted upload is cleaned
	// up too; removing files that were never written is harmless.
	defer func() {
		if ctx.Err() != nil {
			fmt.Fprintln(os.Stderr, "Interrupted; removing the helper from the device...")
		}

		cleanupDevice(client)
	}()

	// The convert binary runs on the device in both paths.
	if err := deployConvert(ctx, client); err != nil {
		return err
	}

	if !keybagReady {
		if err := deployInject(ctx, client); err != nil {
			return err
		}
	}

	apps, err := listApps(ctx, client)
	if err != nil {
		return err
	}
	if len(apps) == 0 {
		return errors.New("no installed App Store apps with a SINF were found on the device; install an app bought with this Apple ID and try again")
	}

	// Pick an app (its SINF feeds convert; when capturing, its executable is
	// also the trigger). A capture miss loops back to the picker.
	var sinfPath string
	for {
		app, err := chooseApp(ctx, apps)
		if err != nil {
			return err
		}

		if keybagReady {
			sinfPath = app.Sinf
			break
		}

		captured, err := triggerCapture(ctx, client, app.Exe)
		if err != nil {
			return err
		}
		if captured {
			sinfPath = app.Sinf
			dependencies.Logger.Log().Str("app", app.Name).Msg("captured keybag")
			break
		}

		fmt.Fprintf(os.Stderr,
			"\nNo keybag was captured from %s: its code pages are probably already cached by\nthe kernel, so fairplayd did not decrypt it. Pick a different app you have NOT\nopened recently. Do NOT reboot the device.\n\n",
			app.Name)
	}

	// Run convert on the device and read back the credential.
	if err := runConvert(ctx, client, sinfPath); err != nil {
		return err
	}

	raw, err := client.ReadFile(ctx, deviceCredential)
	if err != nil {
		return err
	}

	credential, err := decrypt.ParseCredential(raw)
	if err != nil {
		return fmt.Errorf("device produced an invalid credential: %w", err)
	}

	if err := storeCredential(credential); err != nil {
		return err
	}

	dependencies.Logger.Log().
		Str("email", account.Email).
		Bool("success", true).
		Msg("credential stored; \"decrypt\" and \"get\" can now run offline")

	return nil
}

// openDevice builds an ssh client from ~/.foulplay/config.yaml, the same
// configuration "foulplay config" edits.
func openDevice() (*ssh.Client, error) {
	path, err := ssh.ConfigPath()
	if err != nil {
		return nil, err
	}

	config, err := ssh.LoadConfig(path)
	if err != nil {
		return nil, err
	}

	stateDirectory, err := prepareStateDirectory(dependencies.OS, dependencies.Machine.HomeDirectory())
	if err != nil {
		return nil, err
	}

	client, err := ssh.Open(config, ssh.Options{StateDirectory: stateDirectory})
	if err != nil {
		return nil, fmt.Errorf("connect to device: %w", err)
	}

	return client, nil
}

// deployConvert uploads the signed convert binary and makes it executable.
func deployConvert(ctx context.Context, client *ssh.Client) error {
	if err := client.WriteFile(ctx, deviceConvert, retrieve.Convert); err != nil {
		return fmt.Errorf("upload convert binary: %w", err)
	}

	if _, err := runScript(ctx, client, "chmod 0700 "+ssh.ShellQuote(deviceConvert)); err != nil {
		return fmt.Errorf("prepare convert binary: %w", err)
	}

	return nil
}

// deployInject installs the fairplayd helper into TweakInject and restarts
// fairplayd so the next app launch loads it. This restarts a userspace daemon
// only; it never reboots the device.
//
// Every failure names the step that failed and the device's own error, for
// example:
//
//	install fairplayd helper: copy the helper dylib to /var/jb/usr/lib/TweakInject/fp_retrieve.dylib: cp: ...: No space left on device
//
// fairplayd is restarted only after every install step succeeded.
func deployInject(ctx context.Context, client *ssh.Client) error {
	if err := client.WriteFile(ctx, deviceDylib, retrieve.InjectDylib); err != nil {
		return fmt.Errorf("install fairplayd helper: upload the helper dylib: %w", err)
	}
	if err := client.WriteFile(ctx, devicePlist, retrieve.TweakPlist); err != nil {
		return fmt.Errorf("install fairplayd helper: upload the helper filter: %w", err)
	}

	steps := installSteps()
	script := stepScript(steps) + "\n" + restartFairplayd

	if _, err := runScript(ctx, client, script); err != nil {
		return fmt.Errorf("install fairplayd helper: %w", stepError(steps, err))
	}

	return nil
}

// installSteps copies the uploaded helper into TweakInject. The uploads stay
// in /tmp until then so a partial, chunked upload never lands in the directory
// ElleKit loads from.
func installSteps() []deviceStep {
	return []deviceStep{
		{
			what:    "find the TweakInject directory",
			command: "ls -d " + ssh.ShellQuote(tweakDir) + " >/dev/null",
			hint:    "is ElleKit (tweak injection) installed and the jailbreak active?",
		},
		{
			what:    "copy the helper dylib to " + tweakDylib,
			command: "cp " + ssh.ShellQuote(deviceDylib) + " " + ssh.ShellQuote(tweakDylib),
		},
		{
			what:    "copy the helper filter to " + tweakPlist,
			command: "cp " + ssh.ShellQuote(devicePlist) + " " + ssh.ShellQuote(tweakPlist),
		},
		{
			// The uploads are 0600 (umask 077) and cp keeps that mode, but
			// fairplayd runs as mobile: ElleKit could not read a root-only
			// dylib/filter inside it, so the helper would silently never load.
			what:    "make the helper readable by fairplayd (chmod 0644)",
			command: "chmod 0644 " + ssh.ShellQuote(tweakDylib) + " " + ssh.ShellQuote(tweakPlist),
		},
	}
}

// deviceStep is one command of a device script, described for error messages.
type deviceStep struct {
	what    string // what the step does, e.g. "copy the helper dylib to ..."
	command string // shell command; must be idempotent (ssh may retry it)
	hint    string // optional likely cause, added to the error
}

// firstStepStatus is the exit status of a failure in step 0; step i exits with
// firstStepStatus+i. It stays clear of 1 and 2 (generic sh failures) and 255
// (ssh's own failure, which the ssh client retries).
const firstStepStatus = 10

// stepScript joins steps so that they run in order and the first failing step
// stops the script with its own exit status, which stepError maps back to the
// step. The failing command's stderr reaches ssh.ExitError unchanged.
func stepScript(steps []deviceStep) string {
	lines := make([]string, len(steps))

	for i, step := range steps {
		lines[i] = fmt.Sprintf("{ %s; } || exit %d", step.command, firstStepStatus+i)
	}

	return strings.Join(lines, "\n")
}

// stepError turns the failure of a stepScript into "<what>: <device error>
// (<hint>)". Errors that no step produced (ssh failures, timeouts) are
// returned unchanged.
func stepError(steps []deviceStep, err error) error {
	var exitErr *ssh.ExitError
	if !errors.As(err, &exitErr) {
		return err
	}

	index := exitErr.Code - firstStepStatus
	if index < 0 || index >= len(steps) {
		return err
	}

	return &stepFailure{step: steps[index], cause: exitErr}
}

// stepFailure is a failed deviceStep. It unwraps to the *ssh.ExitError.
type stepFailure struct {
	step  deviceStep
	cause *ssh.ExitError
}

func (e *stepFailure) Error() string {
	detail := strings.TrimSpace(e.cause.Stderr)
	if detail == "" {
		detail = fmt.Sprintf("failed with exit status %d and no error output", e.cause.Code)
	}

	message := e.step.what + ": " + detail
	if e.step.hint != "" {
		message += " (" + e.step.hint + ")"
	}

	return message
}

func (e *stepFailure) Unwrap() error {
	return e.cause
}

// listApps enumerates installed App Store apps that carry a SINF, locating each
// one's main executable by the SINF whose name matches a file in the bundle
// root. The SINF filename stem is the executable name (SC_Info/<exe>.sinf), so
// this needs no plist parsing. Run under /bin/sh so an unmatched glob stays
// literal (the device login shell may be zsh, where it would abort).
func listApps(ctx context.Context, client *ssh.Client) ([]deviceApp, error) {
	const script = `for app in /var/containers/Bundle/Application/*/*.app; do
  [ -d "$app/SC_Info" ] || continue
  for sinf in "$app"/SC_Info/*.sinf; do
    [ -f "$sinf" ] || continue
    base=${sinf##*/}; base=${base%.sinf}; base=${base%.v4}
    if [ -f "$app/$base" ]; then printf '%s\t%s\n' "$app/$base" "$sinf"; break; fi
  done
done`

	out, err := runScript(ctx, client, script)
	if err != nil {
		return nil, fmt.Errorf("list installed apps: %w", err)
	}

	var apps []deviceApp
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		exe, sinf, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}

		apps = append(apps, deviceApp{
			Name: filepath.Base(filepath.Dir(exe)),
			Exe:  exe,
			Sinf: sinf,
		})
	}

	return apps, nil
}

// chooseApp prints the numbered app list and reads a selection, repeating until
// a valid number is entered. Entering "q" (or nothing) aborts, and so does
// cancelling ctx.
func chooseApp(ctx context.Context, apps []deviceApp) (deviceApp, error) {
	fmt.Fprintln(os.Stderr, "Installed App Store apps on the device:")
	for i, app := range apps {
		fmt.Fprintf(os.Stderr, "  %d) %s\n", i+1, app.Name)
	}
	fmt.Fprintln(os.Stderr,
		"\nSelect an app to use. Pick one that (1) was downloaded with the Apple ID above\nand (2) you have NOT opened recently, so its code pages are not still cached.")

	for {
		line, err := readPromptContext(ctx, fmt.Sprintf("Enter a number 1-%d (or 'q' to abort): ", len(apps)))
		if err != nil {
			return deviceApp{}, fmt.Errorf("read selection: %w", err)
		}

		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "q") {
			return deviceApp{}, errAborted
		}

		choice, err := strconv.Atoi(line)
		if err != nil || choice < 1 || choice > len(apps) {
			fmt.Fprintf(os.Stderr, "Please enter a number between 1 and %d.\n", len(apps))
			continue
		}

		return apps[choice-1], nil
	}
}

// captureBudgetSeconds caps one capture attempt end to end: waiting for the
// restarted fairplayd, then for the keybag. Measured on an iPad Air 3 (iOS
// 18.6.2): fairplayd respawns about 0.1 s after killall, but up to ~8 s when
// launchd throttles a daemon restarted several times in a row, and the keybag
// appears about 0.05 s after the app starts. A hit returns as soon as the
// keybag appears, usually within a second; only a miss waits out the budget.
const captureBudgetSeconds = 15

// triggerCapture restarts fairplayd (reloading the helper), waits for the new
// daemon to come back, launches the app's main executable to force a FairPlay
// decryption, and reports whether the plaintext keybag appeared. The whole
// sequence is one idempotent command, safe to re-run if ssh retries it. Never
// reboots.
//
// It polls for the keybag rather than waiting a fixed time: a capture usually
// lands within a second of the app starting, so this returns about that fast
// instead of always taking the whole budget, while a throttled respawn still
// gets time to recover before the app is launched into it (see
// captureBudgetSeconds). fairplayd writes the keybag exactly once and never
// rewrites it, so a non-empty file is a complete capture.
func triggerCapture(ctx context.Context, client *ssh.Client, exe string) (bool, error) {
	fmt.Fprintln(os.Stderr, "Triggering fairplayd...")

	out, err := runScript(ctx, client, captureScript(exe))
	if err != nil {
		return false, fmt.Errorf("trigger fairplayd: %w", err)
	}

	captured := strings.TrimSpace(string(out)) == "captured"

	if !captured {
		if log, err := client.ReadFile(ctx, deviceInjectLog); err == nil && len(log) > 0 {
			dependencies.Logger.Verbose().Str("inject_log", strings.TrimSpace(string(log))).Msg("fairplayd helper log")
		}
	}

	return captured, nil
}

// captureScript builds the device shell for one capture attempt: clear any old
// keybag, restart fairplayd, wait for a pid that was not running before (the
// reloaded daemon), launch exe to trigger a decryption, then poll for the
// keybag. Both waits share one wall-clock deadline, so the whole attempt is
// bounded by captureBudgetSeconds whether or not it hits; the app is launched
// even if no new pid appeared in time, so a slow respawn degrades to the old
// launch-immediately behaviour rather than skipping the trigger.
// "captured"/"none" on stdout is the only output.
//
// Written for the device's POSIX sh with no pgrep or awk: fairplayd pids come
// from ps, matched by the executable path ps reports; the deadline uses date,
// and sleep takes fractional seconds (Procursus coreutils).
func captureScript(exe string) string {
	keybag := ssh.ShellQuote(deviceKeybag)

	return fmt.Sprintf(`fairplayd_pids() {
  ps -axo pid=,comm= 2>/dev/null | while read pid comm; do
    case "$comm" in */fairplayd.A2|*/fairplayd.H2) echo "$pid" ;; esac
  done
}
rm -f %[1]s
old=" $(fairplayd_pids | tr '\n' ' ') "
%[2]s
deadline=$(($(date +%%s) + %[3]d))
while [ "$(date +%%s)" -lt "$deadline" ]; do
  new=
  for p in $(fairplayd_pids); do
    case "$old" in *" $p "*) ;; *) new=1 ;; esac
  done
  [ -n "$new" ] && break
  sleep 0.1
done
%[4]s >/dev/null 2>&1 & app=$!
while [ "$(date +%%s)" -lt "$deadline" ]; do
  [ -s %[1]s ] && break
  sleep 0.2
done
kill -9 $app 2>/dev/null || true
if [ -s %[1]s ]; then echo captured; else echo none; fi`,
		keybag, restartFairplayd, captureBudgetSeconds, ssh.ShellQuote(exe))
}

// runConvert runs the device convert binary. The rm guard means a convert that
// already succeeded but whose ssh call was retried (exit 255) does not fail the
// second time on convert's "output already exists" check.
func runConvert(ctx context.Context, client *ssh.Client, sinfPath string) error {
	script := "rm -f " + ssh.ShellQuote(deviceCredential) + "\n" +
		ssh.ShellQuote(deviceConvert) + " " +
		ssh.ShellQuote(deviceKeybag) + " " +
		ssh.ShellQuote(sinfPath) + " " +
		ssh.ShellQuote(deviceCredential)

	if _, err := runScript(ctx, client, script); err != nil {
		return fmt.Errorf("derive credential on device: %w", err)
	}

	return nil
}

// cleanupDevice removes the uploaded binaries, the credential and the injected
// helper, then restarts fairplayd to drop the helper. The plaintext keybag is
// kept (reusable). Best effort: it uses its own context, so it still runs
// after the command's context was cancelled.
func cleanupDevice(client *ssh.Client) {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupDeviceTimeout)
	defer cancel()

	script := "rm -f " + ssh.ShellQuote(deviceConvert) + " " + ssh.ShellQuote(deviceCredential) + " " +
		ssh.ShellQuote(deviceDylib) + " " + ssh.ShellQuote(devicePlist) + " " +
		ssh.ShellQuote(tweakDylib) + " " + ssh.ShellQuote(tweakPlist) + "\n" +
		restartFairplayd

	if _, err := runScript(ctx, client, script); err != nil {
		dependencies.Logger.Verbose().Err(err).Msg("device cleanup incomplete")
	}
}

// deviceFileExists reports whether path exists on the device.
func deviceFileExists(ctx context.Context, client *ssh.Client, path string) (bool, error) {
	out, err := runScript(ctx, client, "if [ -e "+ssh.ShellQuote(path)+" ]; then echo yes; else echo no; fi")
	if err != nil {
		return false, fmt.Errorf("check %s on device: %w", path, err)
	}

	return strings.TrimSpace(string(out)) == "yes", nil
}

// runScript runs script through /bin/sh on the device, so parameter expansion
// and unmatched globs behave the same regardless of the login shell.
func runScript(ctx context.Context, client *ssh.Client, script string) ([]byte, error) {
	return client.Run(ctx, "sh -c "+ssh.ShellQuote(script)) //nolint:wrapcheck
}

// promptYesNo asks a yes/no question with the given default. Cancelling ctx
// ends the wait for an answer.
func promptYesNo(ctx context.Context, question string, def bool) (bool, error) {
	suffix := " [Y/n] "
	if !def {
		suffix = " [y/N] "
	}

	line, err := readPromptContext(ctx, question+suffix)
	if err != nil {
		return false, fmt.Errorf("read answer: %w", err)
	}

	line = strings.ToLower(strings.TrimSpace(line))
	if line == "" {
		return def, nil
	}

	return line == "y" || line == "yes", nil
}
