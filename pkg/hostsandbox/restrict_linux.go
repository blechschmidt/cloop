//go:build linux

package hostsandbox

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// RestrictMain is the restrict helper: args is os.Args, as
// IsRestrictInvocation accepted it. It sets no_new_privs, installs the
// user-namespace filter and execs the program; it returns only when one of
// those failed, with ExitHelperFailed, and the program never started.
//
// All on one locked thread: no_new_privs and a seccomp filter belong to the
// thread that set them, and execve keeps the calling thread's.
func RestrictMain(args []string) int {
	if !IsRestrictInvocation(args) {
		fmt.Fprintln(os.Stderr, "cloop: restrict: no program to run")
		return ExitHelperFailed
	}
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(os.Stderr, "cloop: restrict: set no_new_privs: %v\n", err)
		return ExitHelperFailed
	}
	if err := denyUserNamespaces(); err != nil {
		fmt.Fprintf(os.Stderr, "cloop: restrict: %v\n", err)
		return ExitHelperFailed
	}
	err := unix.Exec(args[2], args[3:], restoreLoaderEnv(os.Environ()))
	fmt.Fprintf(os.Stderr, "cloop: restrict: start %s: %v\n", args[2], err)
	return ExitHelperFailed
}

// nativeAuditArch is the seccomp architecture of this build: the only one
// whose system calls the user-namespace filter lets through at all.
func nativeAuditArch() (uint32, error) {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64, nil
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64, nil
	case "arm":
		return unix.AUDIT_ARCH_ARM, nil
	case "riscv64":
		return unix.AUDIT_ARCH_RISCV64, nil
	case "ppc64le":
		return unix.AUDIT_ARCH_PPC64LE, nil
	}
	return 0, fmt.Errorf("%w: no user-namespace filter for %s", ErrUnsupported, runtime.GOARCH)
}

// x32SyscallBit marks an x86-64 system call made through the x32 ABI, which
// shares the native architecture's audit value and numbers its calls apart.
const x32SyscallBit = 0x40000000

// userNamespaceFilter is the seccomp program denyUserNamespaces installs. It
// does what systemd's RestrictNamespaces=~user does:
//
//   - unshare(2) and clone(2) with CLONE_NEWUSER fail with EPERM;
//   - clone3(2) fails with ENOSYS, since its flags are behind a pointer a
//     filter cannot read, and libc then falls back to clone(2);
//   - setns(2) into a user namespace, or into a namespace of a type it does
//     not name (0), fails with EPERM;
//   - a call of another architecture (an i386 int 0x80, an x32 call) fails
//     with EPERM, since its numbers are not the ones checked here.
//
// Everything else is allowed; whatever filter the process already runs under
// still applies on top.
func userNamespaceFilter() ([]unix.SockFilter, error) {
	arch, err := nativeAuditArch()
	if err != nil {
		return nil, err
	}
	const (
		offNr    = 0  // seccomp_data.nr
		offArch  = 4  // seccomp_data.arch
		offArg0  = 16 // the low word of args[0], on a little-endian machine
		offArg1  = 24 // the low word of args[1]
		retAllow = unix.SECCOMP_RET_ALLOW
		retEPERM = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
		retNOSYS = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	)
	ld := func(off uint32) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
	}
	ret := func(k uint32) unix.SockFilter { return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k} }
	jmp := func(op uint16, k uint32, jt, jf uint8) unix.SockFilter {
		return unix.SockFilter{Code: unix.BPF_JMP | op | unix.BPF_K, K: k, Jt: jt, Jf: jf}
	}

	// The program, with the jumps written as labels and resolved below.
	type insn struct {
		f      unix.SockFilter
		jt, jf string // labels; "" falls through
	}
	prog := []insn{
		{f: ld(offArch)},
		{f: jmp(unix.BPF_JEQ, arch, 0, 0), jf: "deny"},
		{f: ld(offNr)},
	}
	if runtime.GOARCH == "amd64" {
		prog = append(prog, insn{f: jmp(unix.BPF_JGE, x32SyscallBit, 0, 0), jt: "deny"})
	}
	prog = append(prog,
		insn{f: jmp(unix.BPF_JEQ, unix.SYS_CLONE3, 0, 0), jt: "nosys"},
		insn{f: jmp(unix.BPF_JEQ, unix.SYS_UNSHARE, 0, 0), jt: "flags"},
		insn{f: jmp(unix.BPF_JEQ, unix.SYS_CLONE, 0, 0), jt: "flags"},
		insn{f: jmp(unix.BPF_JEQ, unix.SYS_SETNS, 0, 0), jt: "setns"},
		insn{f: ret(retAllow)},
		// flags: unshare(flags) and clone(flags, …) both carry the flags first.
		insn{f: ld(offArg0)},
		insn{f: jmp(unix.BPF_JSET, unix.CLONE_NEWUSER, 0, 0), jt: "deny"},
		insn{f: ret(retAllow)},
		// setns: setns(fd, nstype).
		insn{f: ld(offArg1)},
		insn{f: jmp(unix.BPF_JEQ, 0, 0, 0), jt: "deny"},
		insn{f: jmp(unix.BPF_JSET, unix.CLONE_NEWUSER, 0, 0), jt: "deny"},
		insn{f: ret(retAllow)},
		insn{f: ret(retEPERM)},
		insn{f: ret(retNOSYS)},
	)
	n := len(prog)
	labels := map[string]int{
		"flags": n - 9, "setns": n - 6, "deny": n - 2, "nosys": n - 1,
	}
	out := make([]unix.SockFilter, n)
	for i, in := range prog {
		f := in.f
		for _, j := range []struct {
			label string
			set   *uint8
		}{{in.jt, &f.Jt}, {in.jf, &f.Jf}} {
			if j.label == "" {
				continue
			}
			target, ok := labels[j.label]
			if !ok || target <= i || target-i-1 > 255 {
				return nil, fmt.Errorf("hostsandbox: user-namespace filter: bad jump %q at %d", j.label, i)
			}
			*j.set = uint8(target - i - 1)
		}
		out[i] = f
	}
	return out, nil
}

// denyUserNamespaces installs userNamespaceFilter on the calling thread, for
// it and everything it execs or starts. The caller has set no_new_privs, which
// an unprivileged process needs to install a filter, and has locked itself to
// its thread.
func denyUserNamespaces() error {
	filter, err := userNamespaceFilter()
	if err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER,
		uintptr(unsafe.Pointer(&prog)), 0, 0); err != nil {
		return fmt.Errorf("deny user namespaces: %w", err)
	}
	runtime.KeepAlive(filter)
	return nil
}

// ProcessHasNoNewPrivs reports whether this process runs with no_new_privs:
// an executor agent that systemd started without it restricts its payloads
// itself (Task 20554).
func ProcessHasNoNewPrivs() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil {
		return false, err
	}
	return v == 1, nil
}
