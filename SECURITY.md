# Security

Report a vulnerability privately through "Report a vulnerability" on the Security tab of the repository. Please do not
open a public issue. Only the latest release gets fixes.

What to know before you use it:

- `record` runs as root and loads a BPF program. Before it does, it checks that each of these belongs to root and that
  neither its group nor others can write it, and the same for every directory above it, up to `/`: the Python
  interpreter, `pyvenv.cfg`, every file of the installed package, `.pth` files beside the package, the standard library
  modules that are loaded, `bpftrace` and `bpftool`. A symbolic link is followed, and both the directory it is in and its
  target are checked. If one of them fails, nothing is recorded.
- That check is made by code root is already running. It finds a copy installed in the wrong place. It cannot find a
  copy that has been tampered with, and it does not look at shared libraries or at the rest of the system.
- The command runs as the account you name, with a few variables of the caller's environment (see the README). It is not
  a sandbox: the command can do whatever that account can do.
- Recordings can contain secrets from command lines. They are stored below `/var/lib/tracerecheck`, readable by root.
- `show` prints text from a recording with control characters escaped and long lines cut. It does not establish who
  wrote the recording. A recording somebody else gives you is a claim, not evidence.
- `recheck` reads one file as an ordinary user. It does not establish who wrote that file.
