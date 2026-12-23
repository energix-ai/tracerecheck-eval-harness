# Security

Report a vulnerability privately through "Report a vulnerability" on the Security tab of the repository. Please do not
open a public issue. Only the latest release gets fixes.

What to know before you use it:

- `record` runs as root and loads a BPF program. Before it does, it checks that each of these belongs to root and that
  neither its group nor others can write it, and the same for every directory above it, up to `/`:
  - the Python interpreter, `pyvenv.cfg`, `bpftrace` and `bpftool`;
  - every file of the installed package;
  - the file of the command you started, and of every module that is loaded, whatever loaded it;
  - every directory on Python's search path with everything below it, loaded or not. That covers the standard library,
    `.pth` files, and what `PYTHONPATH` or the current directory add;
  - the program files and shared libraries that are mapped into the process at that moment.

  A symbolic link is followed, and both the directory it is in and its target are checked. If one of them fails, or it is
  not clear where a module came from, nothing is recorded.
- That check is made by code root is already running. It finds a copy installed in the wrong place. It cannot find a
  copy that has been tampered with. It does not look at shared libraries that are loaded later, at places that only an
  import hook of another package knows, or at the rest of the system.
- The command runs as the account you name, with a few variables of the caller's environment (see the README). It is not
  a sandbox: the command can do whatever that account can do.
- Recordings can contain secrets from command lines. They are stored below `/var/lib/tracerecheck`, readable by root.
- `show` prints text from a recording with control characters escaped and long lines cut. It does not establish who
  wrote the recording. A recording somebody else gives you is a claim, not evidence.
- `recheck` reads one file as an ordinary user. It does not establish who wrote that file.
