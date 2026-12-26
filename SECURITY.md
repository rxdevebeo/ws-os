# Security policy

How to report a vulnerability in WS-OS. How the system protects your server is in
[docs/SECURITY.md](docs/SECURITY.md).

## Report a vulnerability

Do not open a public issue. Use one of the private ways:

- [Report a vulnerability](https://github.com/rxdevebeo/ws-os/security/advisories/new)
  on GitHub.
- The [feedback form](https://ws-os.org/en/feedback/) of the site. The message is not
  published. Leave an email if you want an answer.

Write what you can of this:

- the commit you tested, or the output of `ssh HOST version`;
- where it runs: QEMU, a cloud, a physical machine;
- the manifest, without secrets;
- the steps or a program that show the problem, and what the attacker gets.

Look through logs before you send them: addresses of visitors may be there.

## What counts

The threat model is in the [README](README.md#what-it-does-not-protect-against): a program
is assumed to be captured, the kernel is trusted. So these are vulnerabilities:

- a program brings down the kernel, reads or changes memory that is not its own, or
  exceeds its budgets;
- a program does what its manifest does not allow: opens a connection, reads files or
  secrets of another program, changes release files, survives quarantine;
- a client brings down the gateway, the TLS terminator or the console, or gets past their
  limits;
- a release starts without a valid signature, or with more rights than its key gives;
- a console key does what its rights do not allow.

Mistakes in an application that runs on WS-OS belong to that application, and so does what
its manifest allows it to do.

## Supported versions

WS-OS is before version 1.0. Fixes go to `main` only; older commits get none.

## Bug bounty

A Bitcoin wallet runs next to the site, on the same WS-OS machine. Its key is the target,
and [ws-os.org](https://ws-os.org/en/bug-bounty/) is the only server you may test for it.
The rules are on that page. Do not overload the site, and do not send the key itself.

For everything else use your own machine: `tools/wsos try` starts one in QEMU.
