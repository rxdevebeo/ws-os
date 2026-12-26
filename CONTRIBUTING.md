# Contributing

Reports from real applications are the most useful contribution now: what you tried to run,
what worked and what did not.

## Report a problem

Open an [issue](https://github.com/rxdevebeo/ws-os/issues) and add:

- the commit and the platform: QEMU, a cloud, a physical machine;
- the manifest, without secrets;
- what you expected and what happened;
- for a server, the file from `wsos doctor HOST --save report.tar`. Look through it first:
  addresses of visitors may be in the log.

Vulnerabilities go to a [private report](SECURITY.md), not to an issue.

## Propose a change

For anything larger than a fix, open an issue first. Two rules decide most questions:

- The server has no shell and starts no processes. Changes that add `fork` or `execve` are
  not accepted.
- Security measures are not switched off for speed. They are made cheaper.

## Build and test

You need Linux or WSL2 on x86-64 and the packages from
[Getting started](docs/GETTING-STARTED.md#what-you-need).

| Command | What it checks |
| --- | --- |
| `cargo test` | The crates that run on the host, without the kernel |
| `SKIP_QEMU=1 SKIP_FUZZ=1 tools/ci.sh` | The same, clippy, and builds of the kernel |
| `tools/ci.sh` | Everything that CI runs: also QEMU and short fuzzing |

Longer scenarios are in `tools/test-*.sh`. Run the ones for the part you change.

## Before a pull request

- A fix comes with a test that fails without it.
- A change of behaviour changes the pages in `docs/` in the same commit. Check them:

  ```bash
  cargo test -p wsos-manifest --test docs --test commands
  ```

- `docs/MANIFEST-REFERENCE.md` is generated. [How to update it](docs/README.md#keeping-the-documentation-true).
- If a change breaks a manifest, a command or a data format, the commit message has a line
  `Breaking:` that says what to do.
- The existing comments in the code are in Russian. Yours may be in English.
- You answer for the whole change: read it and test it.

## License

WS-OS is under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). Unless you say
otherwise, your contribution is under both, without other conditions.
