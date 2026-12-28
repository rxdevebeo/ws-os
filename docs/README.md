# WS-OS documentation

Guides for people who build, deploy and run applications on WS-OS. What the
system is and why it exists is in the [main README](../README.md).

New here? Read [Getting started](GETTING-STARTED.md), then
[How the system works](CONCEPTS.md).

## By task

| I want to | Page |
| --- | --- |
| Run an example on my computer, then my own application | [Getting started](GETTING-STARTED.md) |
| Understand releases, trials, instances, volumes and budgets | [How the system works](CONCEPTS.md) |
| Describe my application: programs, rights, budgets | [The manifest](MANIFEST.md) |
| Look up a manifest key, its bounds and default | [Manifest reference](MANIFEST-REFERENCE.md) |
| Run Bun, Node.js, PHP, Python, Ruby, Go, Rust, WebAssembly, MariaDB | [Runtimes and frameworks](RUNTIMES.md) |
| Run Java or C# | [Java and C#](JAVA-AND-DOTNET.md) |
| Set up domains, HTTPS, static files, cache and rate limits | [Web: domains, TLS, files, cache](WEB.md) |
| Store files and databases, make backups, restore them | [Data and backups](DATA.md) |
| Run migrations, cron jobs, workers and health checks | [Jobs, health and restarts](JOBS-AND-HEALTH.md) |
| Pass settings, passwords and keys | [Settings and secrets](SECRETS.md) |
| Set addresses, private networks and outbound rules | [Network](NETWORK.md) |
| Call Telegram, S3, payment and other APIs without giving the application keys | [External APIs](EXTERNAL-APIS.md), [outbound gateway](technical/EGRESS.md) |
| Put WS-OS on a server | [Installing on a server](INSTALL.md) |
| Run WS-OS in a Kubernetes cluster | [Kubernetes with KubeVirt](KUBERNETES.md) |
| Release a new version, roll back, deploy from CI | [Deploying](DEPLOY.md) |
| See what the server does, get alerts, find a cause | [Monitoring and logs](MONITORING.md) |
| Know what is protected, react to an attack, give access to people and AI agents | [Security](SECURITY.md) |
| Find a console command for an everyday task | [Operations](technical/OPERATIONS.md) |
| Look up a `wsos` command, a variable or a file in `.wsos` | [The wsos command](CLI.md) |
| Find out what does not work and which limits exist | [Limits and compatibility](LIMITS.md) |
| Fix a problem | [Troubleshooting](TROUBLESHOOTING.md) |

[`technical/`](technical) has the documents that the build and tests depend on:
the [SSH console](technical/CONSOLE.md), everyday
[operations](technical/OPERATIONS.md) and the
[outbound gateway](technical/EGRESS.md).

## Conventions

- `HOST` is the address of the SSH console of a server: `203.0.113.10` or
  `wsos@203.0.113.10`. `app` is the name of a program in the manifest.
- `ssh HOST …` is a command of the WS-OS console; it runs on the server.
- `wsos …` runs on your computer. From a checkout of the repository it is
  `tools/wsos`, or `$WSOS/tools/wsos` from the directory of your project.
- WS-OS is before version 1.0: a new version may need a change in the manifest.
  The pages describe the version of the repository they are in.

## Keeping the documentation true

A change of behaviour described here changes the page in the same commit. A test
(`manifest/tests/docs.rs`) checks the console commands, `wsos` commands,
manifest examples and links in these pages.
[MANIFEST-REFERENCE.md](MANIFEST-REFERENCE.md) is generated from the code; after
a change of keys run:

```bash
WSOS_UPDATE_DOCS=1 cargo test -p wsos-manifest --test docs
```
