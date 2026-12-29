# Jobs, health and restarts

## Jobs

A job is a program that ends. It has the same keys as a program, and one or more
ways to start.

### Before a program: migrations and setup

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000

[job.migrate]
data = "app"
command = ["/bin/bun", "/app/migrate.js"]
profile = "bun"
before = "app"
timeout_s = 1200
```

The program starts only after exit code 0. After a failure the job is repeated
from 10 s up to 10 minutes apart; on a deployment the failure cancels the release.
It runs at every boot, so it must do nothing when there is nothing to do.
`data = "app"` lets it work on the files of the program. How migrations and
rollback fit together is in [Deploying](DEPLOY.md#migrations).

### On a schedule

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000

[job.report]
data = "app"
command = ["/bin/bun", "/app/report.js"]
profile = "bun"
schedule = "*/15 * * * *"
retries = 2
```

- Five cron fields, always **UTC**. `timezone` changes only what the program sees.
- A job does not overlap itself: if it still runs, the next time is skipped.
- Times missed while the machine was off are not caught up.
- After `retries` a failure becomes a warning, which reaches your
  [alerts](MONITORING.md#alerts).

`ssh HOST jobs` shows the last and the next run.

### From the console

```toml
[job.reindex]
command = ["/bin/bun", "/app/reindex.js"]
profile = "bun"
console = true
```

```bash
ssh HOST run reindex
```

The command waits for the end; the output goes to the log. It takes no
arguments: make a job for each variant. A key without the right can
[propose](technical/CONSOLE.md#proposal-and-confirmation) it.

## Workers

A queue worker is a program without a port:

```toml
[program.queue]
command = ["/bin/php", "/app/artisan", "queue:work", "--max-time=3600"]
profile = "php"
file_locks = true
restart_always = true
```

Without `restart_always` a program without a port stays down after exit code 0,
until `ssh HOST start queue`. Workers of Laravel, Celery and Sidekiq exit by
themselves and expect to be started again.

## Health and readiness

```toml
[program.app]
command = ["/bin/bun", "/app/server.js"]
profile = "bun"
port = 3000
instances = 2
health = "/healthz"
ready = "/ready"
```

| | `health`: is the process alive | `ready`: may it get requests |
| --- | --- | --- |
| No answer in 2 s | Three times in a row: a soft restart | No requests |
| 5xx | No requests | No requests |
| 3xx, 4xx | Alive and ready | No requests |

- Check the database only in `ready`. In `health` a slow database would restart a
  healthy program.
- An instance that is not ready is left out after two failures and comes back
  after two successes. If none is ready, visitors get 503 with `Retry-After`.
- A release whose check never succeeds does not replace the running one.
- `/.wsos/healthz` is the health of the **machine** with all its programs, for an
  external monitor; see [Monitoring](MONITORING.md#health-of-the-machine).

## Restarts

| What happened | What the system does |
| --- | --- |
| A program with a port ended for any reason | Starts it again |
| A program without a port failed | Starts it again, unless `restart = false` |
| It crashes repeatedly | The pauses grow; 5 crashes in 10 minutes are a crash loop: a warning, and a release on trial is cancelled. 20 crashes in 24 hours give a warning too; with a volume, a restart of the machine does not reset this count |
| The machine crashed | Reboots and keeps the report: `ssh HOST boot crash` |
| The machine crashes again and again | Recovery mode: programs are off, the console works. First it goes back to the previous release, then tries the programs again after 1, 5 and 30 minutes |

`ssh HOST boot` shows the state, `ssh HOST boot clear` starts the programs of a
machine in recovery mode.

### Stopping

A program gets `SIGTERM`, then `SIGKILL` after `stop_timeout_s` (10 s). Finish the
requests that have begun and close the database. This also happens on every
deployment. Before a reboot or a restore of the data running jobs are stopped the
same way, a migration (`before`) too: write it so that it can start again.

### Restarting by hand

`ssh HOST restart app` restarts one instance at a time: with two or more there is
no pause. If an instance is not ready in 60 s, the restart stops, and changes of
settings that were not yet proved by a successful start are undone.

A program without a port counts as started when its new process
has run for 5 seconds.

### Order of starting

`after = ["db"]` waits until `db` listens on its ports. It is not a promise that
the database stays there: reconnect in the program.
