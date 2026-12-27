# Java and C# on WS-OS

WS-OS runs Java and C# applications compiled ahead of time into one static
binary: Java with GraalVM Native Image, C# with .NET Native AOT. They run under
the `native` profile, the same one as static Rust, C and Zig programs: no
executable memory, no new processes, and a sealed set of system calls once the
program listens on its port.

A regular JVM or CoreCLR with a JIT is not supported yet.

## What the binary must be

- **Static, linked against musl.** WS-OS has no dynamic loader for these
  programs: the loader needs executable memory, which `native` does not give.
  Check with `readelf -lW FILE | grep INTERP`: it must print nothing.
- **Self-contained.** Libraries loaded at run time are not available:
  `System.loadLibrary`, `SymbolLookup` of the Java FFM API, `NativeLibrary.Load`
  in .NET. Link native code into the binary instead.
- **One process.** Starting a program (`ProcessBuilder`, `Process.Start`) fails
  with an error. The application keeps running.

## Java with GraalVM Native Image

Tested with GraalVM Community 25 (JDK 25). You need a C compiler for musl and a
static zlib (`libz.a` built for musl):

```bash
native-image --static --libc=musl \
    --native-compiler-path=/path/to/musl-gcc \
    -H:CLibraryPath=/dir/with/libz.a \
    -cp classes -o app Main
```

```toml
[program.app]
command = ["/bin/app"]
profile = "native"
port = 3000
health = "/healthz"
memory_mib = 256
seal = true
```

- **Heap.** The binary sizes its heap from the memory the kernel reports, and
  WS-OS reports the program's budget (`memory_mib`). `-Xmx` is not needed.
- **Stopping.** On `SIGTERM` shutdown hooks run, then the process exits with
  code 143, as a JVM does. Stop your server in a shutdown hook
  (`HttpServer.stop`, Spring's graceful shutdown) and requests in progress
  finish.

## C# with .NET Native AOT

Tested with .NET 10 on Alpine Linux 3.24, which ships the AOT compiler as the
`dotnet10-sdk-aot` package. In the project file:

```xml
<PropertyGroup>
  <PublishAot>true</PublishAot>
  <StaticExecutable>true</StaticExecutable>
  <InvariantGlobalization>true</InvariantGlobalization>
  <ServerGarbageCollection>false</ServerGarbageCollection>
</PropertyGroup>
<ItemGroup>
  <!-- Native libraries, linked in: SQLite as an example. -->
  <DirectPInvoke Include="sqlite3" />
  <NativeLibrary Include="/usr/lib/libsqlite3.a" />
</ItemGroup>
```

Build on Alpine with the static libraries installed (`openssl-libs-static`,
`brotli-static`, `zlib-static`, and those of your own native code):

```bash
dotnet publish -c Release -r alpine.3.24-x64 -o out
```

```toml
[program.app]
command = ["/bin/app"]
profile = "native"
file_locks = true   # SQLite, and FileStream's own file locks
port = 3000
health = "/healthz"
memory_mib = 256
env = ["DOTNET_hostBuilder__reloadConfigOnChange=false"]
seal = true
```

- **`DOTNET_hostBuilder__reloadConfigOnChange=false` is required for ASP.NET
  Core.** By default the host watches `appsettings.json` for changes, and WS-OS
  has no file change notifications (`inotify`): without this line the
  application stops at start with `IOException: Function not implemented`.
  Program files do not change on a running server anyway; settings come from
  the environment and secrets.
- **Workstation GC.** The Web SDK turns on the server GC, which keeps a heap
  and a thread per CPU and pins those threads to CPUs; WS-OS does not let
  programs pin threads and stops the process. The workstation GC fits a
  program's memory budget better.
- **`InvariantGlobalization`.** ICU is a dynamic library and is not available.
- **Heap.** As with Java, the GC sees the program's budget as the machine's
  memory.
- **Stopping.** On `SIGTERM` Kestrel finishes requests in progress and the
  process exits with code 0.

## Running it

Put the binary into the base directory, for example `base/bin/app`, and the
other files of the release (configuration, static files) into the application
directory, for example `app/`; it becomes `/app`. Keep the two apart: by default
the application directory is the current one, and the binary would be copied
into the release twice. With the manifest above:

```bash
tools/wsos check "$PWD/wsos.toml"
tools/wsos dev --manifest wsos.toml --base base --app app
```

The program answers at `http://127.0.0.1:11000/`: guest ports are shifted by
8000. `tools/wsos deploy` takes the same `--base` and `--app`.

Without KVM and with QEMU older than 10, `wsos dev` turns SMAP off in the virtual
processor, and the log says `WARNING: not supported: SMAP`. Those versions emulate wrongly
one instruction that the .NET runtime can use, and such a program would hang. Servers
are not affected.

`tools/wsos dev report` lists system calls the program made outside its
profile. On a server each of them would end the process.

## What has been checked

[`tools/test-aot.sh`](../tools/test-aot.sh) runs a Java service
(`com.sun.net.httpserver`, virtual threads, a journal file with `fsync`) and an
ASP.NET Core service with SQLite on a WS-OS machine, both sealed:

- writes and reads on `/db`, files in `/tmp`, timers, thread pools;
- starting a program is refused and the service keeps working; executable
  memory is refused;
- a console `restart` during a request: the request finishes, the program
  stops on `SIGTERM` by its own handler and starts again;
- after a machine reset the data is in place;
- no system call outside the profile.

The sources are in [`userland/java`](../userland/java) and
[`userland/dotnet`](../userland/dotnet), the build scripts in
[`tools/java/app.sh`](../tools/java/app.sh) and
[`tools/dotnet/app.sh`](../tools/dotnet/app.sh), the manifest in
[`manifests/aot.toml`](../manifests/aot.toml).

Not checked yet: outbound HTTP from the program, TLS inside the program,
performance against Linux, Spring Boot and Entity Framework Core.
