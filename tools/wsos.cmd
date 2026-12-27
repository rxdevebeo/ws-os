@echo off
rem The wsos command from the repository, on Windows without WSL2: builds it and
rem passes every argument on. The kernel and the base are built by wsos itself
rem (cli/src/parts.rs). On Linux and WSL2 use tools/wsos.
setlocal
for %%d in ("%~dp0..") do set "WSOS_REPO=%%~fd"
set "WSOS_COMMAND=%~f0"
set "CARGO_TARGET_DIR="
set "WSOS_BUILT=%WSOS_TARGET_DIR%"
if not defined WSOS_BUILT set "WSOS_BUILT=%LOCALAPPDATA%\wsos\target"
if defined XDG_CACHE_HOME if not defined WSOS_TARGET_DIR set "WSOS_BUILT=%XDG_CACHE_HOME%\wsos\target"
for %%d in ("%WSOS_BUILT%") do set "WSOS_BUILT=%%~fd"
where cargo >nul 2>nul || (echo wsos: cargo is missing: install Rust from https://rustup.rs 1>&2 & exit /b 1)
rem Cargo must run from the checkout to take its pinned toolchain.
pushd "%WSOS_REPO%" || exit /b 1
cargo build -q --locked --release -p wsos-cli --target-dir "%WSOS_BUILT%\host" 1>&2
if errorlevel 1 (popd & exit /b 1)
popd
"%WSOS_BUILT%\host\release\wsos.exe" %*
