# Installers

One file puts the desktop app and the `sc` command on a computer, brings an
older one up to date, and takes both away again. Nobody needs admin rights.

| | Windows 10 and 11 | Linux (tested on Ubuntu 22.04, Debian 13, Fedora 43) |
|---|---|---|
| File | `SourceControl-<version>-windows-x64.msi` | `SourceControl-<version>-linux-x64.run` |
| Install or update | open it | `sh SourceControl-<version>-linux-x64.run` |
| Goes to | `%LOCALAPPDATA%\Programs\SourceControl` | `~/.local/share/sourcecontrol`, links in `~/.local/bin` |
| Command | `sctl`; `sc` in "SourceControl terminal" (Start menu) | `sc` (`sctl` works too) |
| Remove | Settings, Installed apps | `sh ~/.local/share/sourcecontrol/uninstall.sh` |
| Without a window | `msiexec /i FILE /qn`, `msiexec /x FILE /qn` | the same commands |

Why `sctl`: on Windows plain `sc` is Service Control, a program of Windows that
every terminal finds first. The rest of the documentation says `sc`.

## What it never touches
Repositories, keys, vaults and settings (`~/.sc`), wherever they are, also when
someone keeps them in the program's own folder. Removing the program leaves them
all. Both installers delete only files they put there themselves. One limit, on
Windows: a file of yours in the program's folder under the very name of one of the
program's is replaced. Linux refuses to.
- **A download that broke** is refused and leaves everything as it was.
- **An update that fails halfway** is undone on Windows. On Linux it says so, and
  running it again finishes it.
- **An older version over a newer one** is refused: it may not read what the newer
  one wrote. To go back all the same, remove the newer one first.
- **While it is open or `sc` is at work**, an update is refused. It never closes
  the app itself, which may hold work that is not saved. Windows asks you to do
  it; Linux names the program.

The version is `0.1.<number of commits>`; `version.txt` beside the program names
the commit.

## Build
```sh
bash packaging/linux/box.sh    # Linux: in a container, for older systems too. Needs Docker, Flutter, Rust
bash packaging/build.sh        # Windows, in Git's bash. Needs Flutter, Rust, jq, Visual Studio's C++ tools, .NET 6 or newer
```
Either leaves the installer, its SHA-256 and the plain files in `target/installer/`.
On Linux `build.sh` works too, for systems no older than yours.

- `windows/sourcecontrol.wxs` is made into an `.msi` by WiX 5.0.2, the last version
  without a fee or terms to accept. It is fetched from nuget.org and checked
  against the sums in `windows/pack.sh`. All it tells Windows is which files, menu
  entries and PATH folder there are: no code of ours runs.
- `linux/install.sh` is the script in front of the packed files in the `.run`.
- `notices.sh` collects the licences of what is compiled in; they go along.
  `test/notices.sh` tests it, on every PR too.

## Test
`platforms.yml` builds both after every merge, each night, and by hand
(`only: installers`), and tests them as a person without admin rights: on Windows
without Microsoft's C++ library, on Linux in fresh containers. On your own computer
(as an ordinary user, in a temporary home folder):
```sh
bash packaging/test/linux.sh target/installer/*.run target/installer/files
```

## Get one
Nothing is published, and a run keeps nothing: whatever a public repository's run
keeps, anyone with a GitHub account can download. To get the files, make a key for
this once and have the run encrypt them for you:
```sh
openssl req -x509 -newkey rsa:3072 -nodes -days 30 -subj /CN=installer -keyout give.key -out give.crt
gh workflow run platforms.yml -f only=installers -f give_to="$(base64 -w0 give.crt)"
gh run download <run> --dir got       # about 20 minutes later; kept for one day
openssl cms -decrypt -binary -inform DER -inkey give.key -in got/*/<file>.enc -out <file>
```

## Not signed yet
Signing needs a certificate in the studio's name, which costs money. Until then
Windows cannot say who made the file:
- **The browser** may say it is not commonly downloaded: keep it.
- **SmartScreen** shows "Windows protected your PC" with an unknown publisher.
  **More info**, then **Run anyway**. Only for a file whose SHA-256 is right.
- **Smart App Control**, on in some new Windows 11 installations, asks Microsoft's
  service about each program. One that the service takes for safe runs, signed or
  not. Of one it cannot judge, the signature decides, and without a valid one it is
  blocked. A new build of ours is unknown there, so expect that. Windows has no
  exception for a single program: a signature helps, or turning Smart App Control
  off for all programs, which we do not advise
  ([Microsoft's answers](https://support.microsoft.com/en-us/windows/security/threat-malware-protection/smart-app-control-frequently-asked-questions)).

To sign, set `SC_SIGN` to a command that signs the file it is given last, for
example `signtool sign /fd sha256 /tr <time server> /td sha256 /a`. `build.sh` runs
it on `sc.exe`, `sourcecontrol.exe` and the `.msi`. Not tried with a real
certificate yet.

Windows Server lets only administrators install (error 1625), unless its policy
"Turn off Windows Installer" says otherwise. Windows 10 and 11 let everyone.

macOS is paused (AGENTS.md).
