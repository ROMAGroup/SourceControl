# Setting up a host

From an empty machine to people working on it from anywhere, in about an hour.
[host.md](host.md) says how everything works. Nothing here needs an account at
another company, GitHub included, or costs money.

**Keep the real ones out of every public repository:** the machine's name, its
addresses, user names and paths. The examples are made up. Your own notes go
into a private file ([private-files.md](private-files.md)) of a project.

## 1. The machine
Any computer that stays on: 64-bit, 2 GB of memory for the host, and a disk with
room for all history, ideally an SSD. A second disk for the backup, better in
another building.
- **Encrypt the disk.** Private files are encrypted for their readers anyway;
  everything else is readable to whoever carries the machine away.
- **Set its clock by itself** (`timedatectl set-ntp true` on Linux), and let the
  system install security updates.
- **Nobody works on it.** Whoever can log in to it is in charge of the host.
  Tests and builds run elsewhere (step 7).

## 2. The program
```sh
cargo build --release -p sc -p sc-host     # in a clone of this repository
```
**Linux with systemd:**
```sh
sudo install -m 755 target/release/sc-host /usr/local/bin/
sudo useradd --system --home-dir /var/lib/sc-host --shell /usr/sbin/nologin sc-host
sudo install -d -o sc-host -g sc-host -m 700 /var/lib/sc-host
sudo install -d -o sc-host -g sc-host -m 700 /etc/sc-host
echo 'SC_HOST_LISTEN=0.0.0.0:7420' | sudo tee /etc/sc-host/env
sudo cp crates/sc-host/deploy/sc-host.service /etc/systemd/system/
# For every command on the host, as its own user:
hosted() { sudo -u sc-host env SC_HOST_DATA=/var/lib/sc-host/data sc-host "$@"; }
```
`0.0.0.0` is every IPv4 address of the machine, `[::]` IPv6 and on Linux both.

**Windows:** a user of its own that owns the data directory, the settings as that
user's environment variables, and a task in Task Scheduler that runs
`sc-host run` at start-up whether or not someone is logged in. Use
`SC_HOST_LISTEN=[::]:7420` for IPv6 and `0.0.0.0:7420` for IPv4: there `[::]` is
IPv6 only. This was compiled for Windows and never run there, so begin with the
checklist below.

## 3. How people get to it
| Way | Good | Bad |
|-----|------|-----|
| **Home network only** | nothing is open to the outside | nobody works from elsewhere |
| **A VPN of your own** (WireGuard on the router or the machine). Recommended | strangers find nothing that answers; the host is behind two locks | each computer needs a VPN profile; one UDP port is forwarded |
| **A forwarded port,** 7420 to the machine | nothing to set up on people's computers | anyone can knock. Only a valid token gets in, and `SC_HOST_CLIENT_CA` asks for a certificate before that |
| **A relay** in front, on a machine with a public address | works where the connection takes nothing from outside | another machine, usually rented |

Some connections (many mobile ones, some fibre) share one public address between
customers, and then nothing can be forwarded: compare the router's own outside
address with what a "what is my IP" page shows. If they differ, ask the provider
for an address of your own, use IPv6, or a relay. A relay only passes bytes on:
it sees neither files nor tokens.

Several ways can be there at once. Give `setup` an address for each, the most
used one first; `sc` finds the one that works where it is.

Open only that port in the machine's firewall:
```sh
sudo ufw allow 7420/tcp        # with a VPN: allow in on wg0 to any port 7420
```

## 4. Make it a host
```sh
hosted setup --name studio --at 192.0.2.20 --at 198.51.100.1    # home, VPN
sudo systemctl enable --now sc-host
sudo journalctl -u sc-host -n 20           # its last line ends with "ready"
hosted ask ready
```
`/var/lib/sc-host/data/tls/ca.key` is what everyone will trust from now on. It is
part of the backup.

## 5. Backup, before anyone works
```sh
sudo install -d -o sc-host -g sc-host -m 700 /mnt/backup/sc-host
echo 'SC_HOST_BACKUP_TO=/mnt/backup/sc-host' | sudo tee -a /etc/sc-host/env
sudo systemctl edit sc-host                # the two lines about backup in the unit
sudo systemctl restart sc-host
hosted backup --to /mnt/backup/sc-host     # once now
hosted restore --from /mnt/backup/sc-host --check
```

## 6. People
```sh
hosted repository add game
hosted account add ada --host-admin
hosted grant ada game admin
hosted invite ada --label desk             # one text for each computer
```
Send the invite over something only that person reads. On their computer:
```sh
export SC_PERSON=ada                       # in their profile: the name of the account
sc host join -                             # paste the invite
sc host test studio                        # each address, from where they are
cd game && sc remote sc://studio/game && sc push     # a repository there is already
sc clone sc://studio/game game             # everyone after that
sc private setup --recovery-out /media/usb/recovery.key   # their own key for private files
```
**Everyone keeps that recovery key somewhere safe,** not on the computer it is
for. The host cannot read private files, so it cannot help who lost their key.

An agent gets an account of its own under its person
(`hosted account add builder --agent-of ada --model <exact model id>`), with
`push` or `read` and nothing more.

## 7. Landing
On a computer that is not the host, for a user of its own:
[queue.md](queue.md#on-a-host).

## 8. Agents from anywhere, if you want them
Off until you set it up. A runner, best on a computer or virtual machine of its
own, does the work: [runs.md](runs.md#set-up-a-runner).

## Checklist
Do these once, the day it is set up. All of them should do what they say.

| # | Do | See |
|---|----|-----|
| 1 | Restart the machine | `hosted ask ready` works without anyone logging in |
| 2 | Clone, commit, push from one computer, pull on another | the file is there |
| 3 | The same from another network (a phone's hotspot) | it works; `sc host test studio` says which address |
| 4 | Commit a file under a `private` rule and push. Pull as someone it was not shared with | they do not get it. `sudo grep -r "<words from it>" /var/lib/sc-host` finds nothing |
| 5 | Pull the network cable during a large push, and put it back | the push goes on and does not start over |
| 6 | Restart the host (`sudo systemctl restart sc-host`) during a push | the same |
| 7 | `sc host revoke` for one computer, from another | the first one is out at once |
| 8 | `sc lock` a file, then push a change to it as someone else | refused, with who has it |
| 9 | Put a good branch and one that fails its checks in line | the good one lands, the other comes back with what failed |
| 10 | On another machine: `sc-host restore --from <backup>`, with an empty data directory | it ends without a complaint. Then remove that copy |
| 11 | Unplug the backup disk and wait for the next backup | the log says that it failed, `hosted db status` how old the last good one is |
| 12 | From outside, without the VPN | nothing answers, or only the port you opened |

Then once a month: 10, updates of the program, and `hosted log show` for what
nobody expected. A new version: build it, replace the program, restart. It copies the
database first; `git log docs/host.md` says what changed.
