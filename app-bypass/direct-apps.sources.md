# direct-apps.yaml sources

Built 2026-12-01. Every `oss:` item was checked by exact-name membership: the Windows name (case-insensitive) or
Linux name (case-sensitive) is a `PROCESS-NAME,<name>` value in the cited file, or (macOS) the cask's `app "<X>.app"`
line names the bundle. Verifier: `gen/verify.py` in the same directory (re-runs the check against local copies).

Local copies: shallow clones in `repos/`, single files in `ex/`, casks in `ex2/casks/`.
Where the SHA column holds a date it is the last commit that touched that path (GitHub API), file content read from the default branch HEAD at build time
(Loyalsoldier: `release` branch, which is where the generated `applications.txt` lives).

## Files cited (oss: items), with commit SHA

| oss: path | commit SHA | apps citing it |
|---|---|---|
| `ACL4SSR/ACL4SSR/Clash/ChinaAPP.list` | 079be51298965266e62a319d2f5770622314fc10 | 1 |
| `ACL4SSR/ACL4SSR/Clash/Download.list` | 079be51298965266e62a319d2f5770622314fc10 | 1 |
| `AIsouler/MyClash/Rules/DownloadApps.txt` | 7e3494572c1d65e55bd5831cb566365dcf0c9ba2 2026-03-14T05:39:47Z | 1 |
| `Homebrew/homebrew-cask/Casks/1/115browser.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/a/anydesk.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/b/baidunetdisk.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/c/clash-mi.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/c/clash-verge-rev.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/d/deluge.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/f/folx.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/f/free-download-manager.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/l/lantern.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/l/leigod.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/m/motrix.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/p/pikpak.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/p/pluralplay-flclashx.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/p/proxifier.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/q/qbittorrent.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/r/rustdesk.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/s/shadowsocksx-ng-r.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/s/shadowsocksx.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/s/stash.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/s/surge.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/t/thunder.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/t/transmission.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/u/uu-booster.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/w/webtorrent.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `Homebrew/homebrew-cask/Casks/w/weiyun.rb` | 222002e3c9b1ae0690bbe8ca58541f943854c805 (repo HEAD 2026-12-01; each cask file read from HEAD) | 1 |
| `IvanSolis1989/Smart-Config-Kit/rulesets/supplemental/clash/local-process-direct.list` | 9597b85b01d3fb24eee6df2d6e80d3e308c6844d | 14 |
| `IvanSolis1989/Smart-Config-Kit/rulesets/supplemental/clash/work-process.list` | 9597b85b01d3fb24eee6df2d6e80d3e308c6844d | 1 |
| `KDE/ktorrent/ktorrent/CMakeLists.txt` | 0e59892e72ba8027ba3e2d1f6c9ac0e9df24a66f | 1 |
| `LM-Firefly/Rules/Clash-RuleSet-Classical/Special/Local-LAN.yaml` | c398db13b73bba5c50a61759df5b027af7320b60 | 4 |
| `Loyalsoldier/clash-rules/applications.txt` | d4edf76c0369176ef6f4d39cc1aed7d7dbe1ef08 2026-11-30T22:35:10Z | 25 |
| `MetaCubeX/mihomo/Makefile` | b6dde7ded7e5dbff3752d9e00031c9f97e8fe765 | 1 |
| `Teraflopst/articles/config/clash-meta/MyDirect.yaml` | b82fb665be7f6d0ae91e866f2f64b2594bd18a27 2026-10-05T23:51:34Z | 1 |
| `XinSSS/AdditionalRuleList/rulesets/ProcessDirect.list` | 1a38785906cb9c79d134b0fe224d0c04956437b7 2026-11-03T15:57:11Z | 9 |
| `blackmatrix7/ios_rule_script/rule/Clash/Direct/Direct.list` | 0b6897dc17e0c513d25449c935a9694818e32f0c | 5 |
| `blackmatrix7/ios_rule_script/rule/Clash/Download/Download.list` | 0b6897dc17e0c513d25449c935a9694818e32f0c | 7 |
| `blackmatrix7/ios_rule_script/rule/Clash/RemoteDesktop/RemoteDesktop.list` | 0b6897dc17e0c513d25449c935a9694818e32f0c | 3 |
| `flathub/com.biglybt.BiglyBT/com.biglybt.BiglyBT.yaml` | 278b1c413ea5092309ca41ffc9444880d4af8b0c | 1 |
| `fzh365/sub/TUN_Pass.yaml` | 6623354f4b9e5cbda6a6ee882e9d2ef4e80a9974 2026-11-27T02:35:45Z | 1 |
| `kn007/patch/DoNotProxy.list` | eee08fb99213dc40b37fe24e7df9aa8d05db8581 2026-05-03T11:37:31Z | 2 |
| `liristy/ssrules/Rule/yaml/Application_CN.yaml` | 8bdd1f4c868b65cff1ed0bbc1b084998192fec3e 2026-04-10T03:03:55Z | 6 |
| `lzy1377/ClashRule/rules/exe-DIRECT.yaml` | c42565ba71a7469fa2abc5a2541434641a5990cb 2026-11-19T22:31:28Z | 4 |
| `qist/xray/clash/Ruleset/applications.txt` | fe63f0dbc92425cdf22e69ad81ae44b7d327af8c 2024-05-28T06:12:19Z | 2 |
| `zyxtoworld/rules/rules/mihomo/download-classical.yaml` | bd3f09e322b3ca674df1f22f4dd1235c24287e0b 2026-10-03T13:11:34Z | 21 |

Non-obvious sources:
- `KDE/ktorrent/ktorrent/CMakeLists.txt` (0e59892e72ba8027ba3e2d1f6c9ac0e9df24a66f): `OUTPUT_NAME ktorrent`. Only evidence for linux `ktorrent` (no community list has it).
- `flathub/com.biglybt.BiglyBT/com.biglybt.BiglyBT.yaml` (278b1c413ea5092309ca41ffc9444880d4af8b0c): contains `biglybt` only as a build-module / directory name. WEAK. Kept only because `biglybt` is in the frozen floor (downloader-apps.ts); a Linux BiglyBT is a Java app so `/proc/PID/exe` is `java` and this name probably never matches.
- `MetaCubeX/mihomo/Makefile` (b6dde7ded7e5dbff3752d9e00031c9f97e8fe765): `NAME=mihomo`. The file exists on branch `Alpha`, not on the default branch `main` (main is a stub). Evidence for linux `mihomo`.
- `fzh365/sub/TUN_Pass.yaml`: only source for `clash-verge.exe` (small personal repo, 2026-11-27).
- Homebrew cask checks: `qbittorrent` and `deluge` casks are `disable!`d (2026-09-01, gatekeeper) but still declare the `.app` artifact; both dirs are already in the frozen floor. `qbittorrent` uses `app "qbittorrent.app", target: "qBittorrent.app"` so the installed dir is `/Applications/qBittorrent.app`.

## Source repos by maintenance (as of 2026-12-01)

Active (pushed within ~2 weeks): Loyalsoldier/clash-rules (release 2026-11-30), blackmatrix7/ios_rule_script (clone HEAD 2026-10-27),
ACL4SSR/ACL4SSR (2026-11-29), LM-Firefly/Rules (2026-11-27), IvanSolis1989/Smart-Config-Kit (2026-11-28), zyxtoworld/rules (pushed 2026-11-28),
AIsouler/MyClash (2026-11-30), lainbo/gists-hub (2026-11-29), qist/xray (2026-12-01), lzy1377/ClashRule (2026-11-19).
Older / smaller personal repos used for a few names: XinSSS/AdditionalRuleList (2026-11-03), liristy/ssrules (2026-10-30), kn007/patch (2026-07),
LzNOHentai/ScriptPublic (file 2024-07), waynespace/waynespace.github.io (file 2024-11), Teraflopst/articles (2026-10-05), fzh365/sub (2026-11-27).
szkane/ClashRuleSet last commit 2026-10-15.

## Empty / unusable sources

- blackmatrix7 `rule/Clash/{115,Aliyun,BaiduNetDisk,AnyDesk,Parsec,RustDesk,Sunlogin,ToDesk,Proxy,ProxyClient}`: domain rules only, no PROCESS-NAME. (`RemoteDesktop/RemoteDesktop.list`, `Direct/Direct.list`, `Download/Download.list` have them.)
- ACL4SSR `ProxyClient.list`: no PROCESS-NAME lines.

## Dropped candidates and why

Not on the list (no evidence found, or rule/scope):
- `downloadserver.exe` (PikPak): excluded by instruction (generic `*server.exe`; only lab evidence; XinSSS list has it but it was told to be left out).
- `devcon.exe`, `driverinstaller.exe`, `crashreport.exe` (all dropped): szkane RemoteDesktop.list does list them, but they are Microsoft/third-party generic helper names with no network traffic worth bypassing and no clear owner app; matching them would bypass any unrelated process of that name.
- `leaf` / `leaf.exe` (Loyalsoldier, qist proxy list): too generic a process name on Linux/macOS/Windows.
- `xdm` on Linux: `xdm` is the X Display Manager there; only `xdm.exe` / `xdman.exe` kept for Windows.
- `115browser.exe` (cn.yaml `115Browser*`): no community list contains it. Only the macOS `/Applications/115Browser.app` (cask) kept. Windows 115 names kept: `115.exe`, `115chrome.exe`, `115desktop.exe`.
- `todesk_remoteassistance.exe`: seen in one local file not in the indexed set; dropped (no verified path).
- Linux `anydesk`, `teamviewer`, `todesk`, `sunloginclient`: lists only have capitalised macOS-style names (`AnyDesk`, `TeamViewer`, `ToDesk`); the lower-case Linux binary names have no `oss:` source, so left out.
- macOS casks with no `app` artifact (pkg installers) so no `.app` dir can be cited: awesun, parsec, sunlogincontrol, teamviewer, tailscale-app, zerotier-one, uuremote, clash-party, nutstore, quarkclouddrive, biglybt, jdownloader, vuze, mega.
- macOS casks deprecated/unmaintained or not wanted: v2rayu, shadowsocksx-ng, v2ray-unofficial, clashx (cask gone), aria2d, ariang, persepolis cask.
- Out of scope: games and launchers (YuanShen.exe, StarRail.exe, WeGame.exe, Endfield.exe ...), chat/media apps in the same lists (WeChat, QQ, Douyin, Bilibili, music), security suites (HipsDaemon, 360*), `Navicat*`, `ts3client_win64.exe`, `localsend_app.exe`, `syncthing.exe`, GoodSync (`gs*`), `Sunshine.exe`/`sunshinesvc.exe` (game streaming), `teams.exe`, `RpcMediaDecoderEx.exe`.
- Overseas cloud drives: Google Drive, OneDrive, Dropbox, MEGAsync / MegaDownloader, `GoogleDriveFS.exe`.
- Guessy names present in only one list and not a known real binary: `QuarkNetdisk.exe`, `motrix-next*`, `Internet Download Manager.exe`, `Ninja Download Manager.exe`, `MegaDownloader.exe`, `kget.exe`, `uget.exe` kept (real), `deluge-gtk` kept (real), `cfnat-*`, `ech-*.exe`, `yx_windows_amd64.exe`, `A HUB.exe`, `lucky_android`, `NodeBaby*`, `nblink`, `owjdxb.exe`, `xmqtunnel`, `NeteaseUUBrowser.exe` (a browser), `Weixin`-class apps.
- Cloud drives with no source anywhere I could reach: 天翼云盘 (Cloud189), 移动云盘/139, 360 云盘, 迅雷云盘 (is Thunder), 联想乐云, 百度网盘 sub-binaries beyond `baidunetdiskhost.exe`/`baidunetdiskrender.exe`, `alipan.exe`, `123云盘.exe`.
- Frozen-floor names that are NOT in this file: only `downloadserver.exe` (intentional).

## Known gaps worth the owner's attention

- The old webapp list sent plain macOS binaries (`aria2c`, `qbittorrent-nox`, `transmission-*`, `deluge*`, `ktorrent`, `biglybt`) to macOS too. Schema v3 has `linux:` (applied on Linux only) and `darwin_dirs:` (bundles only), so Homebrew-installed plain binaries on macOS are no longer covered by this file. The webapp floor still covers them if it keeps UNIX_APPS for macOS.
- `lab:2026-12-01-win11` is used once, for `xllite.exe` (present in downloader-apps.ts, no community list contains it).

## Removed in review (2026-12-01)

- `quark.exe`, `115chrome.exe`, `/Applications/115Browser.app`: browsers; a browser going direct defeats the tunnel.
- Linux `biglybt`: BiglyBT runs as `java` on Linux, so the name never matches.
