# NPatcher — legacy SA-MP nickname character patch

English | [简体中文](README.zh-CN.md)

This is a C++17 reverse-engineered reimplementation of **NPatcher (NamePatcher for SA-MP Server 0.3)**
by mk124 / H.Armor, not the original authors' release. Loaded through SA-MP's `plugins` configuration,
it patches the nickname validator in memory when a legacy server starts.
The build does not hard-code an address for one version: the official **0.3.7-R2-2-1** Windows and
Linux servers have been fully verified at runtime, and the same validator signature also matched
statically in 17 other historical archive samples (see Support scope).

> **Outdated project notice.** New projects do not need this plugin. open.mp includes
> [`AllowNickNameCharacter`](https://open.mp/docs/scripting/functions/AllowNickNameCharacter)
> (since v1.1.0.2612). It works on a per-byte basis; GBK and other CJK encodings are multibyte,
> so all bytes can be allowed like this:
>
> ```pawn
> for (new i = 0; i < 256; i++)
>     AllowNickNameCharacter(i, true);
> ```
>
> This project is only for research / compatibility with the unmaintained legacy SA-MP 0.3.x servers.

## Quick start

1. On GitHub, open **Actions → build → Run workflow** to start the build manually, then download the
   only artifact named `NPatcher` (the downloaded file is `NPatcher.zip`, containing only
   `NPatcher.dll` and `NPatcher.so`) and extract it.
2. Put the plugin for your platform in the server root's `plugins/` directory:
   - Windows: `plugins/NPatcher.dll`
   - Linux: `plugins/NPatcher.so`
3. Edit `server.cfg` and add the plugin to the `plugins` line:

   ```ini
   ; Windows
   plugins NPatcher
   ; Linux
   ; plugins NPatcher.so
   ```

   Other plugins can share the line, for example `plugins NPatcher.so streamer.so`.
4. Restart `samp-server.exe` or `samp03svr` normally. The log line
   `[NPatcher] nickname hook installed.` means success; on a version mismatch it reports an explicit
   error instead of writing to a wrong address.

The original plugin only relaxes the character set. It does **not** change length limits,
duplicate-name checks, or other rules. Nor does it literally allow "any byte": original NPatcher
additionally allows `0x80–0xFF`, plus ASCII `()+,-.;=@[]^_`, backtick, and `{}~` (see the
reverse-engineering notes).

## Building from source

```sh
# Linux (x86, requires g++-multilib)
make                          # -> dist/NPatcher.so

# Windows (x86; from Visual Studio Developer PowerShell)
cmake -S . -B build/windows -A Win32
cmake --build build/windows --config Release
# -> build/windows/Release/NPatcher.dll

# Optional: package both local build outputs as NPatcher.zip
python scripts/package.py
```

GitHub Actions **builds only when triggered manually** (`workflow_dispatch`; it does not run on
push or pull request). A single Windows job builds the DLL with MSVC and cross-compiles the i386
Linux SO with Zig, then uploads those two files directly as one artifact named `NPatcher`.
GitHub generates the one and only `NPatcher.zip`, containing `NPatcher.dll` and `NPatcher.so` only.
There is no second ZIP layer, and README, LICENSE, and docs are not included.

## Support scope

| Status | Windows x86 `samp-server.exe` | Linux i386 `samp03svr` |
| --- | --- | --- |
| **Fully verified at runtime** | 0.3.7-R2-2-1 | 0.3.7-R2-2-1 |
| **Static signature matches** (the build will patch; not individually run) | 0.3c R5, 0.3e R2, 0.3x R2 patch1, 0.3z R4, 0.3.7 R2-1-1, 0.3.7 R3, 0.3.8 RC4-1, 0.3.DL R1 | 0.3c R5, 0.3d R2, 0.3e R2, 0.3x R2 patch1, 0.3z R4, 0.3.7 R2-1, 0.3.7 R3, 0.3.8 RC4-1, 0.3.DL R1 |

Windows 0.3c R5 has also passed an actual-load smoke test. All 17 samples are official historical
archives from SAMP-File-Archive; see the
[signature scan results](docs/history-signature-scan.txt) for the complete hit list and offsets.
A static match means the original validator's 90/117-byte signature is byte-for-byte identical, and
the current build will attempt to patch it; it does not mean that full input behavior was tested
on every version. SHA-256 hashes of the official 0.3.7-R2-2-1 binaries fully verified at runtime:
Windows `62F846CE73EC301125C2EB896CF24CE6A5D02C0BE6E897CDD358BC84287FE320`,
Linux `0CDFA430392986B3A60F0B3BF6A641175679C3285FB452E1BDCF63321CFD9873`.
See the [reverse-engineering notes](docs/REVERSE_ENGINEERING.md) (Chinese) for details.
Reference projects:
[Advanced-SA-NickName](https://github.com/KrYpToDeN/Advanced-SA-NickName) and
[SAMP-File-Archive](https://github.com/Se8870/SAMP-File-Archive).

## License

[MIT](LICENSE) © mk124, npatcher-contributors
