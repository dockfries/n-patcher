# NPatcher — 旧版 SA-MP 昵称字符补丁

[English](README.md) | 简体中文

这是对 mk124 / H.Armor 的 **NPatcher (NamePatcher for SA-MP Server 0.3)** 的 C++17 逆向复刻，
不是原作者发布版。它通过 SA-MP 的 `plugins` 配置加载，在旧版服务器启动时修补内存中的昵称校验函数。
构建不写死某一版本的地址：**0.3.7-R2-2-1** 的官方 Windows / Linux 服务端已完整动态验证；
同一校验函数签名还在 17 个更早/相邻的历史归档样本中静态命中（见支持范围）。

> **过时提示。** 新项目不需要这个插件。open.mp 已内置
> [`AllowNickNameCharacter`](https://open.mp/zh-CN/docs/scripting/functions/AllowNickNameCharacter)
> （从 v1.1.0.2612 起）。它按字节放行；汉字 GBK 是多字节编码，所以可以这样允许全部字节：
>
> ```pawn
> for (new i = 0; i < 256; i++)
>     AllowNickNameCharacter(i, true);
> ```
>
> 本项目只用于研究 / 兼容已经停止维护的旧版 SA-MP 0.3.x。

## 快速开始

1. 在 GitHub 的 **Actions → build → Run workflow** 手动运行构建，下载唯一名为 `NPatcher`
   的 artifact（下载文件即 `NPatcher.zip`，仅含 `NPatcher.dll`、`NPatcher.so` 两个文件）并解压。
2. 把对应平台的插件放进服务器根目录的 `plugins/`：
   - Windows：`plugins/NPatcher.dll`
   - Linux：`plugins/NPatcher.so`
3. 编辑 `server.cfg`，在 `plugins` 行加入：

   ```ini
   ; Windows
   plugins NPatcher
   ; Linux
   ; plugins NPatcher.so
   ```

   一行里可以和其他插件并列，例如 `plugins NPatcher.so streamer.so`。
4. 正常重启 `samp-server.exe` 或 `samp03svr`。日志出现
   `[NPatcher] nickname hook installed.` 即成功；版本不匹配时会明确报错而不是改错地址。

原插件只放宽字符集，**没有**改长度限制、重名检查或其他规则。它也不是字面意义上的“任意字节全放行”：
原 NPatcher 额外放行 `0x80–0xFF`，以及 ASCII `()+,-.;=@[]^_` 和反引号、`{}~`（详见逆向记录）。

## 从源码构建

```sh
# Linux (x86, 需要 g++-multilib)
make                          # -> dist/NPatcher.so

# Windows (x86; 在 Visual Studio Developer PowerShell 中)
cmake -S . -B build/windows -A Win32
cmake --build build/windows --config Release
# -> build/windows/Release/NPatcher.dll

# 可选：本地把两个构建结果打成 NPatcher.zip
python scripts/package.py
```

GitHub Actions **只在手动触发时构建**（`workflow_dispatch`，不会因 push 或 pull request 自动运行）。
它在一个 Windows 任务里用 MSVC 构建 DLL、用 Zig 交叉编译 i386 Linux SO，然后直接上传这两个
文件为一个名为 `NPatcher` 的 artifact。GitHub 会生成唯一的 `NPatcher.zip`，里面只有
`NPatcher.dll` 和 `NPatcher.so`，不再套第二层 ZIP，也不包含 README、LICENSE 或 docs。

## 支持范围

| 状态 | Windows x86 `samp-server.exe` | Linux i386 `samp03svr` |
| --- | --- | --- |
| **完整动态验证** | 0.3.7-R2-2-1 | 0.3.7-R2-2-1 |
| **同签名静态命中**（构建会改写，未逐一实跑） | 0.3c R5、0.3e R2、0.3x R2 patch1、0.3z R4、0.3.7 R2-1-1、0.3.7 R3、0.3.8 RC4-1、0.3.DL R1 | 0.3c R5、0.3d R2、0.3e R2、0.3x R2 patch1、0.3z R4、0.3.7 R2-1、0.3.7 R3、0.3.8 RC4-1、0.3.DL R1 |

另外 Windows 0.3c R5 做过实际加载冒烟。17 个样本均为 SAMP-File-Archive 的官方历史归档；
完整命中列表和偏移见 [签名扫描结果](docs/history-signature-scan.txt)。
静态命中表示原版校验函数的 90/117 字节签名完全相同，当前构建会尝试打补丁，但不等于已逐个
做完整输入行为验证。完整动态验证的 0.3.7-R2-2-1 官方二进制 SHA-256：
Windows `62F846CE73EC301125C2EB896CF24CE6A5D02C0BE6E897CDD358BC84287FE320`、
Linux `0CDFA430392986B3A60F0B3BF6A641175679C3285FB452E1BDCF63321CFD9873`。
详见[逆向记录](docs/REVERSE_ENGINEERING.md)。参考项目：
[Advanced-SA-NickName](https://github.com/KrYpToDeN/Advanced-SA-NickName)、
[SAMP-File-Archive](https://github.com/Se8870/SAMP-File-Archive)。

## License

[MIT](LICENSE) © mk124, npatcher-contributors
