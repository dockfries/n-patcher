# NPatcher 逆向记录

本文记录对 mk124 / H.Armor 的原始 Windows 插件 `NPatcher.dll` 的静态逆向，以及复刻版在
SA-MP 0.3.7-R2-2-1 上的动态验证。复刻版源码在 [`src/npatcher.cpp`](../src/npatcher.cpp)。

## 输入与身份

| 文件 | 格式 | SHA-256 |
| --- | --- | --- |
| `NPatcher.dll`（原始） | PE32 DLL, x86, 58880 bytes | `67B2F2012A586BB90888F60F688E7AD5998A6B7637E96178605147919F7087BC` |
| `samp037R2-2-1/samp-server.exe` | PE32, x86, 950272 bytes | `62F846CE73EC301125C2EB896CF24CE6A5D02C0BE6E897CDD358BC84287FE320` |
| `samp037R2-2-1/samp03svr` | ELF32 i386, 1416856 bytes | `0CDFA430392986B3A60F0B3BF6A641175679C3285FB452E1BDCF63321CFD9873` |

后两个文件分别与 SAMP-File-Archive 镜像的官方
`samp037_svr_R2-2-1_win32.zip` 和 `samp037svr_R2-2-1.tar.gz` 内成员逐字节一致
（压缩包 SHA-256：`781DB1D35A3D74FEE84952D8D22731C8ABBC78CC6BAA571B65BD4D5D366FBE78`、
`83B274C214AA42331FA147DED69278658816E8F4FDCE6F285E3BCD0198E1E596`）。
两者版本字符串都是 `v0.3.7-R2`。

## NPatcher.dll 做了什么

它是 SA-MP 的 AMX 插件：导出 `Supports`、`Load`、`Unload`、`AmxLoad`、`AmxUnload`。
`Supports()` 返回 `0x10200`（`SUPPORTS_VERSION(0x200) | SUPPORTS_AMX_NATIVES(0x10000)`），
`AmxLoad/AmxUnload` 直接返回 0，`Unload` 是空函数，所以加载后不会卸载/恢复已改写的代码。

### 1. 定位昵称校验函数

`Load(void **ppData)`（RVA `0x1010`）：

- 把 `ppData[0]` 存成日志回调（`logprintf`），把 `ppData[16]`（`pAMXFunctions`）保存到
  `0x1000e838`（之后没有读取它）。
- `GetModuleHandleA(NULL)` 取**当前主模块**（即 `samp-server.exe`），在它的可执行内存页里
  搜索 12 字节模式（RVA `0xDCC0`）：

  ```text
  8D 9B 00 00 00 00  3C 30  7C 04  3C 39
  ```

  实际只在 Windows EXE 中找到一次：VA `0x00468D3A`。NPatcher 将命中地址减 `0xA`，
  得到 `0x00468D30` —— 昵称校验函数的入口。
- 用 `VirtualProtect`/`FlushInstructionCache` 在进程内存里装一个 Detours 风格的内联钩子，
  把 `0x00468D30` 改为跳到 RVA `0x10E0` 的替代函数。原钩子引擎还会分配 trampoline、
  暂停/恢复线程并把线程上下文中落在补丁区的 EIP 重定向；它还在主模块 DOS 头 `+0x1C`
  写入 `Detours!` 标记。没有文件写入 API 调用，补丁不落盘。

Windows 服务器里三个调用点（`0x479BFF`、`0x491B59`、`0x496A26`）分别是改名、NPC/连接
与普通连接握手路径，都会调用 `0x468D30`；校验失败就拒绝改名/连接。

### 2. 第二个钩子：CharLowerA

- `.text` 中的静态初始化器 `0x10008C10` 把 `USER32.dll!CharLowerA` 的 IAT 指针复制到
  `0x1000e83c`。
- `Load` 随后以 `0x10001140` 为替代函数，把 `USER32!CharLowerA` 的入口也做成内联钩子
  （本机运行时目标为 `0x76b73bf0`，即 `user32!CharLowerA`）。
- 替代函数 `0x10001140` 只改一种情况：

  ```asm
  mov eax,[esp+4]        ; lpsz
  mov ecx,eax
  and ecx,0xffff0000
  cmp ecx,0xffff0000
  je  return_original_value   ; 高16位==0xffff：原样返回，不调用原 API
  jmp [real_CharLowerA]        ; 其余参数原样转发
  ```

`CharLowerA` 的参数高 16 位非零时会被当成字符串指针。SA-MP 的 AMX 字符处理辅助函数
（`samp-server.exe` 的 `0x4061C0` 附近）会把字符单元值直接传给 `CharLowerA`；高字节被
符号扩展为 `0xFFFFxxxx` 时，原 API 会把它当指针访问。这个 guard 避免了那类访问。
在 Linux 服务端没有 USER32 / `CharLowerA`，因此复刻版不需要第二个钩子。

### 3. 原始昵称字符规则与补丁后的规则

原始函数 `0x468D30`（Linux `0x080D5B30`）按字节检查 C 字符串，合法字符仅
`0-9 A-Z a-z [ ] _ $ = ( ) @ .`，遇到其他 ASCII 返回 1（拒绝），全合法返回 0（接受）。

NPatcher 替换后的 `0x100010E0` 不调用原函数，而是使用新的字节表。完整规则是：

```text
0x28-0x29, 0x2B-0x2E, 0x30-0x39, 0x40-0x5B,
0x5D-0x7B, 0x7D-0x7E, 0x3B, 0x3D, 0x80-0xFF
```

即放行 ASCII `()+,-.;=@[]^_`、反引号、`{}~`、大小写字母、数字，以及**全部高位字节 0x80–0xFF**。
相比原服务器：

- 新增 ASCII（9 个）：`+`、`,`、`-`、`;`、`^`、反引号、`{`、`}`、`~`。
- 删除了原允许的 `$`。
- 新增所有高位字节；所以 GBK/Shift-JIS 等多字节编码的字节可以被接受。
- 仍拒绝：控制字符、空格、`! " # % & ' * / : < > ? \ |` 和 DEL `0x7F`（以及上面被删的 `$`）。

因此“NPatcher 就是把所有字节全部放行”并不准确：它没有改长度限制或重名检查，也仍拒绝
上面列出的 ASCII 字符；只是对高位字节的处理从逐字符判断变成了整段放行。复刻版的
`src/np_policy.h` 与单元测试 `tests/test_policy.cpp` 逐字节记录了该表。

## 复刻版如何做

- **Windows x86**：扫描主模块可执行节中的 90 字节原函数签名，命中原函数后写入
  `E9 rel32` + NOP，跳到本项目自己的 `validate_nickname`；原字节保存在内存里，`Unload`
  时恢复。用主模块 IAT 中的 `USER32!CharLowerA` 槽位换成等价的 `0xFFFFxxxx` guard，
  其余输入转发到保存的原始 `CharLowerA` 指针。
- **Linux i386**：通过 `dl_iterate_phdr` 在主的可执行 PT_LOAD 中搜索 117 字节签名，
  命中官方 `samp03svr` 的 `0x080D5B30` 后，按 W^X 顺序把页临时改成 RW（不含 EXEC）、
  写入 `E9 rel32` 补丁，再恢复 RX 并清指令缓存；不会请求 `PROT_WRITE | PROT_EXEC`。
  若 SELinux 的 `execmod` 策略拒绝把已修改的文件映射重新设为可执行，`mprotect` 会失败，
  `Load` 返回失败。没有与 `CharLowerA` 对应的钩子。
- 两个平台都用同一份 `policy::is_allowed_byte` / `validate_nickname` 字节表。
  未匹配到签名时 `Load` 返回 0，并打印 unsupported，不会盲目写内存。
- 导出的五个 SA-MP 插件符号、调用约定和 `Supports()` 返回值与原 DLL 保持兼容。

## 动态验证

### Windows

在临时目录中使用官方 Windows 服务端、`server.cfg` 的 `plugins NPatcher`，加载的是
本项目编译的 DLL。日志出现 `[NPatcher] nickname hook installed.`；远端读取
`0x00468D30` 的内存为 `E9 CB 82 CB 73 90 90 90 90 90`。通过 `CreateRemoteThread`
直接调用补丁后的函数得到（返回值低字节：0 接受 / 1 拒绝）：

| 输入 | 原版 | 打补丁后 |
| --- | ---: | ---: |
| `Alice` | 0 | 0 |
| `Alice+` | 1 | 0 |
| `Alice$` | 0 | 1 |
| `Alice ` | 1 | 1 |
| `abc;def` | 1 | 0 |
| `abc\def` | 1 | 1 |
| CP1251 的 `Игрок` (`C8 E3 F0 EE EA`) | 1 | 0 |

同样用原 `NPatcher.dll` 实际加载后调用，结果一致。原 DLL 与复刻版都实际启动了服务端；
测试仅写临时目录，原始二进制哈希未变。
进一步把 `0x01..0xFF` 各作为一个单字节 C 字符串，分别调用原版与复刻版打补丁后的
校验函数：二者对全部 255 个输入的返回值完全一致，也与 `np_policy.h` 的模型一致。
原始结果见 [byte-table-original-vs-reimpl.txt](verification/byte-table-original-vs-reimpl.txt)。

### Linux

用 QEMU 的 i386 机器、Alpine 7.3.9-0-lts x86 内核、Debian bookworm i386 glibc 2.36 / libstdc++6
运行官方 `samp03svr`。在同一插件列表里，先加载一个探针 `.so`，再加载本项目
`NPatcher.so`，最后再加载同一个探针 `.so`（分别命名）。探针调用 `0x080D5B30`：

```text
打补丁前  Alice=0 plus=1 dollar=0 space=1 cp1251=1 high=1 semicolon=1 backslash=1
[NPatcher] samp03svr nickname validator hooked at 0x080d5b30
打补丁后  Alice=0 plus=0 dollar=1 space=1 cp1251=0 high=0 semicolon=0 backslash=1
```

随后从 `/proc/<pid>/mem` 读出的 `0x080D5B30` 为
`E9 7B 2E 8B AF 90 90 90 90 90`。这说明 Linux 上编译的 `.so` 确实能在真正的
`samp03svr` 进程内定位、改写并改变昵称校验结果。验证脚本：
[`tests/probe_plugin_linux.c`](../tests/probe_plugin_linux.c)、
[`research/qemu_init.c`](../research/qemu_init.c)。

原始输出已保存：[Windows 日志](verification/windows-r2-2-1.log)、
[Linux QEMU 日志](verification/linux-qemu-r2-2-1.log)。

### 历史版本静态扫描

把 SAMP-File-Archive 中 17 个历史服务器归档取出可执行文件后，同一个 90 字节
Windows 签名和同一个 117 字节 Linux 签名**全部精确命中**（0.3c R5、0.3d-R2、0.3e-R2、
0.3x-R2、0.3z-R4、0.3.7-R2-1/R2-1-1/R3、0.3.8-RC4-1、0.3.DL-R1 等，见
[`history-signature-scan.txt`](history-signature-scan.txt)）。因此当前精确签名扫描器
能够覆盖这些版本；但除 0.3.7-R2-2-1 外尚未逐一做完整运行验证，README 将“已动态验证”与
“同签名静态命中”分开列出。复刻时的 `ValidNickName` 签名思路与
[Advanced-SA-NickName](https://github.com/KrYpToDeN/Advanced-SA-NickName) 一致。
额外做过一次冒烟：把复刻版 DLL 直接装到官方 0.3c R5 Windows 服务端，日志显示
`nickname validator hooked at 0x00467f40` 且插件 `Loaded.`；没有在该旧版上重复完整的
输入行为测试。

## 现代替代与参考

open.mp 自 v1.1.0.2612 起提供
[`AllowNickNameCharacter`](https://open.mp/zh-CN/docs/scripting/functions/AllowNickNameCharacter)，
按字节生效，无需内存补丁：

```pawn
for (new i = 0; i < 256; i++)
    AllowNickNameCharacter(i, true);
```

GBK 等编码的多字节字符串因此可按字节白名单处理。历史签名与 SA-MP 版本资料参考了
KrYpToDeN 的 [Advanced-SA-NickName](https://github.com/KrYpToDeN/Advanced-SA-NickName)
及 [SAMP-File-Archive](https://github.com/Se8870/SAMP-File-Archive)。
