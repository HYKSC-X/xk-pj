# 工具链清单（按用途分类）

工具链清单：54 条公开项目，按 11 个类目组织。
用法：这一层不安装任何东西，只提供「这类任务该用哪个工具 + 规范调用方式」的查表。

## AI

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| garak | LLM vulnerability and jailbreak scanner | `garak --target_type openai --target_name <model> --spec probes.encoding.InjectBase64 -g 1` | NVIDIA/garak |

## Android

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| garlic | APK/DEX/JAR fast decompiler and string search | `garlic -d out/ app.apk` | neocanable/garlic |
| jadx | DEX/APK to Java decompiler | `jadx -d out/ app.apk` | skylot/jadx |
| apktool | APK unpack/repack, smali and resources | `java -jar apktool.jar d app.apk -o out/` | iBotPeaches/Apktool |
| androguard | APK static analysis (manifest, call graph) | `python -c "from androguard.core.apk import APK; ..."` | androguard/androguard |
| unidbg | Android native SO emulation | `java -jar unidbg-android.jar ...` | zhkl0228/unidbg |
| MobSF | All-in-one mobile static/dynamic security assessment | `upload APK/IPA in MobSF; REST API on :8000` | MobSF/Mobile-Security-Framework-MobSF |
| objection | Frida-backed runtime mobile exploration | `objection -g com.example.app explore` | sensepost/objection |
| Quark Engine | Obfuscation-neglect Android malware scoring | `quark -a app.apk -s` | ev-flow/quark-engine |
| APKiD | Packer/protector/obfuscator identification for APKs | `apkid app.apk` | rednaga/APKiD |
| fernflower | Java bytecode decompiler | `java -jar fernflower.jar classes/ out/` | JetBrains/fernflower |
| rustFrida | Android ARM64 dynamic instrumentation | `rustfrida --spawn <package>` | kkkbbb/rustFrida |

## Code

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| Semgrep | Pattern-based source audit and bug-variant discovery | `semgrep --config auto .` | semgrep/semgrep |
| Joern | Code property graph for source/binary data-flow queries | `joern --script query.sc` | joernio/joern |

## Firmware

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| binwalk | Firmware image analysis and embedded-file extraction | `binwalk firmware.bin` | ReFirmLabs/binwalk |
| unblob | Extract files from firmware/container formats | `unblob -e out firmware.bin` | onekey-sec/unblob |

## General

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| dex2jar | DEX to JAR conversion | `d2j-dex2jar classes.dex` | pxb1988/dex2jar |
| CFR | Java decompiler | `java -jar cfr.jar classes.jar` | leibnitz27/cfr |
| nmap | Network/port scanning | `nmap -sV target` | nmap/nmap |
| Wireshark | Packet capture/analysis | `tshark -r capture.pcap` | wireshark/wireshark |

## Malware

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| pe-inspector | PE malware inspection | `pe-inspector sample.exe` | la-1314/pe-inspector |
| Volatility 3 | Memory forensics framework | `vol -f memory.raw windows.pslist` | volatilityfoundation/volatility3 |
| oletools | Office/OLE macro and document analysis | `olevba sample.doc` | decalage2/oletools |
| PE-sieve | Detect and dump in-memory implants/injections | `pe-sieve64.exe /pid <pid>` | hasherezade/pe-sieve |
| hollows_hunter | Scan running processes for hollowing/injection | `hollows_hunter64.exe /loop` | hasherezade/hollows_hunter |

## Native

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| headless-ida | IDA headless scripting (requires IDA Pro) | `python -m headless_ida ...` | DennyDai/headless-ida |
| radare2 | Command-line reverse-engineering framework | `r2 -A sample.bin` | radareorg/radare2 |
| Ghidra | NSA reverse-engineering suite | `ghidraRun` | NationalSecurityAgency/ghidra |
| Detect It Easy | Packer/compiler detection | `diec sample.exe` | horsicq/Detect-It-Easy |
| UPX | Executable packer/unpacker | `upx -d packed.exe` | upx/upx |
| Rizin | Command-line reverse-engineering framework (radare2 fork) | `rizin -A sample.bin` | rizinorg/rizin |
| capa | Identify capabilities in executables (ATT&CK/MBC mapping) | `capa sample.exe` | mandiant/capa |
| FLOSS | Extract obfuscated/stack strings from malware | `floss sample.exe` | mandiant/flare-floss |
| YARA | Pattern matching for malware classification | `yara rule.yar sample.exe` | VirusTotal/yara |
| angr | Symbolic execution and binary analysis platform | `python -c "import angr; p=angr.Project(\` | angr/angr |
| pwntools | Exploit development and CTF toolkit | `pwn checksec ./bin` | Gallopsled/pwntools |
| ROPgadget | Find ROP/JOP gadgets in binaries | `ROPgadget --binary ./bin` | JonathanSalwan/ROPgadget |
| GhidraMCP | MCP bridge exposing Ghidra analysis to agents | `install extension in Ghidra 12.1.4, then run ghidra-mcp` | LaurieWired/GhidraMCP |

## Protocol

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| WeakPassDetect | Weak-password detection | `python weak_passwd_detect.py ...` | Pick-program/WeakPassDetect |

## Runtime

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| Frida | Cross-platform dynamic instrumentation | `frida -U -f <package> -l hook.js` | frida/frida |

## Web

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| Scrapling | Adaptive web scraping / anti-bot handling | `python -m scrapling ...` | D4Vinci/Scrapling |
| wxapkg-unpacker | WeChat mini-program package decrypt/unpack | `wxunpacker -h` | zgqwork/wxapkg-unpacker |
| ip_checker | IP liveness probe | `ip_checker -f ips.txt` | test692618/ip_checker |
| CipherBridge | Encryption/signature analysis bridge | `CipherBridge --help` | CuriousLearnerDev/CipherBridge |
| Nuclei | Template-driven vulnerability scanning | `nuclei -u https://target -severity high,critical` | projectdiscovery/nuclei |
| ffuf | Fast web content and parameter fuzzing | `ffuf -w wordlist.txt -u https://target/FUZZ` | ffuf/ffuf |
| mitmproxy | TLS-intercepting HTTP proxy for capture and replay | `mitmproxy -p 8080` | mitmproxy/mitmproxy |
| Impacket | Windows network protocol toolkit (SMB/WMI/Kerberos) | `python -m impacket.examples.secretsdump -h` | fortra/impacket |
| NetExec | Network/AD service execution and enumeration | `nxc smb 10.0.0.0/24 -u user -p pass` | Pennyw0rth/NetExec |
| sqlmap | Automated SQL injection detection and exploitation | `python sqlmap.py -u "http://target/?id=1" --batch` | sqlmapproject/sqlmap |

## Windows

| 工具 | 用途 | 调用 | 仓库 |
|---|---|---|---|
| VMPStaticUnpacker | VMProtect static unpacking | `VMPStaticUnpacker.exe sample.exe` | YuroGod/VMPStaticUnpacker |
| x64dbg | Windows user-mode debugger | `x64dbg.exe sample.exe` | x64dbg/x64dbg |
| x64dbg-mcp | MCP bridge for x64dbg | `install plugin into x64dbg plugins/` | SetsunaYukiOvO/x64dbg-mcp |
| HashDump-BypassEDR | EDR-resistant hash dump helper | `BootKey.exe` | AabyssZG/HashDump-BypassEDR |

