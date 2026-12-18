## 硬件与无线

命中信号：固件、JTAG、UART、SPI、RFID、门禁、WiFi 握手包、侧信道。

### 固件提取

```bash
binwalk -Me firmware.bin          # 递归解包
binwalk -E firmware.bin           # 熵分析，找压缩/加密段
strings -n 8 firmware.bin | grep -Ei "passwd|admin|key|token"
# 常见文件系统：squashfs / cramfs / jffs2
unsquashfs -d rootfs rootfs.squashfs
```

拿到了 rootfs 之后：找 `/etc/shadow`、硬编码密钥、启动脚本里的调试口、web 服务的 CGI。

### UART / JTAG

```bash
# 找 UART 三个/四个焊盘：TX / RX / GND /（VCC）。用万用表量 GND，TX 空闲为高
# 波特率常见 115200
picocom -b 115200 /dev/ttyUSB0
# OpenOCD 接 JTAG
openocd -f interface/ftdi/ft232h.cfg -f target/stm32f1x.cfg
```

### WiFi

```bash
# 抓握手包
airmon-ng start INTERFACE
airodump-ng -c CH --bssid BSSID -w CAP_FILE INTERFACE
aireplay-ng -0 5 -a BSSID -c CLIENT INTERFACE
# 转 hc22000 后离线跑
hcxpcapngtool -o capture.hc22000 CAP_FILE-01.cap
hashcat -m 22000 capture.hc22000 WORDLIST -O
```

WPA3 的 SAE 握手走的是不同流程；WPS 的 PIN 面（`reaver`）只对开着 WPS 的 AP 有效。

### 邪恶双子 / 强制门户

起一个同名 SSID + 更强信号，跑 DHCP + DNS 劫持，把任意 HTTP 请求解到登录页。WPA-Enterprise 面走伪造 RADIUS，收内层凭据。

### RFID / 门禁

```bash
# 低频 125kHz：Proxmark3 读卡
lf search
# 高频 13.56MHz：Mifare Classic，默认密钥试
hf mf chk --1k
hf mf dump
```

韦根协议：数据线 D0/D1 各拉低表示 0/1，用逻辑分析仪或者干脆用 Proxmark 直接模拟已读到的卡号。

### 侧信道（简要）

功耗分析（DPA/SPA）、电磁、时序。实际做的是「采样 → 对齐 → 相关分析」，工具链是 ChipWhisperer。不是每种实现都能打出来，样本量与对齐质量决定成败。
