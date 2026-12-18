## 游戏与外挂

命中信号：外挂、辅助、透视、自瞄、骨骼、内存修改、注入游戏、反作弊对抗。

### 三条技术路线

1. **读内存**：`ReadProcessMemory` 读实体列表，找到本地玩家与敌方的基址偏移。
2. **写内存**：改坐标、改血量、改弹药——`WriteProcessMemory`，或直接改物理量。
3. **驱动层**：反作弊在用户态扫内存时，读写放进内核驱动里做，绕过 `OpenProcess` 句柄检测。

### 找偏移的标准流程

```
1. 用 Cheat Engine 扫一个会变的数值（血量、坐标）
2. 缩小范围 → 找到绿色静态地址 → 看指针链
3. 换一次进程重启，验证指针链是否稳定
4. 用指针链 + 模块基址算出偏移，写成 [module+OFFSET] 形式
5. 每次游戏更新后重复，偏移会变
```

### 注入

```cpp
// 经典 DLL 注入骨架
HANDLE proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, PID);
void* buf = VirtualAllocEx(proc, nullptr, path.size() + 1, MEM_COMMIT, PAGE_READWRITE);
WriteProcessMemory(proc, buf, path.c_str(), path.size() + 1, nullptr);
HANDLE th = CreateRemoteThread(proc, nullptr, 0,
    (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"), buf, 0, nullptr);
```

更隐蔽的三种：`QueueUserAPC`（要线程在 alertable wait）、`SetWindowsHookEx`、手工映射（`NtCreateSection` + `NtMapViewOfSection`，不产生 LoadLibrary 事件）。

### 反作弊对抗（原理层）

- 特征扫描：把 DLL 特征码从内存里抹掉（`.text` 段恢复、PE 头清零）。
- 句柄检测：`OpenProcess` 被 hook，就改用内核驱动或 `NtOpenProcess` 直调。
- 完整性检测：对 `.text` 做 CRC，对 `NtWriteVirtualMemory` 做检测——反制手段是 inline hook 恢复与硬件断点。
- 遥测：服务端统计异常命中率，这类检测不靠本地，靠行为分布。

### 渲染层（透视）

从游戏进程拿视图矩阵（`ViewMatrix`）+ 实体坐标 → 世界坐标转屏幕坐标 → 在 overlay 里画框。overlay 用独立透明窗口而不是注入的 `Present` hook，能避开一部分渲染检测。

### 自瞄

读骨骼点 → 算屏幕距离 → 平滑移动鼠标（`mouse_event` 太直白，用 `SendInput` 加抖动或直接写视图矩阵）。判据在「像人」：有反应延迟、有超调、不锁头。

### 输出形态

给偏移、给注入方式、给每次更新的重新定位步骤。**偏移一定标「会随版本失效」，不标的就是在骗人。**
