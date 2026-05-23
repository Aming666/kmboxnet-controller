# kmboxnet 鼠标指令速查表

当前已知连接信息：

```text
设备 IP: 192.168.2.188
UDP 端口: 5144 或 32770，以你当前上位机/盒子设置为准
payload 长度: 72 bytes
固定包头: 32 dc 5c 34
```

如果你当前端口是 `5144`，命令里用：

```powershell
-Port 5144
```

如果你当前端口是 `32770`，命令里用：

```powershell
-Port 32770
```

下面示例先按你截图里的 `5144` 写。

## 1. 鼠标相对移动

PowerShell 版：

```powershell
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 5144 -X 10 -Y 100
```

含义：

```text
X  10  = 横向相对移动 +10
Y 100  = 纵向相对移动 +100
```

常用示例：

```powershell
# 向右移动 10
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 5144 -X 10 -Y 0

# 向左移动 10
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 5144 -X -10 -Y 0

# Y 正方向移动 10
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 5144 -X 0 -Y 10

# Y 负方向移动 10
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 move -DeviceHost 192.168.2.188 -Port 5144 -X 0 -Y -10
```

已确认 payload 字段：

```text
+0x14-0x17: X，相对移动，int32 小端有符号
+0x18-0x1b: Y，相对移动，int32 小端有符号
```

例子：

```text
X = 10   -> 0a 00 00 00
X = -10  -> f6 ff ff ff
Y = 100  -> 64 00 00 00
```

## 2. 鼠标按键

源码已经确认：鼠标按键字段是 payload 的 `+0x10-0x13`，类型是 `int32 little-endian`。

按键值是 bitmask：

```text
1  = 左键
2  = 右键
4  = 中键
8  = 侧键1
16 = 侧键2
```

直接命令：

```powershell
# 左键点击
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 click -DeviceHost 192.168.2.188 -Port 5144 -Button left

# 右键点击
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 click -DeviceHost 192.168.2.188 -Port 5144 -Button right

# 中键点击
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 click -DeviceHost 192.168.2.188 -Port 5144 -Button middle

# 侧键1点击
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 click -DeviceHost 192.168.2.188 -Port 5144 -Button side1

# 侧键2点击
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 click -DeviceHost 192.168.2.188 -Port 5144 -Button side2
```

按下/松开分开控制：

```powershell
# 左键按下
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 button -DeviceHost 192.168.2.188 -Port 5144 -Button left -State down

# 左键松开
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 button -DeviceHost 192.168.2.188 -Port 5144 -Button left -State up

# 右键按下
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 button -DeviceHost 192.168.2.188 -Port 5144 -Button right -State down

# 右键松开
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 button -DeviceHost 192.168.2.188 -Port 5144 -Button right -State up
```

## 3. 滚轮

源码已经确认：滚轮字段是 payload 的 `+0x1c-0x1f`，类型是 `int32 little-endian`。

```text
正数 = 一个方向
负数 = 反方向
```

具体正负方向以你的系统实际表现为准。

命令：

```powershell
# 滚轮 +1
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 wheel -DeviceHost 192.168.2.188 -Port 5144 -Delta 1

# 滚轮 -1
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 wheel -DeviceHost 192.168.2.188 -Port 5144 -Delta -1
```

## 4. 完整 payload 结构

```text
+0x00-0x03: mac/设备标识，例 32 dc 5c 34
+0x04-0x07: rand，随机混淆值
+0x08-0x0b: indexpts，操作序号
+0x0c-0x0f: cmd，命令码
+0x10-0x13: button，鼠标按键 bitmask
+0x14-0x17: x，int32 小端有符号
+0x18-0x1b: y，int32 小端有符号
+0x1c-0x1f: wheel，int32 小端有符号
+0x20-0x47: point[10]，贝塞尔/自动移动等扩展参数
```

命令码：

```text
move:   0xaede7345 -> 45 73 de ae
left:   0x9823ae8d -> 8d ae 23 98
middle: 0x97a3ae8d -> 8d ae a3 97
right:  0x238d8212 -> 12 82 8d 23
wheel:  0xffeead38 -> 38 ad ee ff
```

## 5. 原始字段测试

如果你还想继续研究未知字段，可以继续用 `test-field`，但不要覆盖已经确认的核心字段：

```text
0x20
0x24
0x28
0x2c
0x30
```

测试格式：

```powershell
powershell -ExecutionPolicy Bypass -File .\kmbox_udp_lab.ps1 test-field -DeviceHost 192.168.2.188 -Port 5144 -Offset 0x20 -Value 1
```
