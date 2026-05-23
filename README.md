# kmboxnet Controller GUI

一个用于本地实验环境的 kmboxnet 简易控制台。支持填写盒子 IP、端口和设备标识后，通过 UDP 发送鼠标相对移动、左键/右键/中键/侧键、滚轮等基础命令。

请只在你自己的设备和授权环境中使用。

## 文件说明

```text
kmbox_controller_gui.py          图形界面版控制台
build_kmbox_controller_exe.ps1   打包 exe 的 PowerShell 脚本
kmbox_udp_lab.py                 命令行实验版 Python 工具
kmbox_udp_lab.ps1                无 Python 环境可用的 PowerShell 工具
kmbox_mouse_commands.md          协议字段和命令速查
```

## 运行源码

需要 Python 3，Windows 自带的 Tkinter 通常可直接使用。

```powershell
python .\kmbox_controller_gui.py
```

常用连接信息示例：

```text
盒子 IP: 192.168.2.188
端口: 5144 或 32770
设备标识: 填你自己盒子的 4 字节标识
```

设备标识来自 UDP payload 前 4 字节，例如 Wireshark 里看到的：

```text
32 dc 5c 34
```

在软件里填写为：

```text
32dc5c34
```

## 打包 exe

第一次打包时安装 PyInstaller：

```powershell
powershell -ExecutionPolicy Bypass -File .\build_kmbox_controller_exe.ps1 -InstallPyInstaller
```

之后再次打包：

```powershell
powershell -ExecutionPolicy Bypass -File .\build_kmbox_controller_exe.ps1
```

生成文件在：

```text
dist\kmbox_controller.exe
```

## GitHub 建议

源码放在仓库里；exe 建议放到 GitHub Releases 里作为附件，不建议直接提交到仓库。

不要上传：

```text
.venv/
__pycache__/
build/
dist/
*.pcapng
```

这些已经在 `.gitignore` 里排除。
