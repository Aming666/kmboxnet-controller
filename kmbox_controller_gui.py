#!/usr/bin/env python3
"""
kmboxnet simple controller GUI.

Use this only with your own device in an authorized local lab. It implements
the public/demo packet structure found in the local kmboxNET demo:

    +0x00 mac/device bytes
    +0x04 rand
    +0x08 sequence
    +0x0c command
    +0x10 button bitmask
    +0x14 x
    +0x18 y
    +0x1c wheel

It has no third-party dependencies, so it can be packaged with PyInstaller:

    pyinstaller --onefile --windowed kmbox_controller_gui.py
"""

from __future__ import annotations

import random
import socket
import struct
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from tkinter import messagebox, ttk


CMD_CONNECT = 0xAF3C2828
CMD_MOUSE_MOVE = 0xAEDE7345
CMD_MOUSE_LEFT = 0x9823AE8D
CMD_MOUSE_MIDDLE = 0x97A3AE8D
CMD_MOUSE_RIGHT = 0x238D8212
CMD_MOUSE_WHEEL = 0xFFEEAD38

BUTTON_BITS = {
    "left": 0x01,
    "right": 0x02,
    "middle": 0x04,
    "side1": 0x08,
    "side2": 0x10,
}

BUTTON_COMMANDS = {
    "left": CMD_MOUSE_LEFT,
    "right": CMD_MOUSE_RIGHT,
    "middle": CMD_MOUSE_MIDDLE,
    # Side buttons are sent as a full mouse report in the demo protocol.
    "side1": CMD_MOUSE_WHEEL,
    "side2": CMD_MOUSE_WHEEL,
}


@dataclass
class KmboxConfig:
    host: str
    port: int
    device_bytes: bytes
    timeout: float


def parse_device_bytes(text: str) -> bytes:
    cleaned = (
        text.strip()
        .replace(" ", "")
        .replace("-", "")
        .replace(":", "")
        .replace("0x", "")
        .replace("0X", "")
    )
    if len(cleaned) != 8:
        raise ValueError("设备标识需要 4 字节，也就是 8 个十六进制字符")
    try:
        value = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("设备标识只能包含十六进制字符 0-9 / a-f") from exc
    if len(value) != 4:
        raise ValueError("设备标识需要 4 字节")
    return value


def hex_dump(data: bytes, width: int = 16) -> str:
    lines = []
    for start in range(0, len(data), width):
        chunk = data[start : start + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        lines.append(f"{start:04x}  {hex_part}")
    return "\n".join(lines)


def put_u32(payload: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", payload, offset, value & 0xFFFFFFFF)


def put_i32(payload: bytearray, offset: int, value: int) -> None:
    if value < -2147483648 or value > 2147483647:
        raise ValueError(f"数值超出 int32 范围: {value}")
    struct.pack_into("<i", payload, offset, value)


def read_u32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<I", payload, offset)[0]


def read_i32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<i", payload, offset)[0]


class KmboxClient:
    def __init__(self) -> None:
        self.sock: socket.socket | None = None
        self.config: KmboxConfig | None = None
        self.seq = 0
        self.button_mask = 0

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
        self.sock = None
        self.config = None
        self.seq = 0
        self.button_mask = 0

    def configure(self, config: KmboxConfig) -> None:
        self.close()
        self.config = config
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(config.timeout)

    def _require_ready(self) -> tuple[socket.socket, KmboxConfig]:
        if self.sock is None or self.config is None:
            raise RuntimeError("请先连接/读取盒子")
        return self.sock, self.config

    def _build_header(self, cmd: int, seq: int | None = None) -> bytes:
        if self.config is None:
            raise RuntimeError("缺少连接配置")
        if seq is None:
            seq = self.seq
        payload = bytearray(16)
        payload[0:4] = self.config.device_bytes
        put_u32(payload, 0x04, random.randint(1, 0xFFFF))
        put_u32(payload, 0x08, seq)
        put_u32(payload, 0x0C, cmd)
        return bytes(payload)

    def _build_mouse_payload(
        self,
        *,
        cmd: int,
        button: int | None = None,
        x: int = 0,
        y: int = 0,
        wheel: int = 0,
    ) -> bytes:
        if button is None:
            button = self.button_mask
        payload = bytearray(72)
        payload[0:16] = self._build_header(cmd, self.seq)
        put_i32(payload, 0x10, button)
        put_i32(payload, 0x14, x)
        put_i32(payload, 0x18, y)
        put_i32(payload, 0x1C, wheel)
        return bytes(payload)

    def send(self, payload: bytes) -> tuple[bytes | None, tuple[str, int] | None]:
        sock, config = self._require_ready()
        sock.sendto(payload, (config.host, config.port))
        try:
            response, address = sock.recvfrom(4096)
            return response, address
        except socket.timeout:
            return None, None

    def connect_device(self) -> tuple[bytes, bytes | None, tuple[str, int] | None]:
        self.seq = 0
        self.button_mask = 0
        payload = self._build_header(CMD_CONNECT, seq=0)
        response, address = self.send(payload)
        return payload, response, address

    def move(self, x: int, y: int) -> tuple[bytes, bytes | None, tuple[str, int] | None]:
        self.seq += 1
        payload = self._build_mouse_payload(cmd=CMD_MOUSE_MOVE, x=x, y=y)
        response, address = self.send(payload)
        return payload, response, address

    def button(
        self, name: str, down: bool
    ) -> tuple[bytes, bytes | None, tuple[str, int] | None]:
        bit = BUTTON_BITS[name]
        if down:
            self.button_mask |= bit
        else:
            self.button_mask &= ~bit
        self.seq += 1
        payload = self._build_mouse_payload(
            cmd=BUTTON_COMMANDS[name],
            button=self.button_mask,
        )
        response, address = self.send(payload)
        return payload, response, address

    def click(
        self, name: str, hold_seconds: float
    ) -> list[tuple[str, bytes, bytes | None, tuple[str, int] | None]]:
        down_payload, down_response, down_address = self.button(name, True)
        time.sleep(hold_seconds)
        up_payload, up_response, up_address = self.button(name, False)
        return [
            ("按下", down_payload, down_response, down_address),
            ("松开", up_payload, up_response, up_address),
        ]

    def wheel(self, delta: int) -> tuple[bytes, bytes | None, tuple[str, int] | None]:
        self.seq += 1
        payload = self._build_mouse_payload(cmd=CMD_MOUSE_WHEEL, wheel=delta)
        response, address = self.send(payload)
        return payload, response, address


class KmboxGui(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("kmboxnet 控制台")
        self.geometry("880x660")
        self.minsize(820, 600)
        self.client = KmboxClient()

        self.host_var = tk.StringVar(value="192.168.2.188")
        self.port_var = tk.StringVar(value="5144")
        self.device_var = tk.StringVar(value="00000000")
        self.timeout_var = tk.StringVar(value="500")
        self.x_var = tk.StringVar(value="10")
        self.y_var = tk.StringVar(value="0")
        self.step_var = tk.StringVar(value="10")
        self.wheel_var = tk.StringVar(value="1")
        self.hold_var = tk.StringVar(value="50")
        self.status_var = tk.StringVar(value="未连接")

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_ui(self) -> None:
        root = ttk.Frame(self, padding=12)
        root.pack(fill=tk.BOTH, expand=True)

        conn = ttk.LabelFrame(root, text="连接信息", padding=10)
        conn.pack(fill=tk.X)
        for col in range(10):
            conn.columnconfigure(col, weight=1 if col in {1, 3, 5, 7} else 0)

        ttk.Label(conn, text="盒子 IP").grid(row=0, column=0, sticky=tk.W, padx=(0, 6))
        ttk.Entry(conn, textvariable=self.host_var, width=18).grid(row=0, column=1, sticky=tk.EW)
        ttk.Label(conn, text="端口").grid(row=0, column=2, sticky=tk.W, padx=(12, 6))
        ttk.Entry(conn, textvariable=self.port_var, width=8).grid(row=0, column=3, sticky=tk.EW)
        ttk.Label(conn, text="设备标识").grid(row=0, column=4, sticky=tk.W, padx=(12, 6))
        ttk.Entry(conn, textvariable=self.device_var, width=14).grid(row=0, column=5, sticky=tk.EW)
        ttk.Label(conn, text="超时ms").grid(row=0, column=6, sticky=tk.W, padx=(12, 6))
        ttk.Entry(conn, textvariable=self.timeout_var, width=8).grid(row=0, column=7, sticky=tk.EW)
        ttk.Button(conn, text="连接/读取", command=self.connect_device).grid(row=0, column=8, padx=(12, 6))
        ttk.Button(conn, text="断开", command=self.disconnect).grid(row=0, column=9)

        hint = ttk.Label(
            conn,
            text="设备标识按 Wireshark payload 前 4 字节填写，例如 32 dc 5c 34。",
            foreground="#555555",
        )
        hint.grid(row=1, column=0, columnspan=10, sticky=tk.W, pady=(8, 0))

        status = ttk.Label(root, textvariable=self.status_var, anchor=tk.W)
        status.pack(fill=tk.X, pady=(8, 0))

        body = ttk.Frame(root)
        body.pack(fill=tk.BOTH, expand=True, pady=(10, 0))
        body.columnconfigure(0, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)

        controls = ttk.Frame(body)
        controls.grid(row=0, column=0, sticky=tk.NS, padx=(0, 10))

        move = ttk.LabelFrame(controls, text="相对移动", padding=10)
        move.pack(fill=tk.X)
        ttk.Label(move, text="X").grid(row=0, column=0, sticky=tk.W)
        ttk.Entry(move, textvariable=self.x_var, width=8).grid(row=0, column=1, padx=(6, 10))
        ttk.Label(move, text="Y").grid(row=0, column=2, sticky=tk.W)
        ttk.Entry(move, textvariable=self.y_var, width=8).grid(row=0, column=3, padx=(6, 0))
        ttk.Button(move, text="发送移动", command=self.move_custom).grid(row=0, column=4, padx=(10, 0))

        ttk.Label(move, text="步进").grid(row=1, column=0, sticky=tk.W, pady=(10, 0))
        ttk.Entry(move, textvariable=self.step_var, width=8).grid(row=1, column=1, padx=(6, 10), pady=(10, 0))
        ttk.Button(move, text="↑", width=5, command=lambda: self.move_step(0, -1)).grid(row=1, column=3, pady=(10, 0))
        ttk.Button(move, text="←", width=5, command=lambda: self.move_step(-1, 0)).grid(row=2, column=2, pady=(6, 0))
        ttk.Button(move, text="→", width=5, command=lambda: self.move_step(1, 0)).grid(row=2, column=4, pady=(6, 0))
        ttk.Button(move, text="↓", width=5, command=lambda: self.move_step(0, 1)).grid(row=3, column=3, pady=(6, 0))

        buttons = ttk.LabelFrame(controls, text="鼠标按键", padding=10)
        buttons.pack(fill=tk.X, pady=(10, 0))
        self._add_button_row(buttons, 0, "左键", "left")
        self._add_button_row(buttons, 1, "右键", "right")
        self._add_button_row(buttons, 2, "中键", "middle")
        self._add_button_row(buttons, 3, "侧键1", "side1")
        self._add_button_row(buttons, 4, "侧键2", "side2")

        wheel = ttk.LabelFrame(controls, text="滚轮", padding=10)
        wheel.pack(fill=tk.X, pady=(10, 0))
        ttk.Label(wheel, text="Delta").grid(row=0, column=0, sticky=tk.W)
        ttk.Entry(wheel, textvariable=self.wheel_var, width=8).grid(row=0, column=1, padx=(6, 10))
        ttk.Button(wheel, text="滚轮 +", command=lambda: self.wheel_send(1)).grid(row=0, column=2, padx=(0, 6))
        ttk.Button(wheel, text="滚轮 -", command=lambda: self.wheel_send(-1)).grid(row=0, column=3)

        misc = ttk.LabelFrame(controls, text="点击参数", padding=10)
        misc.pack(fill=tk.X, pady=(10, 0))
        ttk.Label(misc, text="点击保持 ms").grid(row=0, column=0, sticky=tk.W)
        ttk.Entry(misc, textvariable=self.hold_var, width=8).grid(row=0, column=1, padx=(6, 0))

        log_frame = ttk.LabelFrame(body, text="日志", padding=8)
        log_frame.grid(row=0, column=1, sticky=tk.NSEW)
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self.log_text = tk.Text(log_frame, wrap=tk.NONE, height=20, font=("Consolas", 10))
        self.log_text.grid(row=0, column=0, sticky=tk.NSEW)
        yscroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.log_text.yview)
        yscroll.grid(row=0, column=1, sticky=tk.NS)
        self.log_text.configure(yscrollcommand=yscroll.set)

        log_buttons = ttk.Frame(log_frame)
        log_buttons.grid(row=1, column=0, columnspan=2, sticky=tk.EW, pady=(8, 0))
        ttk.Button(log_buttons, text="清空日志", command=self.clear_log).pack(side=tk.LEFT)
        ttk.Button(log_buttons, text="复制全部", command=self.copy_log).pack(side=tk.LEFT, padx=(8, 0))

    def _add_button_row(self, parent: ttk.Frame, row: int, label: str, name: str) -> None:
        ttk.Label(parent, text=label, width=7).grid(row=row, column=0, sticky=tk.W, pady=(0, 6))
        ttk.Button(parent, text="按下", width=8, command=lambda: self.button_send(name, True)).grid(
            row=row, column=1, padx=(0, 6), pady=(0, 6)
        )
        ttk.Button(parent, text="松开", width=8, command=lambda: self.button_send(name, False)).grid(
            row=row, column=2, padx=(0, 6), pady=(0, 6)
        )
        ttk.Button(parent, text="点击", width=8, command=lambda: self.click_send(name)).grid(
            row=row, column=3, pady=(0, 6)
        )

    def _on_close(self) -> None:
        self.client.close()
        self.destroy()

    def parse_config(self) -> KmboxConfig:
        host = self.host_var.get().strip()
        if not host:
            raise ValueError("盒子 IP 不能为空")
        port = int(self.port_var.get().strip())
        if not (1 <= port <= 65535):
            raise ValueError("端口必须在 1-65535 之间")
        timeout_ms = int(self.timeout_var.get().strip())
        if timeout_ms < 1:
            raise ValueError("超时时间必须大于 0")
        return KmboxConfig(
            host=host,
            port=port,
            device_bytes=parse_device_bytes(self.device_var.get()),
            timeout=timeout_ms / 1000.0,
        )

    def _run_async(self, label: str, fn) -> None:
        def worker() -> None:
            try:
                result = fn()
                self.after(0, lambda: self._handle_result(label, result))
            except Exception as exc:
                self.after(0, lambda: self._handle_error(label, exc))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_result(self, label: str, result) -> None:
        if isinstance(result, list):
            for item_label, payload, response, address in result:
                self.log_exchange(f"{label} {item_label}", payload, response, address)
        else:
            payload, response, address = result
            self.log_exchange(label, payload, response, address)
        self.status_var.set(f"{label} 已发送")

    def _handle_error(self, label: str, exc: Exception) -> None:
        self.status_var.set(f"{label} 失败: {exc}")
        self.log(f"[ERROR] {label}: {exc}")

    def connect_device(self) -> None:
        try:
            config = self.parse_config()
            self.client.configure(config)
        except Exception as exc:
            messagebox.showerror("连接参数错误", str(exc))
            return

        def action():
            return self.client.connect_device()

        self.status_var.set("正在连接/读取...")
        self._run_async("连接/读取", action)

    def disconnect(self) -> None:
        self.client.close()
        self.status_var.set("已断开")
        self.log("[INFO] 已断开")

    def ensure_configured(self) -> None:
        if self.client.sock is None:
            self.client.configure(self.parse_config())

    def move_custom(self) -> None:
        def action():
            self.ensure_configured()
            return self.client.move(int(self.x_var.get().strip()), int(self.y_var.get().strip()))

        self._run_async("移动", action)

    def move_step(self, sx: int, sy: int) -> None:
        def action():
            self.ensure_configured()
            step = int(self.step_var.get().strip())
            return self.client.move(sx * step, sy * step)

        self._run_async("步进移动", action)

    def button_send(self, name: str, down: bool) -> None:
        label = f"{self.button_label(name)} {'按下' if down else '松开'}"

        def action():
            self.ensure_configured()
            return self.client.button(name, down)

        self._run_async(label, action)

    def click_send(self, name: str) -> None:
        label = f"{self.button_label(name)} 点击"

        def action():
            self.ensure_configured()
            hold_seconds = int(self.hold_var.get().strip()) / 1000.0
            return self.client.click(name, hold_seconds)

        self._run_async(label, action)

    def wheel_send(self, sign: int) -> None:
        def action():
            self.ensure_configured()
            delta = int(self.wheel_var.get().strip()) * sign
            return self.client.wheel(delta)

        self._run_async("滚轮", action)

    @staticmethod
    def button_label(name: str) -> str:
        return {
            "left": "左键",
            "right": "右键",
            "middle": "中键",
            "side1": "侧键1",
            "side2": "侧键2",
        }[name]

    def log_exchange(
        self,
        label: str,
        payload: bytes,
        response: bytes | None,
        address: tuple[str, int] | None,
    ) -> None:
        self.log(f"\n=== {label} ===")
        self.log("SEND:")
        self.log(hex_dump(payload))
        self.log(self.describe_payload(payload, prefix="SEND"))
        if response is None:
            self.log("RECV: no response before timeout")
        else:
            self.log(f"RECV from {address[0]}:{address[1]} ({len(response)} bytes):")
            self.log(hex_dump(response))
            self.log(self.describe_payload(response, prefix="RECV"))

    def describe_payload(self, payload: bytes, prefix: str) -> str:
        if len(payload) < 16:
            return f"{prefix}: short packet len={len(payload)}"
        fields = [
            f"mac={payload[0:4].hex()}",
            f"rand={read_u32(payload, 0x04)}",
            f"seq={read_u32(payload, 0x08)}",
            f"cmd=0x{read_u32(payload, 0x0C):08x}",
        ]
        if len(payload) >= 32:
            fields.extend(
                [
                    f"button={read_i32(payload, 0x10)}",
                    f"x={read_i32(payload, 0x14)}",
                    f"y={read_i32(payload, 0x18)}",
                    f"wheel={read_i32(payload, 0x1C)}",
                ]
            )
        return f"{prefix} parsed: " + " ".join(fields)

    def log(self, message: str) -> None:
        self.log_text.insert(tk.END, message + "\n")
        self.log_text.see(tk.END)

    def clear_log(self) -> None:
        self.log_text.delete("1.0", tk.END)

    def copy_log(self) -> None:
        text = self.log_text.get("1.0", tk.END)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.status_var.set("日志已复制")


def main() -> None:
    app = KmboxGui()
    app.mainloop()


if __name__ == "__main__":
    main()
