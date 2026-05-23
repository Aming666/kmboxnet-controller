#!/usr/bin/env python3
"""
kmbox UDP protocol lab helper.

This script is for your own device in an authorized local lab. It implements
only the packet fields already identified from Wireshark:

    payload +0x00: magic 32 dc 5c 34
    payload +0x04: request nonce/unknown uint32, response is usually zero
    payload +0x08: sequence uint32, little-endian
    payload +0x0c: fixed value 45 73 de ae
    payload +0x14: relative x, int32 little-endian
    payload +0x18: relative y, int32 little-endian

Use Wireshark with a filter such as:

    udp.port == 32770

Examples:

    python kmbox_udp_lab.py probe --host 192.168.2.188 --port 32770
    python kmbox_udp_lab.py move  --host 192.168.2.188 --port 32770 --x 10 --y 0
    python kmbox_udp_lab.py test-field --host 192.168.2.188 --port 32770 --offset 0x1c --value 1
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
import sys
import time
from dataclasses import dataclass


MAGIC = bytes.fromhex("32 dc 5c 34")
PAYLOAD_LEN = 72

CMD_MOUSE_MOVE = 0xAEDE7345
CMD_MOUSE_LEFT = 0x9823AE8D
CMD_MOUSE_MIDDLE = 0x97A3AE8D
CMD_MOUSE_RIGHT = 0x238D8212
CMD_MOUSE_WHEEL = 0xFFEEAD38

OFFSET_MAGIC = 0x00
OFFSET_NONCE = 0x04
OFFSET_SEQ = 0x08
OFFSET_CMD = 0x0C
OFFSET_BUTTON = 0x10
OFFSET_X = 0x14
OFFSET_Y = 0x18
OFFSET_WHEEL = 0x1C


def parse_int_auto(value: str) -> int:
    return int(value, 0)


def hex_dump(data: bytes, width: int = 16) -> str:
    lines = []
    for start in range(0, len(data), width):
        chunk = data[start : start + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        lines.append(f"{start:04x}  {hex_part}")
    return "\n".join(lines)


def hexdigits(data: bytes) -> str:
    return data.hex()


def put_u32(payload: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", payload, offset, value & 0xFFFFFFFF)


def put_i32(payload: bytearray, offset: int, value: int) -> None:
    if value < -2147483648 or value > 2147483647:
        raise ValueError(f"int32 value out of range: {value}")
    struct.pack_into("<i", payload, offset, value)


def read_u32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<I", payload, offset)[0]


def read_i32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<i", payload, offset)[0]


@dataclass
class PacketFields:
    nonce: int
    seq: int
    cmd: int
    button: int
    x: int
    y: int
    wheel: int


def build_payload(
    *,
    seq: int,
    x: int = 0,
    y: int = 0,
    button: int = 0,
    wheel: int = 0,
    cmd: int = CMD_MOUSE_MOVE,
    nonce: int | None = None,
    field_offset: int | None = None,
    field_value: int | None = None,
    field_signed: bool = False,
) -> bytes:
    payload = bytearray(PAYLOAD_LEN)
    payload[OFFSET_MAGIC : OFFSET_MAGIC + 4] = MAGIC

    if nonce is None:
        nonce = random.randint(1, 0xFFFF)
    put_u32(payload, OFFSET_NONCE, nonce)
    put_u32(payload, OFFSET_SEQ, seq)
    put_u32(payload, OFFSET_CMD, cmd)
    put_i32(payload, OFFSET_BUTTON, button)
    put_i32(payload, OFFSET_X, x)
    put_i32(payload, OFFSET_Y, y)
    put_i32(payload, OFFSET_WHEEL, wheel)

    if field_offset is not None:
        if field_offset < 0 or field_offset + 4 > PAYLOAD_LEN:
            raise ValueError("field offset must fit inside the 72-byte payload")
        if field_offset in {
            OFFSET_MAGIC,
            OFFSET_NONCE,
            OFFSET_SEQ,
            OFFSET_CMD,
            OFFSET_BUTTON,
            OFFSET_X,
            OFFSET_Y,
            OFFSET_WHEEL,
        }:
            raise ValueError("refusing to overwrite known core fields")
        if field_value is None:
            raise ValueError("field value is required when field offset is set")
        if field_signed:
            put_i32(payload, field_offset, field_value)
        else:
            put_u32(payload, field_offset, field_value)

    return bytes(payload)


def parse_payload(payload: bytes) -> PacketFields | None:
    if len(payload) < PAYLOAD_LEN:
        return None
    if payload[OFFSET_MAGIC : OFFSET_MAGIC + 4] != MAGIC:
        return None
    return PacketFields(
        nonce=read_u32(payload, OFFSET_NONCE),
        seq=read_u32(payload, OFFSET_SEQ),
        cmd=read_u32(payload, OFFSET_CMD),
        button=read_i32(payload, OFFSET_BUTTON),
        x=read_i32(payload, OFFSET_X),
        y=read_i32(payload, OFFSET_Y),
        wheel=read_i32(payload, OFFSET_WHEEL),
    )


def send_payload(
    *,
    host: str,
    port: int,
    payload: bytes,
    timeout: float,
    local_port: int | None = None,
) -> tuple[bytes | None, tuple[str, int] | None]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        if local_port is not None:
            sock.bind(("", local_port))
        sock.sendto(payload, (host, port))
        try:
            response, address = sock.recvfrom(4096)
            return response, address
        except socket.timeout:
            return None, None


def print_exchange(payload: bytes, response: bytes | None, address: tuple[str, int] | None) -> None:
    fields = parse_payload(payload)
    print("SEND payload:")
    print(hex_dump(payload))
    if fields:
        print(
            "SEND parsed: "
            f"nonce={fields.nonce} seq={fields.seq} cmd=0x{fields.cmd:08x} "
            f"button={fields.button} x={fields.x} y={fields.y} wheel={fields.wheel}"
        )
    print(f"SEND hex-stream: {hexdigits(payload)}")

    if response is None:
        print("\nRECV: no response before timeout")
        return

    print(f"\nRECV from {address[0]}:{address[1]} ({len(response)} bytes):")
    print(hex_dump(response))
    parsed = parse_payload(response)
    if parsed:
        print(
            "RECV parsed: "
            f"nonce={parsed.nonce} seq={parsed.seq} cmd=0x{parsed.cmd:08x} "
            f"button={parsed.button} x={parsed.x} y={parsed.y} wheel={parsed.wheel}"
        )
    else:
        print("RECV parsed: not a recognized 72-byte kmbox payload")
    print(f"RECV hex-stream: {hexdigits(response)}")


def cmd_probe(args: argparse.Namespace) -> int:
    payload = build_payload(seq=args.seq, x=0, y=0, nonce=args.nonce)
    response, address = send_payload(
        host=args.host,
        port=args.port,
        payload=payload,
        timeout=args.timeout,
        local_port=args.local_port,
    )
    print_exchange(payload, response, address)
    if response and parse_payload(response):
        print("\nRESULT: recognized response from the device.")
        return 0
    print("\nRESULT: no recognized response. Check IP, port, Wireshark filter, and cable.")
    return 1


def cmd_move(args: argparse.Namespace) -> int:
    payload = build_payload(seq=args.seq, x=args.x, y=args.y, cmd=CMD_MOUSE_MOVE, nonce=args.nonce)
    response, address = send_payload(
        host=args.host,
        port=args.port,
        payload=payload,
        timeout=args.timeout,
        local_port=args.local_port,
    )
    print_exchange(payload, response, address)
    return 0


def cmd_button(args: argparse.Namespace) -> int:
    button_bits = {
        "left": 0x01,
        "right": 0x02,
        "middle": 0x04,
        "side1": 0x08,
        "side2": 0x10,
    }
    command_codes = {
        "left": CMD_MOUSE_LEFT,
        "right": CMD_MOUSE_RIGHT,
        "middle": CMD_MOUSE_MIDDLE,
        # The official demo uses mouse_all for side buttons, which is sent
        # with the wheel/all-report command code.
        "side1": CMD_MOUSE_WHEEL,
        "side2": CMD_MOUSE_WHEEL,
    }
    state = 1 if args.state == "down" else 0
    button = button_bits[args.button] if state else 0
    payload = build_payload(
        seq=args.seq,
        button=button,
        cmd=command_codes[args.button],
        nonce=args.nonce,
    )
    response, address = send_payload(
        host=args.host,
        port=args.port,
        payload=payload,
        timeout=args.timeout,
        local_port=args.local_port,
    )
    print_exchange(payload, response, address)
    return 0


def cmd_click(args: argparse.Namespace) -> int:
    down_args = argparse.Namespace(**vars(args))
    up_args = argparse.Namespace(**vars(args))
    down_args.state = "down"
    up_args.state = "up"
    cmd_button(down_args)
    time.sleep(args.hold)
    up_args.seq = args.seq + 1
    return cmd_button(up_args)


def cmd_wheel(args: argparse.Namespace) -> int:
    payload = build_payload(
        seq=args.seq,
        wheel=args.delta,
        cmd=CMD_MOUSE_WHEEL,
        nonce=args.nonce,
    )
    response, address = send_payload(
        host=args.host,
        port=args.port,
        payload=payload,
        timeout=args.timeout,
        local_port=args.local_port,
    )
    print_exchange(payload, response, address)
    return 0


def cmd_repeat_move(args: argparse.Namespace) -> int:
    seq = args.seq
    for index in range(args.count):
        payload = build_payload(seq=seq, x=args.x, y=args.y, cmd=CMD_MOUSE_MOVE, nonce=args.nonce)
        response, address = send_payload(
            host=args.host,
            port=args.port,
            payload=payload,
            timeout=args.timeout,
            local_port=args.local_port,
        )
        print(f"\n=== move {index + 1}/{args.count}, seq={seq} ===")
        print_exchange(payload, response, address)
        seq += 1
        time.sleep(args.interval)
    return 0


def cmd_test_field(args: argparse.Namespace) -> int:
    payload = build_payload(
        seq=args.seq,
        x=args.x,
        y=args.y,
        nonce=args.nonce,
        field_offset=args.offset,
        field_value=args.value,
        field_signed=args.signed,
    )
    response, address = send_payload(
        host=args.host,
        port=args.port,
        payload=payload,
        timeout=args.timeout,
        local_port=args.local_port,
    )
    print_exchange(payload, response, address)
    print(
        "\nNOTE: test-field is for identifying unknown fields. "
        "Use small values and observe the result in Wireshark."
    )
    return 0


def add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default="192.168.2.188", help="device IP address")
    parser.add_argument("--port", type=int, default=32770, help="device UDP port")
    parser.add_argument("--local-port", type=int, default=None, help="optional local UDP source port")
    parser.add_argument("--timeout", type=float, default=1.0, help="receive timeout in seconds")
    parser.add_argument("--seq", type=parse_int_auto, default=1, help="sequence number")
    parser.add_argument("--nonce", type=parse_int_auto, default=None, help="override +0x04 nonce/unknown field")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Small UDP lab client for a locally owned kmbox-style device."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    probe = subparsers.add_parser("probe", help="send x=0,y=0 and check for a recognized response")
    add_common_args(probe)
    probe.set_defaults(func=cmd_probe)

    move = subparsers.add_parser("move", help="send one relative mouse movement packet")
    add_common_args(move)
    move.add_argument("--x", type=int, required=True, help="relative x movement")
    move.add_argument("--y", type=int, required=True, help="relative y movement")
    move.set_defaults(func=cmd_move)

    button = subparsers.add_parser("button", help="press or release one mouse button")
    add_common_args(button)
    button.add_argument("button", choices=["left", "right", "middle", "side1", "side2"])
    button.add_argument("state", choices=["down", "up"])
    button.set_defaults(func=cmd_button)

    click = subparsers.add_parser("click", help="press and release one mouse button")
    add_common_args(click)
    click.add_argument("button", choices=["left", "right", "middle", "side1", "side2"])
    click.add_argument("--hold", type=float, default=0.05, help="button hold time in seconds")
    click.set_defaults(func=cmd_click)

    wheel = subparsers.add_parser("wheel", help="send mouse wheel movement")
    add_common_args(wheel)
    wheel.add_argument("--delta", type=int, required=True, help="positive for up, negative for down")
    wheel.set_defaults(func=cmd_wheel)

    repeat = subparsers.add_parser("repeat-move", help="send repeated relative movement packets")
    add_common_args(repeat)
    repeat.add_argument("--x", type=int, required=True, help="relative x movement")
    repeat.add_argument("--y", type=int, required=True, help="relative y movement")
    repeat.add_argument("--count", type=int, default=5, help="number of packets")
    repeat.add_argument("--interval", type=float, default=0.2, help="delay between packets in seconds")
    repeat.set_defaults(func=cmd_repeat_move)

    test_field = subparsers.add_parser(
        "test-field",
        help="set one unknown 4-byte payload field while keeping known movement fields intact",
    )
    add_common_args(test_field)
    test_field.add_argument("--offset", type=parse_int_auto, required=True, help="payload offset, e.g. 0x1c")
    test_field.add_argument("--value", type=parse_int_auto, required=True, help="uint32/int32 value to write")
    test_field.add_argument("--signed", action="store_true", help="write value as signed int32")
    test_field.add_argument("--x", type=int, default=0, help="relative x movement")
    test_field.add_argument("--y", type=int, default=0, help="relative y movement")
    test_field.set_defaults(func=cmd_test_field)

    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except OSError as exc:
        print(f"network error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"argument error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
