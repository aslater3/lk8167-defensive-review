#!/usr/bin/env python3
"""One-shot libusb fastboot runner for the USB-IRQ forced-tick v2 pair.

The live path performs exactly one download and one ``flash:unlock`` command,
then a fixed, bounded burst of standard device GET_STATUS control transfers.
It never retries, reopens USB, reboots, reads a marker, restores, or sends a
follow-up fastboot command.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import time
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "generated"
RUNS = ROOT / "device-runs"
MANIFEST_PATH = OUT / "forced-tick-v2-manifest.json"
SERIAL = "<serial>"
PRODUCT = "LIDAR"
LK_BUILD = "8680deb-20220401_081552"
VID = 0x0BB4
PID = 0x0C01
CARRIER_GPT_SHA256 = "290c2e6c9df75d2b3ebcc48c3961c811d18fbd860ce2d425de1410e8c5ccbb16"
KAERU_SHA256 = "8e8779afc4fed86047de45dcea5559556f68e9e343be5e2e367deb584bae733f"
TARGET_MEID_SHA256 = "de9267b55598879e79843afbc788c64d980a61473f0ad22ade5b9aae8b6afd5d"
BASELINE_MARKER_SHA256 = "ce21eba856b808f64458d691bf60d2cce7391c25a82afac64ed02aefa5816e54"
FAILED_V1_HASHES = {
    "e445f0eb8db4eb4d0a03fe0244e70b10789313cf85dfeb5322bbc674d0122fd9",
    "4e10e2f740e5cf0ae9685b6ac93fee9481c95f90a3e4e5e4f6d6d721e826c5dc",
}
ACKS = {
    "negative": "SEND-USBIRQ-V2-MATCHED-NEGATIVE-NO-RETRY",
    "positive": "SEND-USBIRQ-V2-POSITIVE-NO-RETRY",
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TransportError(RuntimeError):
    def __init__(self, operation: str, code: int, detail: str):
        super().__init__(f"{operation}: {detail} ({code})")
        self.operation = operation
        self.code = code
        self.detail = detail


class Transport(Protocol):
    serial: str
    description: dict[str, object]

    def bulk_write(self, data: bytes, timeout_ms: int) -> int: ...
    def bulk_read(self, length: int, timeout_ms: int) -> bytes: ...
    def get_status(self, timeout_ms: int) -> bytes: ...
    def close(self) -> None: ...


class DeviceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bcdUSB", ctypes.c_uint16),
        ("bDeviceClass", ctypes.c_uint8),
        ("bDeviceSubClass", ctypes.c_uint8),
        ("bDeviceProtocol", ctypes.c_uint8),
        ("bMaxPacketSize0", ctypes.c_uint8),
        ("idVendor", ctypes.c_uint16),
        ("idProduct", ctypes.c_uint16),
        ("bcdDevice", ctypes.c_uint16),
        ("iManufacturer", ctypes.c_uint8),
        ("iProduct", ctypes.c_uint8),
        ("iSerialNumber", ctypes.c_uint8),
        ("bNumConfigurations", ctypes.c_uint8),
    ]


class EndpointDescriptor(ctypes.Structure):
    pass


EndpointDescriptor._fields_ = [
    ("bLength", ctypes.c_uint8),
    ("bDescriptorType", ctypes.c_uint8),
    ("bEndpointAddress", ctypes.c_uint8),
    ("bmAttributes", ctypes.c_uint8),
    ("wMaxPacketSize", ctypes.c_uint16),
    ("bInterval", ctypes.c_uint8),
    ("bRefresh", ctypes.c_uint8),
    ("bSynchAddress", ctypes.c_uint8),
    ("extra", ctypes.POINTER(ctypes.c_ubyte)),
    ("extra_length", ctypes.c_int),
]


class InterfaceDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("bInterfaceNumber", ctypes.c_uint8),
        ("bAlternateSetting", ctypes.c_uint8),
        ("bNumEndpoints", ctypes.c_uint8),
        ("bInterfaceClass", ctypes.c_uint8),
        ("bInterfaceSubClass", ctypes.c_uint8),
        ("bInterfaceProtocol", ctypes.c_uint8),
        ("iInterface", ctypes.c_uint8),
        ("endpoint", ctypes.POINTER(EndpointDescriptor)),
        ("extra", ctypes.POINTER(ctypes.c_ubyte)),
        ("extra_length", ctypes.c_int),
    ]


class Interface(ctypes.Structure):
    _fields_ = [
        ("altsetting", ctypes.POINTER(InterfaceDescriptor)),
        ("num_altsetting", ctypes.c_int),
    ]


class ConfigDescriptor(ctypes.Structure):
    _fields_ = [
        ("bLength", ctypes.c_uint8),
        ("bDescriptorType", ctypes.c_uint8),
        ("wTotalLength", ctypes.c_uint16),
        ("bNumInterfaces", ctypes.c_uint8),
        ("bConfigurationValue", ctypes.c_uint8),
        ("iConfiguration", ctypes.c_uint8),
        ("bmAttributes", ctypes.c_uint8),
        ("MaxPower", ctypes.c_uint8),
        ("interface", ctypes.POINTER(Interface)),
        ("extra", ctypes.POINTER(ctypes.c_ubyte)),
        ("extra_length", ctypes.c_int),
    ]


class LibusbTransport:
    """Minimal libusb-1.0 fastboot transport with no third-party dependency."""

    def __init__(self, serial: str):
        library = ctypes.util.find_library("usb-1.0")
        if not library:
            raise RuntimeError("libusb-1.0 is not installed")
        self.lib = ctypes.CDLL(library)
        self._bind()
        self.ctx = ctypes.c_void_p()
        self.handle = ctypes.c_void_p()
        self.interface = -1
        self.ep_in = 0
        self.ep_out = 0
        self.serial = ""
        self.description: dict[str, object] = {}
        rc = self.lib.libusb_init(ctypes.byref(self.ctx))
        self._check("libusb_init", rc)
        try:
            self._open_exact(serial)
        except BaseException:
            self.close()
            raise

    def _bind(self) -> None:
        lib = self.lib
        lib.libusb_init.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_init.restype = ctypes.c_int
        lib.libusb_exit.argtypes = [ctypes.c_void_p]
        lib.libusb_exit.restype = None
        lib.libusb_get_device_list.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
        ]
        lib.libusb_get_device_list.restype = ctypes.c_ssize_t
        lib.libusb_free_device_list.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_int]
        lib.libusb_free_device_list.restype = None
        lib.libusb_get_device_descriptor.argtypes = [ctypes.c_void_p, ctypes.POINTER(DeviceDescriptor)]
        lib.libusb_get_device_descriptor.restype = ctypes.c_int
        lib.libusb_open.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        lib.libusb_open.restype = ctypes.c_int
        lib.libusb_close.argtypes = [ctypes.c_void_p]
        lib.libusb_close.restype = None
        lib.libusb_get_string_descriptor_ascii.argtypes = [
            ctypes.c_void_p, ctypes.c_uint8, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int
        ]
        lib.libusb_get_string_descriptor_ascii.restype = ctypes.c_int
        lib.libusb_get_active_config_descriptor.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(ConfigDescriptor))
        ]
        lib.libusb_get_active_config_descriptor.restype = ctypes.c_int
        lib.libusb_free_config_descriptor.argtypes = [ctypes.POINTER(ConfigDescriptor)]
        lib.libusb_free_config_descriptor.restype = None
        lib.libusb_kernel_driver_active.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_kernel_driver_active.restype = ctypes.c_int
        lib.libusb_detach_kernel_driver.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_detach_kernel_driver.restype = ctypes.c_int
        lib.libusb_claim_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_claim_interface.restype = ctypes.c_int
        lib.libusb_set_interface_alt_setting.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int
        ]
        lib.libusb_set_interface_alt_setting.restype = ctypes.c_int
        lib.libusb_release_interface.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.libusb_release_interface.restype = ctypes.c_int
        lib.libusb_bulk_transfer.argtypes = [
            ctypes.c_void_p, ctypes.c_ubyte, ctypes.POINTER(ctypes.c_ubyte),
            ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
        ]
        lib.libusb_bulk_transfer.restype = ctypes.c_int
        lib.libusb_control_transfer.argtypes = [
            ctypes.c_void_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint16,
            ctypes.c_uint16, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_uint16,
            ctypes.c_uint,
        ]
        lib.libusb_control_transfer.restype = ctypes.c_int
        lib.libusb_error_name.argtypes = [ctypes.c_int]
        lib.libusb_error_name.restype = ctypes.c_char_p

    def _error_name(self, code: int) -> str:
        value = self.lib.libusb_error_name(code)
        return value.decode("ascii", errors="replace") if value else "unknown"

    def _check(self, operation: str, code: int) -> int:
        if code < 0:
            raise TransportError(operation, code, self._error_name(code))
        return code

    def _string(self, index: int) -> str:
        if not index:
            return ""
        buffer = (ctypes.c_ubyte * 256)()
        rc = self.lib.libusb_get_string_descriptor_ascii(self.handle, index, buffer, len(buffer))
        self._check("get_string_descriptor", rc)
        return bytes(buffer[:rc]).decode("utf-8", errors="replace")

    def _open_exact(self, wanted_serial: str) -> None:
        devices = ctypes.POINTER(ctypes.c_void_p)()
        count = self.lib.libusb_get_device_list(self.ctx, ctypes.byref(devices))
        self._check("get_device_list", int(count))
        candidates: list[str] = []
        try:
            for index in range(int(count)):
                device = devices[index]
                descriptor = DeviceDescriptor()
                if self.lib.libusb_get_device_descriptor(device, ctypes.byref(descriptor)) < 0:
                    continue
                if descriptor.idVendor != VID or descriptor.idProduct != PID:
                    continue
                candidate_handle = ctypes.c_void_p()
                rc = self.lib.libusb_open(device, ctypes.byref(candidate_handle))
                if rc < 0:
                    candidates.append(f"{VID:04x}:{PID:04x}:open={self._error_name(rc)}")
                    continue
                self.handle = candidate_handle
                try:
                    candidate_serial = self._string(descriptor.iSerialNumber)
                    candidates.append(candidate_serial or "<no-serial>")
                    if candidate_serial != wanted_serial:
                        self.lib.libusb_close(self.handle)
                        self.handle = ctypes.c_void_p()
                        continue
                    manufacturer = self._string(descriptor.iManufacturer)
                    product = self._string(descriptor.iProduct)
                    self.serial = candidate_serial
                    self.description = {
                        "vid_pid": f"{VID:04x}:{PID:04x}",
                        "serial": candidate_serial,
                        "manufacturer": manufacturer,
                        "usb_product": product,
                    }
                    self._discover_and_claim(device)
                    return
                except BaseException:
                    if self.handle:
                        self.lib.libusb_close(self.handle)
                        self.handle = ctypes.c_void_p()
                    raise
        finally:
            self.lib.libusb_free_device_list(devices, 1)
        raise RuntimeError(f"exact fastboot unit not found; candidates={candidates}")

    def _discover_and_claim(self, device: ctypes.c_void_p) -> None:
        config = ctypes.POINTER(ConfigDescriptor)()
        self._check(
            "get_active_config_descriptor",
            self.lib.libusb_get_active_config_descriptor(device, ctypes.byref(config)),
        )
        choices: list[tuple[int, int, int, int, int, int, int]] = []
        try:
            value = config.contents
            for interface_index in range(value.bNumInterfaces):
                interface = value.interface[interface_index]
                for alternate_index in range(interface.num_altsetting):
                    alternate = interface.altsetting[alternate_index]
                    ep_in = 0
                    ep_out = 0
                    for endpoint_index in range(alternate.bNumEndpoints):
                        endpoint = alternate.endpoint[endpoint_index]
                        if endpoint.bmAttributes & 0x03 != 0x02:
                            continue
                        if endpoint.bEndpointAddress & 0x80:
                            ep_in = endpoint.bEndpointAddress
                        else:
                            ep_out = endpoint.bEndpointAddress
                    if ep_in and ep_out:
                        choices.append((
                            alternate.bInterfaceNumber,
                            alternate.bAlternateSetting,
                            ep_in,
                            ep_out,
                            alternate.bInterfaceClass,
                            alternate.bInterfaceSubClass,
                            alternate.bInterfaceProtocol,
                        ))
        finally:
            self.lib.libusb_free_config_descriptor(config)
        vendor_choices = [
            choice for choice in choices
            if choice[4:7] == (0xFF, 0x42, 0x03)
        ]
        if len(vendor_choices) != 1:
            raise RuntimeError(f"expected one ff/42/03 fastboot bulk interface, found {choices}")
        (
            interface, alternate, self.ep_in, self.ep_out,
            interface_class, subclass, protocol,
        ) = vendor_choices[0]
        active = self.lib.libusb_kernel_driver_active(self.handle, interface)
        if active == 1:
            self._check("detach_kernel_driver", self.lib.libusb_detach_kernel_driver(self.handle, interface))
        elif active < 0 and active != -12:  # LIBUSB_ERROR_NOT_SUPPORTED
            self._check("kernel_driver_active", active)
        self._check("claim_interface", self.lib.libusb_claim_interface(self.handle, interface))
        self.interface = interface
        if alternate:
            self._check(
                "set_interface_alt_setting",
                self.lib.libusb_set_interface_alt_setting(self.handle, interface, alternate),
            )
        self.description.update({
            "interface": interface,
            "alternate": alternate,
            "interface_class": interface_class,
            "interface_subclass": subclass,
            "interface_protocol": protocol,
            "ep_in": hex(self.ep_in),
            "ep_out": hex(self.ep_out),
        })

    def bulk_write(self, data: bytes, timeout_ms: int) -> int:
        transferred = ctypes.c_int()
        buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        rc = self.lib.libusb_bulk_transfer(
            self.handle, self.ep_out, buffer, len(data), ctypes.byref(transferred), timeout_ms
        )
        self._check("bulk_write", rc)
        if transferred.value != len(data):
            raise RuntimeError(f"short bulk write: {transferred.value}/{len(data)}")
        return transferred.value

    def bulk_read(self, length: int, timeout_ms: int) -> bytes:
        transferred = ctypes.c_int()
        buffer = (ctypes.c_ubyte * length)()
        rc = self.lib.libusb_bulk_transfer(
            self.handle, self.ep_in, buffer, length, ctypes.byref(transferred), timeout_ms
        )
        self._check("bulk_read", rc)
        return bytes(buffer[:transferred.value])

    def get_status(self, timeout_ms: int) -> bytes:
        buffer = (ctypes.c_ubyte * 2)()
        rc = self.lib.libusb_control_transfer(
            self.handle, 0x80, 0x00, 0, 0, buffer, 2, timeout_ms
        )
        self._check("device_get_status", rc)
        if rc != 2:
            raise RuntimeError(f"short GET_STATUS response: {rc}/2")
        return bytes(buffer[:2])

    def close(self) -> None:
        if getattr(self, "handle", None):
            if self.interface >= 0:
                self.lib.libusb_release_interface(self.handle, self.interface)
                self.interface = -1
            self.lib.libusb_close(self.handle)
            self.handle = ctypes.c_void_p()
        if getattr(self, "ctx", None):
            self.lib.libusb_exit(self.ctx)
            self.ctx = ctypes.c_void_p()


class FastbootProtocol:
    def __init__(self, transport: Transport):
        self.transport = transport

    def send_command(self, command: str) -> None:
        encoded = command.encode("ascii")
        if not encoded or len(encoded) > 64:
            raise ValueError(f"invalid fastboot command length: {len(encoded)}")
        self.transport.bulk_write(encoded, 5000)

    def read_response(self, timeout_ms: int) -> tuple[str, str, list[str]]:
        infos: list[str] = []
        while True:
            response = self.transport.bulk_read(64, timeout_ms)
            if len(response) < 4:
                raise RuntimeError(f"short fastboot response: {response!r}")
            status = response[:4].decode("ascii", errors="replace")
            payload = response[4:].decode("utf-8", errors="replace")
            if status == "INFO":
                infos.append(payload)
                continue
            if status not in {"OKAY", "FAIL", "DATA"}:
                raise RuntimeError(f"unknown fastboot response: {response!r}")
            return status, payload, infos

    def command(self, command: str, timeout_ms: int = 5000) -> tuple[str, str, list[str]]:
        self.send_command(command)
        return self.read_response(timeout_ms)

    def getvar(self, name: str) -> str:
        status, payload, _infos = self.command(f"getvar:{name}")
        if status != "OKAY":
            raise RuntimeError(f"getvar:{name} returned {status}{payload}")
        return payload

    def download(self, data: bytes) -> dict[str, object]:
        status, payload, infos = self.command(f"download:{len(data):08x}")
        if status != "DATA" or int(payload[:8], 16) != len(data):
            raise RuntimeError(f"download rejected: {status}{payload}")
        self.transport.bulk_write(data, 10000)
        final_status, final_payload, final_infos = self.read_response(10000)
        if final_status != "OKAY":
            raise RuntimeError(f"download data rejected: {final_status}{final_payload}")
        return {
            "request_status": status,
            "request_payload": payload,
            "request_info": infos,
            "final_status": final_status,
            "final_payload": final_payload,
            "final_info": final_infos,
        }


def validate_carrier_report(path: Path, expected_sha256: str) -> dict[str, object]:
    data = path.read_bytes()
    actual = digest(data)
    if actual != expected_sha256.lower():
        raise RuntimeError(f"carrier report hash mismatch: {actual}")
    report = json.loads(data)
    if report.get("variant") != "forced_tick_v2" or report.get("expect") != "baseline":
        raise RuntimeError("carrier report is not a forced-tick v2 baseline audit")
    if report.get("primary_sha256") != CARRIER_GPT_SHA256:
        raise RuntimeError("carrier report does not show the exact temporary GPT")
    if report.get("protected_kaeru_sha256") != KAERU_SHA256:
        raise RuntimeError("carrier report does not show intact protected Kaeru")
    if report.get("identity", {}).get("meid_sha256") != TARGET_MEID_SHA256:
        raise RuntimeError("carrier report belongs to a different unit")
    if report.get("marker_sha256") != BASELINE_MARKER_SHA256:
        raise RuntimeError("carrier report does not show the exact baseline marker sector")
    checks = report.get("checks", {})
    if checks.get("carrier_gpt_exact") is not True or checks.get("marker_baseline_exact") is not True:
        raise RuntimeError("carrier report baseline checks are not true")
    if report.get("verdict") is not True:
        raise RuntimeError("carrier report did not pass its own baseline verdict")
    if report.get("writes_performed") != 0 or report.get("reboot_performed") is not False:
        raise RuntimeError("carrier report is not a read-only/no-reboot audit")
    return {
        "path": str(path.resolve()),
        "sha256": actual,
        "primary_sha256": report["primary_sha256"],
        "protected_kaeru_sha256": report["protected_kaeru_sha256"],
        "marker_sha256": report["marker_sha256"],
        "meid_sha256": report["identity"]["meid_sha256"],
    }


def validate_artifact(case: str) -> tuple[dict, Path, bytes]:
    manifest = json.loads(MANIFEST_PATH.read_text())
    if manifest.get("version") != 2:
        raise RuntimeError("forced-tick manifest version mismatch")
    entry = manifest[case]
    artifact = Path(entry["sparse_path"])
    data = artifact.read_bytes()
    actual = digest(data)
    if len(data) != entry["sparse_size"] or actual != entry["sparse_sha256"]:
        raise RuntimeError(f"artifact pin mismatch: {artifact}")
    if actual in FAILED_V1_HASHES:
        raise RuntimeError("refusing failed v1 payload hash")
    if data[:4] != bytes.fromhex("3aff26ed"):
        raise RuntimeError("artifact is not Android sparse")
    if int.from_bytes(data[0x28:0x2C], "little") != 0x44FFF061:
        raise RuntimeError("artifact FILL word mismatch")
    return manifest, artifact, data


def validate_burst(count: int, timeout_ms: int, gap_us: int, start_delay_us: int) -> None:
    if not 1 <= count <= 256:
        raise ValueError("burst count must be in [1, 256]")
    if not 1 <= timeout_ms <= 20:
        raise ValueError("control timeout must be in [1, 20] ms")
    if not 0 <= gap_us <= 10_000:
        raise ValueError("burst gap must be in [0, 10000] us")
    if not 0 <= start_delay_us <= 100_000:
        raise ValueError("start delay must be in [0, 100000] us")


def identity(protocol: FastbootProtocol, transport: Transport) -> dict[str, object]:
    product = protocol.getvar("product")
    lk_build = protocol.getvar("lk_build_desc")
    unlock = protocol.getvar("unlock_status")
    if product != PRODUCT or lk_build != LK_BUILD or unlock.lower() != "false":
        raise RuntimeError(
            f"identity/state mismatch: product={product!r} lk={lk_build!r} unlock={unlock!r}"
        )
    return {
        "usb": transport.description,
        "product": product,
        "lk_build_desc": lk_build,
        "unlock_status": unlock,
    }


def execute_once(
    transport: Transport,
    data: bytes,
    count: int,
    timeout_ms: int,
    gap_us: int,
    start_delay_us: int,
) -> dict[str, object]:
    protocol = FastbootProtocol(transport)
    result: dict[str, object] = {
        "identity": identity(protocol, transport),
        "download": protocol.download(data),
        "flash_command": "flash:unlock",
        "flash_command_sent": False,
        "burst": [],
        "flash_response": None,
    }
    protocol.send_command("flash:unlock")
    result["flash_command_sent"] = True
    sent_ns = time.monotonic_ns()
    if start_delay_us:
        time.sleep(start_delay_us / 1_000_000)
    burst: list[dict[str, object]] = []
    for index in range(count):
        started_ns = time.monotonic_ns()
        event: dict[str, object] = {
            "index": index,
            "start_after_flash_us": round((started_ns - sent_ns) / 1000, 1),
        }
        try:
            response = transport.get_status(timeout_ms)
            event.update({
                "result": "completed",
                "response_hex": response.hex(),
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
        except TransportError as error:
            event.update({
                "result": "transport_error",
                "code": error.code,
                "detail": error.detail,
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
            burst.append(event)
            if error.code == -4:  # LIBUSB_ERROR_NO_DEVICE
                break
        except Exception as error:
            event.update({
                "result": "error",
                "detail": repr(error),
                "duration_us": round((time.monotonic_ns() - started_ns) / 1000, 1),
            })
            burst.append(event)
            break
        else:
            burst.append(event)
        if gap_us:
            time.sleep(gap_us / 1_000_000)
    result["burst"] = burst
    try:
        status, payload, infos = protocol.read_response(120_000)
        result["flash_response"] = {"status": status, "payload": payload, "info": infos}
    except Exception as error:
        result["flash_response"] = {"error": repr(error)}
    return result


def operation_card(case: str, artifact: Path, data: bytes, args: argparse.Namespace) -> dict[str, object]:
    return {
        "case": case,
        "artifact": str(artifact),
        "bytes": len(data),
        "sha256": digest(data),
        "exact_operation": [
            f"download exactly {len(data)} bytes to stock fastboot RAM",
            "issue exactly one flash:unlock command",
            (
                f"after {args.start_delay_us} us, issue up to {args.burst_count} standard device "
                f"GET_STATUS transfers, each timeout {args.control_timeout_ms} ms, "
                f"fixed gap {args.burst_gap_us} us"
            ),
            "read only the response to that same flash command",
            "close USB; no reopen, retry, reboot, marker read, restore, or follow-up command",
        ],
        "expected_effect": (
            "the flash command enters the sparse FILL path; each accepted EP0 setup may generate "
            "USB IRQ 0x68, whose stock software path conditionally reaches tick/scheduler"
        ),
        "success_discriminator": (
            "not USB behavior: only a later separately authorized BROM read showing the unique v2 "
            "positive marker, with a matched negative remaining baseline, proves execution"
        ),
        "possible_wedge_behavior": (
            "GET_STATUS may stall EP0, perturb endpoint/protocol state, disconnect USB, hang LK, "
            "or reset through watchdog; these outcomes are not execution proof"
        ),
        "brom_recovery_consequence": (
            "the temporary carrier and marker slice may require exact-unit USER recovery; a lost "
            "fastboot endpoint requires manual BROM entry, and this runner performs no recovery"
        ),
        "physical_usb_irq_effect": "NOT_ESTABLISHED",
        "live_scheduler_eligibility": "NOT_ESTABLISHED",
        "one_shot": True,
        "automatic_follow_up": False,
        "required_ack": ACKS[case],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("negative", "positive"))
    parser.add_argument("--burst-count", type=int, default=64)
    parser.add_argument("--control-timeout-ms", type=int, default=2)
    parser.add_argument("--burst-gap-us", type=int, default=0)
    parser.add_argument("--start-delay-us", type=int, default=0)
    parser.add_argument("--carrier-report", type=Path)
    parser.add_argument("--carrier-report-sha256", default="")
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()
    validate_burst(
        args.burst_count, args.control_timeout_ms, args.burst_gap_us, args.start_delay_us
    )
    _manifest, artifact, data = validate_artifact(args.case)
    card = operation_card(args.case, artifact, data, args)
    if not args.run:
        print(json.dumps(card, indent=2))
        print("HOST_ONLY_PREFLIGHT_OK: no USB access")
        return 0
    if args.ack != ACKS[args.case]:
        raise RuntimeError(f"refused: pass --ack {ACKS[args.case]}")
    if args.carrier_report is None or len(args.carrier_report_sha256) != 64:
        raise RuntimeError("live run requires --carrier-report and its exact --carrier-report-sha256")
    carrier = validate_carrier_report(args.carrier_report, args.carrier_report_sha256)

    run = RUNS / f"{time.strftime('%Y%m%dT%H%M%SZ')}-forced-tick-v2-{args.case}"
    run.mkdir(parents=True, exist_ok=False)
    (run / "operation.json").write_text(json.dumps({**card, "carrier_report": carrier}, indent=2) + "\n")
    started_wall = time.time()
    transport: Transport | None = None
    result: dict[str, object]
    try:
        transport = LibusbTransport(SERIAL)
        result = execute_once(
            transport,
            data,
            args.burst_count,
            args.control_timeout_ms,
            args.burst_gap_us,
            args.start_delay_us,
        )
    except Exception as error:
        result = {"error": repr(error)}
    finally:
        if transport is not None:
            transport.close()
    result.update({
        "case": args.case,
        "artifact": str(artifact),
        "bytes": len(data),
        "sha256": digest(data),
        "started_unix": started_wall,
        "duration_s": round(time.time() - started_wall, 6),
        "carrier_report": carrier,
        "automatic_retry": False,
        "automatic_follow_up": False,
    })
    (run / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print(f"ONE_SHOT_COMPLETE_NO_FOLLOW_UP evidence={run}")
    return 1 if "error" in result else 0


if __name__ == "__main__":
    raise SystemExit(main())
