import abc
import asyncio
import aiofiles
import os.path
import typing
import enum
import bleak
import bleak.backends.service
import inquirer
import dataclasses
import secrets
import cryptography.hazmat.primitives.asymmetric.x25519
import cryptography.hazmat.primitives.ciphers
import cryptography.hazmat.primitives.ciphers.algorithms
import cryptography.hazmat.primitives.ciphers.modes
import cryptography.hazmat.primitives.ciphers.aead

class Command(enum.Enum):
    GetDeviceDescriptor = 1
    SCard = 2
    ExchangeKey = 3
    SetMobDeviceName = 4
    GetBatteryLevel = 5
    SetKey = 7
    GetSettings = 8
    SetSetting = 9
    SetLocalTime = 10
    GetWorkingTimeRanges = 11
    SetWorkingTimeRanges = 12
    DeviceState = 13
    GetBondedDevices = 14
    RemoveBondedDeviceByIndex = 15
    GetMaxBufferSize = 16
    GetBatteryState = 17
    WriteExternalFlash = 20
    ReadExternalFlash = 21
    GotoBootloaderMode = 22
    ExchangeSessionKey = 160
    GetRandomBytes = 240
    EncryptionMarker = 255

class CardCommand(enum.Enum):
    Reset = 1
    TPDU_LS = 2
    TPDU_HS = 3
    Shutdown = 4
    APDU = 5
    Protocol = 6

class CommandResult(enum.Enum):
    Success = 0
    NoMethodSpecified = 1
    UnknownMethod = 2
    MethodFailure = 3
    DecryptFailure = 4
    EncryptFailure = 5
    KeyNotSet = 6
    IncorrectEncryptionFormat = 7
    EncryptedMethodNotSpecified = 8

class Indication(enum.Enum):
    RepeatCardStatus = 1
    StopMobDeviceSearching = 2
    RepeatEncryptionStatus = 3
    ForceBootMode = 4
    SetSetting = 5
    RepeatUsbCableStatus = 6
    SaveEncryptionKey = 7
    PostDisconnection = 8

class Notification(enum.Enum):
    CardStatus = 1
    MobFinder = 2
    EncryptionSwitched = 3
    BatteryAlert = 4
    SettingChanged = 5
    UsbCableStatus = 6
    BatteryLevelChanged = 7

class CardStatus(enum.Enum):
    Out = 1
    UnknownIn = 2
    KnownIn = 6

@dataclasses.dataclass
class Request:
    command: Command
    data: bytes

@dataclasses.dataclass
class Response:
    result: CommandResult
    data: bytes

@dataclasses.dataclass
class CardRequest:
    command: CardCommand
    data: bytes

    def to_request(self) -> Request:
        return Request(
            command=Command.SCard,
            data=bytes([self.command.value]) + self.data,
        )

@dataclasses.dataclass
class DeviceStatus:
    card_status: CardStatus
    data: bytes

@dataclasses.dataclass
class BondedDevice:
    index: int
    name: str

@dataclasses.dataclass
class BondedDevices:
    devices: typing.List[BondedDevice]
    preferred_device_index: int

@dataclasses.dataclass
class DeviceDescriptor:
    serial: str = ""
    firmware: str = ""
    mac_address: str = ""
    build: str = ""
    bootloader: str = ""
    hardware: str = ""
    ota: typing.Optional[str] = None
    fido: typing.Optional[str] = None
    resident_keys: typing.Optional[str] = None

class Setting(metaclass=abc.ABCMeta):
    @property
    @abc.abstractmethod
    def setting_id(self) -> int:
        raise NotImplementedError()

    @property
    @abc.abstractmethod
    def value(self):
        raise NotImplementedError()

    @classmethod
    @abc.abstractmethod
    def from_byte(cls, val: int) -> "Setting":
        raise NotImplementedError()

    def __repr__(self):
        return f"{self.__class__.__name__}({self.value})"

class ContrastLevel(enum.Enum):
    Lowest = 0
    Low = 1
    Medium = 2
    High = 3

class ContrastLevelSetting(Setting):
    val: ContrastLevel
    setting_id = 6

    @property
    def value(self) -> ContrastLevel:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "ContrastLevelSetting":
        self = cls()
        self.val = ContrastLevel(val)
        return self

class DisplayMode(enum.Enum):
    EnableOnAction = 0
    AlwaysEnabled = 1

class DisplayModeSetting(Setting):
    val: DisplayMode
    setting_id = 8

    @property
    def value(self) -> DisplayMode:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "DisplayModeSetting":
        self = cls()
        self.val = DisplayMode(val)
        return self

class BLEPrivacy(enum.Enum):
    Off = 0
    RandomMac = 1
    AnonymousAdvertising = 2
    All = 255

class BLEPrivacySetting(Setting):
    val: BLEPrivacy
    setting_id = 11

    @property
    def value(self) -> BLEPrivacy:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "BLEPrivacySetting":
        self = cls()
        self.val = BLEPrivacy(val)
        return self

class BLENightModeSetting(Setting):
    val: bool
    setting_id = 12

    @property
    def value(self) -> bool:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "BLENightModeSetting":
        self = cls()
        self.val = bool(val)
        return self

class USBMode(enum.Enum):
    Flash = 0
    Card = 1
    FIDO2 = 2
    Charge = 3

class USBModeSetting(Setting):
    val: USBMode
    setting_id = 13

    @property
    def value(self) -> USBMode:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "USBModeSetting":
        self = cls()
        self.val = USBMode(val)
        return self

class FIDOAutoUserPresenceSetting(Setting):
    val: bool
    setting_id = 14

    @property
    def value(self) -> bool:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "FIDOAutoUserPresenceSetting":
        self = cls()
        self.val = bool(val)
        return self

class BLEFIDOServiceRevision(enum.Enum):
    FIDO = 32
    U2F = 64

class BLEFIDOServiceRevisionSetting(Setting):
    val: BLEFIDOServiceRevision
    setting_id = 15

    @property
    def value(self) -> BLEFIDOServiceRevision:
        return self.val

    @classmethod
    def from_byte(cls, val: int) -> "BLEFIDOServiceRevisionSetting":
        self = cls()
        self.val = BLEFIDOServiceRevision(val)
        return self

@dataclasses.dataclass
class Settings:
    settings: typing.Dict[int, Setting]

class AirIDReader:
    MTU = 20

    DEVICE_INFO_SERVICE_UUID = "0000180a-0000-1000-8000-00805f9b34fb"
    BATTERY_SERVICE_UUID = "0000180f-0000-1000-8000-00805f9b34fb"
    AIRID_SERVICE_UUID = "723e2ee5-f0aa-4f13-a557-6b3f0e916803"

    MANUFACTURER_NAME_CHARACTERISTIC_UUID = "00002a29-0000-1000-8000-00805f9b34fb"
    MODEL_NUMBER_CHARACTERISTIC_UUID = "00002a24-0000-1000-8000-00805f9b34fb"
    SERIAL_NUMBER_CHARACTERISTIC_UUID = "00002a25-0000-1000-8000-00805f9b34fb"
    HARDWARE_REVISION_CHARACTERISTIC_UUID = "00002a27-0000-1000-8000-00805f9b34fb"
    FIRMWARE_REVISION_CHARACTERISTIC_UUID = "00002a26-0000-1000-8000-00805f9b34fb"

    BATTERY_LEVEL_CHARACTERISTIC_UUID = "00002a19-0000-1000-8000-00805f9b34fb"

    PREPARE_CHARACTERISTIC_UUID = "00000001-0000-1000-8000-00805f9b34fb"
    INPUT_CHARACTERISTIC_UUID = "00000002-0000-1000-8000-00805f9b34fb"
    PROCESS2_CHARACTERISTIC_UUID = "00000003-0000-1000-8000-00805f9b34fb"
    OUTPUT2_CHARACTERISTIC_UUID = "00000004-0000-1000-8000-00805f9b34fb"
    REPEAT_CHARACTERISTIC_UUID = "00000005-0000-1000-8000-00805f9b34fb"
    RECEIVE_CHARACTERISTIC_UUID = "00000006-0000-1000-8000-00805f9b34fb"
    TRANSMIT_CHARACTERISTIC_UUID = "00000007-0000-1000-8000-00805f9b34fb"
    NOTIFICATION_CHARACTERISTIC_UUID = "00000008-0000-1000-8000-00805f9b34fb"
    INDICATION_CHARACTERISTIC_UUID = "00000009-0000-1000-8000-00805f9b34fb"
    TRANSMIT2_CHARACTERISTIC_UUID = "0000000a-0000-1000-8000-00805f9b34fb"

    client: bleak.BleakClient

    device_info_service: bleak.backends.service.BleakGATTService
    battery_service: bleak.backends.service.BleakGATTService
    airid_service: bleak.backends.service.BleakGATTService

    manufacturer_name_characteristic: bleak.BleakGATTCharacteristic
    model_name_characteristic: bleak.BleakGATTCharacteristic
    serial_number_characteristic: bleak.BleakGATTCharacteristic
    hardware_revision_characteristic: bleak.BleakGATTCharacteristic
    firmware_revision_characteristic: bleak.BleakGATTCharacteristic

    battery_level_characteristic: bleak.BleakGATTCharacteristic

    preparation_characteristic: bleak.BleakGATTCharacteristic
    input_characteristic: bleak.BleakGATTCharacteristic
    process2_characteristic: bleak.BleakGATTCharacteristic
    output2_characteristic: bleak.BleakGATTCharacteristic
    repeat_characteristic: bleak.BleakGATTCharacteristic
    receive_characteristic: bleak.BleakGATTCharacteristic
    transmit_characteristic: bleak.BleakGATTCharacteristic
    notification_characteristic: bleak.BleakGATTCharacteristic
    indication_characteristic: bleak.BleakGATTCharacteristic
    transmit2_characteristic: bleak.BleakGATTCharacteristic

    responses: asyncio.Queue
    ltk: bytes
    session_cipher: typing.Optional[cryptography.hazmat.primitives.ciphers.aead.AESCCM]
    session_nonce: bytearray

    packets: typing.Dict[int, bytes]
    response_size: int
    expected_packet_count: int
    expected_packet_length: int
    expected_final_packet_length: int

    def __init__(self, client: bleak.BleakClient):
        self.client = client
        self.responses = asyncio.Queue(1)
        self.ltk = b""
        self.session_cipher = None
        self.session_nonce = bytearray()
        self._reset_recv_state()

        self.device_info_service = self.client.services.get_service(self.DEVICE_INFO_SERVICE_UUID)
        if not self.device_info_service:
            raise Exception("No device info service")
        self.battery_service = self.client.services.get_service(self.BATTERY_SERVICE_UUID)
        if not self.battery_service:
            raise Exception("No battery service")
        self.airid_service = self.client.services.get_service(self.AIRID_SERVICE_UUID)
        if not self.airid_service:
            raise Exception("No AirID service")

        self.manufacturer_name_characteristic = self.device_info_service.get_characteristic(
            self.MANUFACTURER_NAME_CHARACTERISTIC_UUID)
        if not self.manufacturer_name_characteristic:
            raise Exception("No manufacturer name characteristic")
        self.model_number_characteristic = self.device_info_service.get_characteristic(
            self.MODEL_NUMBER_CHARACTERISTIC_UUID)
        if not self.model_number_characteristic:
            raise Exception("No model number characteristic")
        self.serial_number_characteristic = self.device_info_service.get_characteristic(
            self.SERIAL_NUMBER_CHARACTERISTIC_UUID)
        if not self.serial_number_characteristic:
            raise Exception("No serial number characteristic")
        self.hardware_revision_characteristic = self.device_info_service.get_characteristic(
            self.HARDWARE_REVISION_CHARACTERISTIC_UUID)
        if not self.hardware_revision_characteristic:
            raise Exception("No hardware revision characteristic")
        self.firmware_revision_characteristic = self.device_info_service.get_characteristic(
            self.FIRMWARE_REVISION_CHARACTERISTIC_UUID)
        if not self.firmware_revision_characteristic:
            raise Exception("No firmware revision characteristic")

        self.battery_level_characteristic = self.battery_service.get_characteristic(
            self.BATTERY_LEVEL_CHARACTERISTIC_UUID)
        if not self.battery_level_characteristic:
            raise Exception("No battery level characteristic")

        self.prepare_characteristic = self.airid_service.get_characteristic(self.PREPARE_CHARACTERISTIC_UUID)
        if not self.prepare_characteristic:
            raise Exception("No Prepare characteristic")
        self.input_characteristic = self.airid_service.get_characteristic(self.INPUT_CHARACTERISTIC_UUID)
        if not self.input_characteristic:
            raise Exception("No Input characteristic")
        self.process2_characteristic = self.airid_service.get_characteristic(self.PROCESS2_CHARACTERISTIC_UUID)
        if not self.process2_characteristic:
            raise Exception("No Process2 characteristic")
        self.output2_characteristic = self.airid_service.get_characteristic(self.OUTPUT2_CHARACTERISTIC_UUID)
        if not self.output2_characteristic:
            raise Exception("No Output2 characteristic")
        self.repeat_characteristic = self.airid_service.get_characteristic(self.REPEAT_CHARACTERISTIC_UUID)
        if not self.repeat_characteristic:
            raise Exception("No Repeat characteristic")
        self.receive_characteristic = self.airid_service.get_characteristic(self.RECEIVE_CHARACTERISTIC_UUID)
        if not self.receive_characteristic:
            raise Exception("No Receive characteristic")
        self.transmit_characteristic = self.airid_service.get_characteristic(self.TRANSMIT_CHARACTERISTIC_UUID)
        if not self.transmit_characteristic:
            raise Exception("No Transmit characteristic")
        self.notification_characteristic = self.airid_service.get_characteristic(self.NOTIFICATION_CHARACTERISTIC_UUID)
        if not self.notification_characteristic:
            raise Exception("No Notification characteristic")
        self.indication_characteristic = self.airid_service.get_characteristic(self.INDICATION_CHARACTERISTIC_UUID)
        if not self.indication_characteristic:
            raise Exception("No Indication characteristic")
        self.transmit2_characteristic = self.airid_service.get_characteristic(self.TRANSMIT2_CHARACTERISTIC_UUID)
        if not self.transmit2_characteristic:
            raise Exception("No Transmit2 characteristic")

    async def manufacturer_name(self) -> str:
        return (await self.client.read_gatt_char(self.manufacturer_name_characteristic)).decode("utf-8")

    async def model_number(self) -> str:
        return (await self.client.read_gatt_char(self.model_number_characteristic)).decode("utf-8")

    async def serial_number(self) -> str:
        return (await self.client.read_gatt_char(self.serial_number_characteristic)).decode("utf-8")

    async def hardware_revision(self) -> str:
        return (await self.client.read_gatt_char(self.hardware_revision_characteristic)).decode("utf-8")

    async def firmware_revision(self) -> str:
        return (await self.client.read_gatt_char(self.firmware_revision_characteristic)).decode("utf-8")

    async def battery_level(self) -> int:
        return (await self.client.read_gatt_char(self.battery_level_characteristic))[0]

    async def setup(self):
        await self.client.start_notify(self.output2_characteristic, self._output2_changed)

    async def _output2_changed(self, _, data: bytearray) -> None:
        if len(data) >= 2:
            packet_id = data[0]
            packet_data = data[1:]
            self.packets[packet_id] = packet_data
            await self._process_packets()

    def _reset_recv_state(self):
        self.packets = {}
        self.response_size = 0
        self.expected_packet_count = 0
        self.expected_packet_length = 0
        self.expected_final_packet_length = 0

    async def _process_packets(self):
        if self.response_size == 0:
            if info_packet := self.packets.get(0):
                self.response_size = info_packet[0] | (info_packet[1] << 8)
                ind = info_packet[2]
                self.expected_packet_length = info_packet[3]
                if self.response_size >= 5 and ind == 1 and self.expected_packet_length >= 0:
                    self.expected_packet_count = self.response_size // self.expected_packet_length
                    self.expected_final_packet_length = self.response_size % self.expected_packet_length
                    if self.expected_final_packet_length == 0:
                        self.expected_final_packet_length = self.expected_packet_length
                    else:
                        self.expected_packet_count += 1
                else:
                    raise Exception("Invalid info packet")

        if self.response_size != 0 and self.expected_packet_count == len(self.packets):
            response_data = bytearray()
            for packet_index in range(self.expected_packet_count):
                packet = self.packets.get(packet_index)
                if not packet:
                    raise Exception(f"Packet {packet_index} missing")
                if (packet_index < self.expected_packet_count - 1 and
                    len(packet) != self.expected_packet_length) or \
                        (packet_index == self.expected_packet_count - 1 and
                         len(packet) != self.expected_final_packet_length):
                    raise Exception(f"Packet {packet_index} has incorrect length")
                if packet_index == 0:
                    response_data.extend(packet[4:])
                else:
                    response_data.extend(packet)
            await self.responses.put(response_data)

    async def _transmit2(self, data: bytes) -> None:
        self._reset_recv_state()
        data_len = len(data)
        out = bytearray([data_len & 0xFF, (data_len >> 8) & 0xFF])
        out.extend(data)
        i = 0
        while i < len(out):
            packet = out[i:min(i + self.MTU, len(out))]
            await self.client.write_gatt_char(self.transmit2_characteristic, packet, response=True)
            i += len(packet)

    async def _indicate(self, indication: Indication, param_1: int, param_2: int) -> None:
        out = bytes([indication.value & 0xFF, param_1 & 0xFF, param_2 & 0xFF])
        await self.client.write_gatt_char(self.indication_characteristic, out, response=True)

    async def _transmit(self, req: Request) -> Response:
        data = bytearray([req.command.value])
        data.extend(req.data)
        await self._transmit2(data)
        response_data = await self.responses.get()
        return Response(
            result=CommandResult(response_data[0]),
            data=bytes(response_data[1:]),
        )

    async def _transmit_encrypted(self, req: Request) -> Response:
        tbe_data = bytearray([req.command.value])
        tbe_data.extend(req.data)
        data = bytearray([Command.EncryptionMarker.value])
        data.extend(self._encrypt_with_session_key(tbe_data))
        await self._transmit2(data)
        response_data = await self.responses.get()
        response_data = self._decrypt_with_session_key(response_data)
        return Response(
            result=CommandResult(response_data[0]),
            data=bytes(response_data[1:]),
        )

    async def exchange_long_term_key(self) -> bytes:
        private_key = cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate()
        d = bytearray([0x09])
        d.extend(bytes([0x00]*31))
        d.extend(private_key.public_key().public_bytes_raw())
        resp = await self._transmit(Request(command=Command.ExchangeKey, data=d))
        if resp.result != CommandResult.Success:
            raise Exception(f"Exchange long-term key exchange failed: {resp.result.name}")
        if len(resp.data) != 32:
            raise Exception(f"Exchange long-term key exchange failed: invalid length received")
        peer_public_key = cryptography.hazmat.primitives.asymmetric.x25519.X25519PublicKey.from_public_bytes(resp.data)
        self.ltk = private_key.exchange(peer_public_key)
        return self.ltk

    async def long_term_key_persisted(self) -> None:
        await self._indicate(Indication.SaveEncryptionKey, 0, 0)

    def set_long_term_key(self, key: bytes) -> None:
        self.ltk = key

    def _encrypt_with_ltk(self, data: bytes) -> bytes:
        if len(data) != 32:
            raise Exception("Invalid data length for LTK encryption")

        out = bytearray()
        for i in range(0, 32, 16):
            cipher = cryptography.hazmat.primitives.ciphers.Cipher(
                cryptography.hazmat.primitives.ciphers.algorithms.AES(self.ltk),
                cryptography.hazmat.primitives.ciphers.modes.CBC(bytes(16))
            )
            encryptor = cipher.encryptor()
            out.extend(encryptor.update(data[i:i+16]) + encryptor.finalize())

        return out

    async def exchange_session_key(self):
        nonce = secrets.token_bytes(20) + bytes([1])
        resp = await self._transmit(Request(command=Command.ExchangeSessionKey, data=bytes(nonce)))
        if resp.result != CommandResult.Success:
            raise Exception(f"Exchange session key exchange failed: {resp.result.name}")
        if len(resp.data) != 20:
            raise Exception(f"Exchange long-term key exchange failed: invalid length received")

        key = nonce[0:16] + resp.data[0:16]
        nonce = nonce[16:20] + resp.data[16:20]

        self.session_cipher = cryptography.hazmat.primitives.ciphers.aead.AESCCM(self._encrypt_with_ltk(key), tag_length=4)
        self.session_nonce = bytearray(bytes(5) + nonce)

    def _ratchet_session_nonce(self):
        i = 4
        while i >= 0:
            self.session_nonce[i] += 1
            if self.session_nonce[i] != 0:
                return
            i -= 1

    def _encrypt_with_session_key(self, data: bytes) -> bytes:
        data = self.session_cipher.encrypt(self.session_nonce, data, None)
        self._ratchet_session_nonce()
        return data

    def _decrypt_with_session_key(self, data: bytes) -> bytes:
        data = self.session_cipher.decrypt(self.session_nonce, data, None)
        self._ratchet_session_nonce()
        return data

    async def device_status(self) -> DeviceStatus:
        resp = await self._transmit_encrypted(Request(command=Command.DeviceState, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Device status failed: {resp.result.name}")
        return DeviceStatus(
            card_status=CardStatus(resp.data[1]),
            data=resp.data
        )

    async def battery_level_encrypted(self) -> int:
        resp = await self._transmit_encrypted(Request(command=Command.GetBatteryLevel, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Battery level failed: {resp.result.name}")
        return resp.data[0]

    async def max_buffer_size(self) -> int:
        resp = await self._transmit_encrypted(Request(command=Command.GetMaxBufferSize, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Max buffer size failed: {resp.result.name}")
        if len(resp.data) != 2:
            raise Exception(f"Max buffer size failed: invalid length received")
        return resp.data[0] | (resp.data[1] << 8)

    async def bonded_devices(self) -> BondedDevices:
        resp = await self._transmit_encrypted(Request(command=Command.GetBondedDevices, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Get bonded devices failed: {resp.result.name}")
        if len(resp.data) < 1:
            raise Exception(f"Get bonded devices failed: invalid length received")
        preferred_device = int.from_bytes(resp.data[0:1], byteorder="big", signed=True)
        i = 1
        d = []
        while i < len(resp.data):
            device_id = resp.data[i]
            name_len = resp.data[i + 1]
            device_name = resp.data[i + 2:i + name_len + 2].decode("utf-8")
            i += name_len + 2
            d.append(BondedDevice(
                index=device_id,
                name=device_name,
            ))
        return BondedDevices(
            preferred_device_index=preferred_device,
            devices=d
        )

    async def remove_bonded_device_by_index(self, index: int) -> None:
        resp = await self._transmit_encrypted(Request(command=Command.RemoveBondedDeviceByIndex, data=bytes([index & 0xFF])))
        if resp.result != CommandResult.Success:
            raise Exception(f"Remove bonded device failed: {resp.result.name}")

    async def send_device_name(self, name: str) -> None:
        resp = await self._transmit_encrypted(Request(command=Command.SetMobDeviceName, data=name.encode("utf-8")))
        if resp.result != CommandResult.Success:
            raise Exception(f"Set device name failed: {resp.result.name}")

    async def device_descriptor(self) -> DeviceDescriptor:
        resp = await self._transmit_encrypted(Request(command=Command.GetDeviceDescriptor, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Get device descriptor failed: {resp.result.name}")
        descriptor_len = resp.data[0]
        data = resp.data[1:descriptor_len]
        i = 0
        descriptor = DeviceDescriptor()
        while i < len(data):
            item_len = data[i]
            item_data = data[i + 1:i + 1 + item_len]
            i += item_len + 1

            key_len = item_data[0]
            value_len = item_data[1+key_len]
            key = item_data[1:1+key_len].decode("utf-8")
            value = item_data[2+key_len:2+key_len+value_len]

            if key == "MAC":
                descriptor.mac_address = ":".join([f"{b:02x}" for b in value])
            elif key == "Serial":
                descriptor.serial = value.decode("utf-8")
            elif key == "Firmware":
                descriptor.firmware = value.decode("utf-8")
            elif key == "Hardware":
                descriptor.hardware = value.decode("utf-8")
            elif key == "Build":
                descriptor.build = value.decode("utf-8")
            elif key == "Bootloader":
                descriptor.bootloader = value.decode("utf-8")
            elif key == "FIDO":
                descriptor.fido = value.decode("utf-8")
            elif key == "OTA":
                descriptor.ota = value.decode("utf-8")
            elif key == "rk":
                descriptor.resident_keys = value.decode("utf-8")

        return descriptor

    async def get_settings(self) -> Settings:
        resp = await self._transmit_encrypted(Request(command=Command.GetSettings, data=b""))
        if resp.result != CommandResult.Success:
            raise Exception(f"Get settings failed: {resp.result.name}")
        settings = Settings(settings={})
        for i in range(0, len(resp.data), 2):
            k, v = resp.data[i], resp.data[i + 1]
            try:
                if k == ContrastLevelSetting.setting_id:
                    settings.settings[k] = ContrastLevelSetting.from_byte(v)
                elif k == DisplayModeSetting.setting_id:
                    settings.settings[k] = DisplayModeSetting.from_byte(v)
                elif k == BLEPrivacySetting.setting_id:
                    settings.settings[k] = BLEPrivacySetting.from_byte(v)
                elif k == BLENightModeSetting.setting_id:
                    settings.settings[k] = BLENightModeSetting.from_byte(v)
                elif k == USBModeSetting.setting_id:
                    settings.settings[k] = USBModeSetting.from_byte(v)
                elif k == FIDOAutoUserPresenceSetting.setting_id:
                    settings.settings[k] = FIDOAutoUserPresenceSetting.from_byte(v)
                elif k == BLEFIDOServiceRevisionSetting.setting_id:
                    settings.settings[k] = BLEFIDOServiceRevisionSetting.from_byte(v)
                else:
                    print(f"Unknown setting: {k}")
            except ValueError:
                pass
        return settings

    async def _card_command(self, request: CardRequest) -> bytes:
        resp = await self._transmit_encrypted(request.to_request())
        if resp.result != CommandResult.Success:
            raise Exception(f"Card command failed: {resp.result.name}")
        return resp.data

    async def reset_card(self) -> bytes:
        return await self._card_command(CardRequest(command=CardCommand.Reset, data=b""))

    async def apdu(self, data: bytes) -> bytes:
        return await self._card_command(CardRequest(command=CardCommand.APDU, data=data))


async def main():
    print("Scanning for devices...")
    devices = await bleak.BleakScanner.discover(service_uuids=[AirIDReader.AIRID_SERVICE_UUID], timeout=3)

    answers = inquirer.prompt([
        inquirer.List(
            name="device",
            message="Select a device",
            choices=[(d.name, d) for d in devices],
            carousel=True
        ),
    ])
    if not answers:
        return
    device = answers["device"]
    print(f"Connecting to {device.name}")
    async with bleak.BleakClient(device, pair=True) as client:
        print(f"Connected to {client.name}")
        print("")

        reader = AirIDReader(client)

        print(f"Manufacturer:      {await reader.manufacturer_name()}")
        print(f"Model:             {await reader.model_number()}")
        print(f"Serial Number:     {await reader.serial_number()}")
        print(f"Hardware Revision: {await reader.hardware_revision()}")
        print(f"Firmware Revision: {await reader.firmware_revision()}")
        print(f"Battery Level:     {await reader.battery_level()}%")

        await reader.setup()
        print()

        if os.path.exists("ltk"):
            async with aiofiles.open("ltk", mode="rb") as f:
                ltk = await f.read()
                reader.set_long_term_key(ltk)
        else:
            ltk = await reader.exchange_long_term_key()
            async with aiofiles.open("ltk", mode="wb") as f:
                await f.write(ltk)
            await reader.long_term_key_persisted()

        await reader.exchange_session_key()
        print("Session keys keys negotiated")
        print("")

        await reader.send_device_name("Retroencabulator")

        print(f"Device descriptor: {await reader.device_descriptor()}")
        print(f"Device status:     {await reader.device_status()}")
        print(f"Battery Level:     {await reader.battery_level_encrypted()}%")
        print(f"Max buffer size:   {await reader.max_buffer_size()} bytes")
        bonded_devices = await reader.bonded_devices()
        print(f"Bonded devices (preferred: {bonded_devices.preferred_device_index}):")
        for bonded_device in bonded_devices.devices:
            print(f"  - {bonded_device.index}: {bonded_device.name}")
        print(f"Settings: {await reader.get_settings()}")
        print()

        print(f"ATR: {(await reader.reset_card()).hex()}")
        print(f"Select: {(await reader.apdu(bytes.fromhex("00A404000CD2760001354B41534D30310000"))).hex()}")

if __name__ == "__main__":
    asyncio.run(main())
