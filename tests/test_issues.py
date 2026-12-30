import asyncio
import base64
import json
from contextlib import nullcontext
from unittest.mock import MagicMock, patch

import pytest

from greeclimate.air_conditioner import AirConditionerDevice
from greeclimate.dehumidifier import DehumidifierDevice
from greeclimate.device import Props, Device
from greeclimate.deviceinfo import DeviceInfo
from greeclimate.device_factory import create_device
from greeclimate.cipher import CipherV1
from greeclimate.exceptions import DeviceTimeoutError
from greeclimate.cipher import CipherV2
from greeclimate.discovery import Discovery
from greeclimate.network import DeviceProtocol2, Response
from tests.common import DISCOVERY_RESPONSE, encrypt_payload_v2, udp_peer
from tests.test_device import recovery_packet, recovery_receive, recovery_session
from tests.test_discovery import _RecoveryListener
from tests.test_emulator import peer_packet


@pytest.mark.asyncio
async def test_issue_308_half_degree_changes_and_readback():
    async with recovery_session(device_type=create_device, mid="10015") as (device, peer, queue, addr):
        poll, _ = await recovery_receive(queue, device.device_cipher)
        assert poll["cols"].count("Add0.5") == 1
        assert isinstance(device, AirConditionerDevice)
        assert device.capabilities["target_temperature"] is True
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        base = {"SetTem": 25, "TemRec": 1, "TemUn": 0}
        for half, target in [(0, 25.5), (1, 25)]:
            state = {**base, "Add0.5": half}
            peer.sendto(
                recovery_packet({"t": "dat", "cols": list(state), "dat": list(state.values())}, device.device_cipher),
                addr,
            )
            assert await asyncio.wait_for(events.get(), 2) == state
            assert device.target_temperature_step == 0.5
            assert device.target_temperature == 25 + half * 0.5
            device.target_temperature = device.target_temperature
            await device.push_state_update()
            assert queue.empty()

            device.target_temperature = target
            assert device.target_temperature == target
            device.handle_state_update(**{"SetTem": 21, "TemRec": 0, "TemUn": 1, "Add0.5": half})
            await device.push_state_update()
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == {**base, "Add0.5": 1 - half}


@pytest.mark.asyncio
async def test_issue_308_fraction_only_change_during_send_retains_full_target():
    async with recovery_session(device_type=AirConditionerDevice, mid="10015") as (device, _, queue, _):
        await recovery_receive(queue, device.device_cipher)
        base = {"SetTem": 25, "TemRec": 0, "TemUn": 0}
        device.handle_state_update(**base, **{"Add0.5": 0})
        device.target_temperature = 25.5
        device.pause_writing()
        task = asyncio.create_task(device.push_state_update())
        try:
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == {**base, "Add0.5": 1}
            device.target_temperature = 25
        finally:
            device.resume_writing()
            await asyncio.wait_for(task, 2)

        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == {**base, "Add0.5": 0}
        await device.push_state_update()
        assert queue.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("initial", [{}, {"hid": "362001065279+U-WB05RT13V1.20.bin"}], ids=["no-status", "hid-only"])
async def test_issue_120_unknown_units_leave_other_commands_intact(initial):
    async with recovery_session(device_type=AirConditionerDevice) as (device, _, queue, _):
        await recovery_receive(queue, device.device_cipher)  # Initial status request.
        if initial:
            device.handle_state_update(**initial)
        device.power = True
        with pytest.raises(ValueError):
            device.target_temperature = 20
        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == {"Pow": 1}

        device.handle_state_update(TemUn=0, TemRec=1)
        device.target_temperature = 20
        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == {"SetTem": 20, "TemRec": 1, "TemUn": 0}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "units,target,expected",
    [
        (0, 20, {"SetTem": 20, "TemRec": 0, "TemUn": 0}),
        (1, 72, {"SetTem": 22, "TemRec": 1, "TemUn": 1}),
    ],
)
async def test_issue_120_explicit_units_allow_setpoint_before_status(units, target, expected):
    async with recovery_session(device_type=AirConditionerDevice) as (device, _, queue, _):
        await recovery_receive(queue, device.device_cipher)
        device.temperature_units = units
        device.target_temperature = target
        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mid",
    [
        "3019",
        "10001",
        "10002",
        "10007",
        "11000",
        "11001",
        "11010",
        "13000",
        "13806",
        "828214",
        "10014",
        "10015",
        "10016",
        "10017",
        "11f00",
        "11f01",
        "11f02",
        "11f03",
        "10f05",
        "10011",
        "6049",
        "604a",
        "604b",
        "604c",
        "605c",
        "608f",
        "6092",
    ],
)
async def test_mid_swing_state_refreshes_without_commands(mid):
    from tests.test_device import recovery_negotiate

    async with udp_peer() as (peer, queue):
        host, port = peer.get_extra_info("sockname")
        device = create_device(DeviceInfo(host, port, "020000000001", "swing", mid=mid))
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        try:
            addr = await recovery_negotiate(device, peer, queue)
            for horizontal, vertical in ((1, 4), (0, 6)):
                request, _ = await recovery_receive(queue, device.device_cipher)
                state = {
                    "hid": "362001065280+U-WB05RT11V1.44.bin",
                    "SwingLfRig": horizontal,
                    "SwUpDn": vertical,
                }
                reply = {name: state[name] for name in request["cols"] if name in state}
                peer.sendto(
                    recovery_packet(
                        {
                            "t": "dat",
                            "cols": list(reply),
                            "dat": list(reply.values()),
                        },
                        device.device_cipher,
                    ),
                    addr,
                )
                await asyncio.wait_for(events.get(), 2)
                assert device.get_property("SwingLfRig") == horizontal
                assert device.get_property("SwUpDn") == vertical
                if isinstance(device, AirConditionerDevice):
                    assert device.horizontal_swing == horizontal
                    assert device.vertical_swing == vertical
                    assert device.capabilities["horizontal_swing"] is True
                    assert device.capabilities["vertical_swing"] is True
                elif isinstance(device, DehumidifierDevice):
                    assert device.vertical_swing == vertical
                    assert device.capabilities["vertical_swing"] is True
                else:
                    assert type(device) is Device
                    assert all(value is None for value in device.capabilities.values())
                if horizontal:
                    await device.update_state()
        finally:
            device.close()
            await asyncio.wait_for(device._transport_closed.wait(), 2)


@pytest.mark.asyncio
@pytest.mark.parametrize("mid", ["10001", "10002", "10007", "11001", "13000", "3018", "3019", "4005", "3027"])
async def test_issue_243_switches_refresh_without_toggling(mid):
    from tests.test_device import recovery_negotiate

    async with udp_peer() as (peer, queue):
        host, port = peer.get_extra_info("sockname")
        device_type = Device if mid == "3027" else AirConditionerDevice
        device = device_type(
            DeviceInfo(
                host,
                port,
                "020000000001",
                "issue243",
                mid=mid,
            )
        )
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        state = {
            "hid": "362001065280+U-WB05RT11V1.44.bin",
            "Lig": 1,
            "Blo": 0,
            "Quiet": 2,
            "Air": 0,
            "Health": 1,
        }
        try:
            addr = await recovery_negotiate(device, peer, queue)
            for light, xfan, quiet, air, health in ((1, 0, 2, 0, 1), (0, 1, 0, 3, 0)):
                request, _ = await recovery_receive(queue, device.device_cipher)
                reply = {name: state[name] for name in request["cols"] if name in state}
                peer.sendto(
                    recovery_packet(
                        {
                            "t": "dat",
                            "cols": list(reply),
                            "dat": list(reply.values()),
                        },
                        device.device_cipher,
                    ),
                    addr,
                )
                await asyncio.wait_for(events.get(), 2)
                assert device.get_property("Blo") == xfan
                assert device.get_property("Lig") == (None if mid == "3018" else light)
                assert device.get_property("Air") == air
                assert device.get_property("Health") == (None if mid == "3018" else health)
                if mid == "3027":
                    assert device.capabilities["light"] is None
                    assert device.capabilities["xfan"] is None
                    assert device.capabilities["fresh_air"] is None
                    assert device.capabilities["anion"] is None
                else:
                    assert device.xfan is bool(xfan)
                    assert device.light is (None if mid == "3018" else bool(light))
                    assert device.fresh_air is bool(air)
                    assert device.anion is (None if mid == "3018" else bool(health))
                    assert device.capabilities["fresh_air"] is True
                    assert device.capabilities["anion"] is (None if mid == "3018" else True)
                if mid == "10001":
                    assert device.quiet == quiet
                if light:
                    state.update(Lig=0, Blo=1, Quiet=0, Air=3, Health=0)
                    await device.update_state()
        finally:
            device.close()
            await asyncio.wait_for(device._transport_closed.wait(), 2)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mid",
    [
        "10014",
        "10015",
        "10016",
        "10017",
        "11f00",
        "11f01",
        "11f02",
        "11f03",
        "10f05",
        "10010",
        "10011",
        "11011",
    ],
)
@pytest.mark.parametrize("cipher_type", [CipherV1, CipherV2])
async def test_mid_poll_refreshes_temperature_encoding_and_controls(mid, cipher_type):
    from tests.test_device import recovery_negotiate

    async with udp_peer() as (peer, queue):
        host, port = peer.get_extra_info("sockname")
        device = AirConditionerDevice(DeviceInfo(host, port, "020000000001", "poll", mid=mid))
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        try:
            addr = await recovery_negotiate(device, peer, queue, cipher_type())
            for step, (raw, bit, units, target, requested, expected) in enumerate(
                (
                    (24, 0, 0, 24, 25, {"SetTem": 25, "TemRec": 0, "TemUn": 0}),
                    (22, 1, 1, 72, 74, {"SetTem": 23, "TemRec": 1, "TemUn": 1}),
                    (26, 0, 0, 26, 25, {"SetTem": 25, "TemRec": 0, "TemUn": 0}),
                )
            ):
                enabled = step % 2
                state = {
                    "hid": "362001064973+U-W04NV19.bin",
                    "Pow": 1,
                    "Mod": 1,
                    "SetTem": raw,
                    "TemRec": bit,
                    "TemUn": units,
                    "TemSen": 65,
                    "WdSpd": 1 + enabled,
                    "Lig": 1 - enabled,
                    "Blo": enabled,
                    "Air": 3 * enabled,
                    "Health": 1 - enabled,
                    "Quiet": 2 * enabled,
                    "SwhSlp": enabled,
                    "SlpMod": enabled,
                    "Tur": enabled,
                    "StHt": enabled,
                    "SvSt": enabled,
                    "SwingLfRig": 1 + enabled,
                    "SwUpDn": 4 + enabled,
                }
                poll, _ = await recovery_receive(queue, device.device_cipher)
                assert poll["t"] == "status"
                assert ("hid" in poll["cols"]) is (step == 0)
                reply = {name: state[name] for name in poll["cols"] if name in state}
                peer.sendto(
                    recovery_packet(
                        {
                            "t": "dat",
                            "cols": list(reply),
                            "dat": list(reply.values()),
                        },
                        device.device_cipher,
                    ),
                    addr,
                )
                await asyncio.wait_for(events.get(), 2)

                assert device.target_temperature == target
                assert device.temperature_units == units
                assert device.current_temperature == (77 if units else 25)
                assert device.fan_speed == 1 + enabled
                assert device.light is bool(1 - enabled)
                assert device.xfan is bool(enabled)
                assert device.fresh_air is bool(enabled)
                assert device.anion is bool(1 - enabled)
                assert device.quiet == 2 * enabled
                assert device.sleep is bool(enabled)
                assert device.turbo is bool(enabled)
                assert device.steady_heat is bool(enabled)
                assert device.power_save is bool(enabled)
                assert device.horizontal_swing == 1 + enabled
                assert device.vertical_swing == 4 + enabled

                device.target_temperature = requested
                await device.push_state_update()
                command, _ = await recovery_receive(queue, device.device_cipher)
                assert command["t"] == "cmd"
                if mid == "10015" and units == 0:
                    expected["Add0.5"] = 0
                assert dict(zip(command["opt"], command["p"])) == expected
                if step < 2:
                    await device.update_state()
        finally:
            device.close()
            await asyncio.wait_for(device._transport_closed.wait(), 2)


@pytest.mark.asyncio
async def test_issue_299_portable_ac_refreshes_temperature_fan_and_sleep():
    from tests.test_device import recovery_negotiate

    async with udp_peer() as (peer, queue):
        host, port = peer.get_extra_info("sockname")
        device = AirConditionerDevice(DeviceInfo(host, port, "020000000001", "issue299", mid="13000"))
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        states = (
            ({"Pow": 0, "TemSen": 60, "WdSpd": 0, "SwhSlp": 0, "SlpMod": 0}, (20, 0, False, 0)),
            ({"Pow": 1, "TemSen": 61, "WdSpd": 3, "SwhSlp": 1, "SlpMod": 2}, (21, 3, True, 2)),
        )
        try:
            addr = await recovery_negotiate(device, peer, queue, CipherV2())
            for step, (state, expected) in enumerate(states):
                if step:
                    await device.update_state()
                poll, _ = await recovery_receive(queue, device.device_cipher)
                assert poll["t"] == "status"
                state.update(hid="362001065279+U-WB05RT13V1.45.bin", TemUn=0, SetTem=23)
                reply = {name: state[name] for name in poll["cols"] if name in state}
                peer.sendto(
                    recovery_packet({"t": "dat", "cols": list(reply), "dat": list(reply.values())}, device.device_cipher),
                    addr,
                )
                await asyncio.wait_for(events.get(), 2)

                assert device.power is bool(state["Pow"])
                assert (
                    device.current_temperature,
                    device.fan_speed,
                    device.sleep,
                    device.get_property("SlpMod"),
                ) == expected
        finally:
            device.close()
            await asyncio.wait_for(device._transport_closed.wait(), 2)


@pytest.mark.asyncio
async def test_issue_251_buzzer_commands_follow_reported_firmware_version():
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        transitions = [
            ("+U-WB05RT11V1.22.bin", {"Buzzer_ON_OFF": 1}, {"Buzzer_ON_OFF": 0}),
            ("+U-WB05RT11V1.44.bin", {"BuzzerCtrl": 0}, {"BuzzerCtrl": 1}),
            ("+U-WB05RT11V1..22.bin", {}, {}),
            ("+U-WB05RT11V1.17.bin", {"Buzzer_ON_OFF": 1}, {"Buzzer_ON_OFF": 0}),
        ]
        for suffix, muted, audible in transitions:
            peer.sendto(
                recovery_packet(
                    {
                        "t": "dat",
                        "cols": ["hid"],
                        "dat": ["362001065280" + suffix],
                    },
                    device.device_cipher,
                ),
                addr,
            )
            await asyncio.wait_for(events.get(), 2)
            assert device.capabilities["buzzer_control"] is (True if muted or audible else None)
            for enabled, expected in ((False, muted), (True, audible)):
                with nullcontext() if expected else pytest.raises(ValueError, match="Buzzer control"):
                    device.buzzer = enabled
                device.power = enabled
                await device.push_state_update()
                request, _ = await recovery_receive(queue, device.device_cipher)
                assert request["t"] == "cmd"
                assert dict(zip(request["opt"], request["p"])) == {
                    "Pow": int(enabled),
                    **expected,
                }


@pytest.mark.asyncio
async def test_issue_291_buzzer_preference_follows_reported_hid_across_updates():
    async with recovery_session(device_type=AirConditionerDevice) as (device, _, queue, _):
        await recovery_receive(queue, device.device_cipher)
        with pytest.raises(ValueError, match="Buzzer control"):
            device.buzzer = False
        await device.push_state_update()
        assert queue.empty()

        for version, muted, audible in [
            ("3.73", {"BuzzerOnOff": 1}, {"BuzzerOnOff": 0}),
            ("3.75", {"Buzzer_ON_OFF": 1}, {"Buzzer_ON_OFF": 0}),
            ("3..75", {}, {}),
        ]:
            device.handle_state_update(hid=f"362001000748+U-CS532Z(LT)V{version}.bin", TemSen=65, TemUn=0)
            assert device.current_temperature == 25
            for enabled, expected in [(False, muted), (True, audible)]:
                previous = device.buzzer
                with nullcontext() if expected else pytest.raises(ValueError, match="Buzzer control"):
                    device.buzzer = enabled
                device.handle_state_update(Buzzer_ON_OFF=int(enabled), BuzzerCtrl=None)
                assert device.buzzer is (enabled if expected else previous)
                device.power = enabled
                await device.push_state_update()
                command, _ = await recovery_receive(queue, device.device_cipher)
                assert dict(zip(command["opt"], command["p"])) == {"Pow": int(enabled), **expected}


@pytest.mark.asyncio
async def test_issue_291_cs532z_upgrade_renames_pending_buzzer_and_keeps_light():
    async with recovery_session(device_type=AirConditionerDevice, mid="10001") as (device, _, queue, _):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(hid="362001000748+U-CS532Z(LT)V3.73.bin", Lig=1)
        device.buzzer = False
        device.light = False

        device.handle_state_update(hid="362001000748+U-CS532Z(LT)V3.75.bin", Buzzer_ON_OFF=1)
        await device.push_state_update()

        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == {"Lig": 0, "Buzzer_ON_OFF": 1}
        assert device.capabilities["buzzer_control"] is True


@pytest.mark.asyncio
async def test_issue_69_encoded_40_is_zero_celsius():
    device = AirConditionerDevice(DeviceInfo("127.0.0.1", 7000, "000000000001", "issue69"))
    device.handle_state_update(TemSen=40, TemUn=0, TemRec=0)
    assert device.current_temperature == 0
    device.handle_state_update(TemSen=41)
    assert device.current_temperature == 1
    assert device.raw_properties["TemSen"] == 41


@pytest.mark.parametrize("device_type", [AirConditionerDevice, DehumidifierDevice])
@pytest.mark.asyncio
@pytest.mark.parametrize("delayed_hid", [False, True])
@pytest.mark.parametrize("initial_zero", [False, True])
async def test_delayed_w04nv7_hid_preserves_temperature(device_type, delayed_hid, initial_zero):
    device = device_type(DeviceInfo("127.0.0.1", 7000, "000000000001", "delayed-hid"))
    hid = "362001061217+U-W04NV7.bin"
    state = {"TemSen": 28, "TemUn": 0, "TemRec": 0}
    if not delayed_hid:
        state["hid"] = hid
    if initial_zero:
        device.handle_state_update(**dict(state, TemSen=0))
        assert device.current_temperature is None
    device.handle_state_update(**state)
    assert device.current_temperature == 28
    if delayed_hid:
        device.handle_state_update(hid=hid)
    assert device.current_temperature == 28
    assert device.version == hid
    assert device.hid == hid
    assert device.raw_properties["TemSen"] == 28


"""Tests for issue 72"""


@pytest.mark.asyncio
async def test_issue_87_quiet_should_set_2():
    """Check that quiet mode uses 2 instead of 1"""
    from tests.test_device import generate_device_mock_async

    mock_v3_state = {"Quiet": 2}
    device = await generate_device_mock_async()

    assert device.get_property(Props.QUIET) is None
    device.quiet = True

    def fake_send(*args, **kwargs):
        device.handle_state_update(**mock_v3_state)

    with patch.object(Device, "send", wraps=fake_send()) as mock:
        await device.push_state_update()
        mock.assert_called_once()

    assert device.get_property(Props.QUIET) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,packet",
    [
        (Response.DATA, {"t": "dat", "cols": ["Pow"], "dat": [1]}),
        (Response.RESULT, {"t": "res", "opt": ["Pow"], "val": [1]}),
        (Response.RESULT, {"t": "res", "opt": ["Pow"], "p": [1]}),
    ],
)
async def test_issue_146_late_report_does_not_replace_pending_command(response, packet):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(Pow=1)
        device.power = False
        assert device.power is False and device.raw_properties["Pow"] == 0
        events = asyncio.Queue()
        device.add_handler(response, events.put_nowait)

        peer.sendto(recovery_packet(packet, device.device_cipher), addr)
        assert await asyncio.wait_for(events.get(), 2) == {"Pow": 1}
        assert device.power is True and device.raw_properties["Pow"] == 1
        assert device.has_valid_state

        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert command["t"] == "cmd"
        assert dict(zip(command["opt"], command["p"])) == {"Pow": 0}
        await device.push_state_update()
        assert queue.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("newer", [{"Pow": 1}, {"Mod": 4}, {"Pow": 1, "Mod": 4}])
async def test_issue_146_changes_during_send_reach_next_command(newer):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(Pow=1, Mod=0)
        device.power = False
        device.pause_writing()
        task = asyncio.create_task(device.push_state_update())
        try:
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert command["t"] == "cmd"
            assert dict(zip(command["opt"], command["p"])) == {"Pow": 0}
            assert not task.done()
            if "Pow" in newer:
                device.power = True
            if "Mod" in newer:
                device.mode = 4
            device.resume_writing()
            await asyncio.wait_for(task, 2)

            await device.push_state_update()
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert command["t"] == "cmd"
            assert dict(zip(command["opt"], command["p"])) == newer
            await device.push_state_update()
            assert queue.empty()
        finally:
            device.resume_writing()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled", [False, True])
async def test_issue_146_interrupted_send_retains_intent(cancelled):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(Pow=1)
        device.power = False
        device.pause_writing()
        if not cancelled:
            device._timeout = 0
        task = asyncio.create_task(device.push_state_update())
        try:
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == {"Pow": 0}
            if cancelled:
                assert not task.done()
                task.cancel()
            with pytest.raises(asyncio.CancelledError if cancelled else DeviceTimeoutError):
                await task
            device.handle_state_update(Pow=1)
            device.resume_writing()
            device._timeout = 1

            await device.push_state_update()
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert command["t"] == "cmd"
            assert dict(zip(command["opt"], command["p"])) == {"Pow": 0}
            await device.push_state_update()
            assert queue.empty()
        finally:
            device.resume_writing()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,value_key",
    [
        (Response.DATA, "dat"),
        (Response.RESULT, "val"),
        (Response.RESULT, "p"),
    ],
)
@pytest.mark.parametrize(
    "initial,target,expected",
    [
        ({"SetTem": 24, "TemRec": 0, "TemUn": 0}, 25, {"SetTem": 25, "TemRec": 0, "TemUn": 0}),
        ({"SetTem": 22, "TemRec": 1, "TemUn": 1}, 74, {"SetTem": 23, "TemRec": 1, "TemUn": 1}),
        ({"SetTem": 23, "TemRec": 0, "TemUn": 1}, 74, {"SetTem": 23, "TemRec": 1, "TemUn": 1}),
    ],
)
async def test_issue_146_late_report_preserves_temperature_tuple(response, value_key, initial, target, expected):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(**initial)
        device.target_temperature = target
        assert device.target_temperature == target
        events = asyncio.Queue()
        device.add_handler(response, events.put_nowait)
        reported = {
            "SetTem": 26,
            "TemRec": 1 - initial["TemRec"],
            "TemUn": 1 - initial["TemUn"],
        }
        peer.sendto(
            recovery_packet(
                {
                    "t": response.value,
                    "cols" if response is Response.DATA else "opt": list(reported),
                    value_key: list(reported.values()),
                },
                device.device_cipher,
            ),
            addr,
        )
        assert await asyncio.wait_for(events.get(), 2) == reported
        assert device.raw_properties == reported
        assert device.get_property(Props.TEMP_SET) == reported["SetTem"]
        assert device.temperature_units == reported["TemUn"]
        assert device.has_valid_state

        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == expected
        await device.push_state_update()
        assert queue.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "initial,target",
    [
        ({"SetTem": 24, "TemRec": 0, "TemUn": 0}, 24),
        ({"SetTem": 23, "TemRec": 0, "TemUn": 1}, 73),
    ],
)
async def test_issue_146_temperature_noop_and_standalone_units(initial, target):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(**initial)
        device.temperature_units = initial["TemUn"]
        device.target_temperature = target
        await device.push_state_update()
        assert queue.empty()

        units = 1 - initial["TemUn"]
        device.temperature_units = units
        device.target_temperature = device.target_temperature
        await device.push_state_update()
        command, _ = await recovery_receive(queue, device.device_cipher)
        assert dict(zip(command["opt"], command["p"])) == {"TemUn": units}
        device.temperature_units = units
        device.target_temperature = device.target_temperature
        await device.push_state_update()
        assert queue.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "initial,first_target,newer_target,newer_units,expected",
    [
        ({"SetTem": 24, "TemRec": 0, "TemUn": 0}, 25, 26, None, {"SetTem": 26, "TemRec": 0, "TemUn": 0}),
        ({"SetTem": 22, "TemRec": 1, "TemUn": 1}, 73, 74, None, {"SetTem": 23, "TemRec": 1, "TemUn": 1}),
        ({"SetTem": 23, "TemRec": 0, "TemUn": 1}, 74, 75, None, {"SetTem": 24, "TemRec": 0, "TemUn": 1}),
        ({"SetTem": 24, "TemRec": 0, "TemUn": 0}, 25, None, 1, {"SetTem": 25, "TemRec": 0, "TemUn": 1}),
    ],
)
async def test_issue_146_newer_temperature_tuple_survives_awaiting_send(
    initial, first_target, newer_target, newer_units, expected
):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(**initial)
        device.target_temperature = first_target
        first = {name: device.raw_properties[name] for name in initial}
        events = asyncio.Queue()
        device.add_handler(Response.DATA, events.put_nowait)
        device.pause_writing()
        task = asyncio.create_task(device.push_state_update())
        try:
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == first
            assert not task.done()
            reported = {"SetTem": 20, "TemRec": 1, "TemUn": initial["TemUn"]}
            peer.sendto(
                recovery_packet(
                    {
                        "t": "dat",
                        "cols": list(reported),
                        "dat": list(reported.values()),
                    },
                    device.device_cipher,
                ),
                addr,
            )
            assert await asyncio.wait_for(events.get(), 2) == reported
            assert device.raw_properties == reported
            if newer_units is not None:
                device.temperature_units = newer_units
            if newer_target is not None:
                device.target_temperature = newer_target
            device.resume_writing()
            await asyncio.wait_for(task, 2)

            await device.push_state_update()
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == expected
            await device.push_state_update()
            assert queue.empty()
        finally:
            device.resume_writing()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("cancelled", [False, True])
async def test_issue_146_interrupted_temperature_send_retains_tuple(cancelled):
    async with recovery_session(device_type=AirConditionerDevice) as (device, peer, queue, addr):
        await recovery_receive(queue, device.device_cipher)
        device.handle_state_update(SetTem=23, TemRec=0, TemUn=1)
        device.target_temperature = 74
        expected = {"SetTem": 23, "TemRec": 1, "TemUn": 1}
        events = asyncio.Queue()
        device.add_handler(Response.RESULT, events.put_nowait)
        device.pause_writing()
        if not cancelled:
            device._timeout = 0
        task = asyncio.create_task(device.push_state_update())
        try:
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == expected
            if cancelled:
                assert not task.done()
                task.cancel()
            with pytest.raises(asyncio.CancelledError if cancelled else DeviceTimeoutError):
                await task
            reported = {"SetTem": 26, "TemRec": 0, "TemUn": 0}
            peer.sendto(
                recovery_packet(
                    {
                        "t": "res",
                        "opt": list(reported),
                        "val": list(reported.values()),
                    },
                    device.device_cipher,
                ),
                addr,
            )
            assert await asyncio.wait_for(events.get(), 2) == reported
            device.resume_writing()
            device._timeout = 1

            await device.push_state_update()
            command, _ = await recovery_receive(queue, device.device_cipher)
            assert dict(zip(command["opt"], command["p"])) == expected
            await device.push_state_update()
            assert queue.empty()
        finally:
            device.resume_writing()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [{"t": "bindok"}, {"t": "vendor-response", "key": "ignored"}])
async def test_issue_214_invalid_bind_and_unknown_reply_preserve_receive_session(reply):
    loop = asyncio.get_running_loop()
    errors, bound = [], []
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda loop, context: errors.append(context))
    protocol = DeviceProtocol2()
    key = b"0123456789abcdef"
    protocol.device_cipher = CipherV1(key)
    states, bindings = asyncio.Queue(), asyncio.Queue()
    protocol.add_handler(Response.DATA, states.put_nowait)
    protocol.add_handler(Response.BIND_OK, bound.append)
    protocol.add_handler(Response.BIND_OK, bindings.put_nowait)
    try:
        async with udp_peer() as (peer, _):
            await loop.create_datagram_endpoint(lambda: protocol, remote_addr=peer.get_extra_info("sockname"))
            endpoint = protocol._transport.get_extra_info("sockname")
            peer.sendto(peer_packet({}, reply, key), endpoint)
            peer.sendto(peer_packet({}, {"t": "dat", "cols": ["Pow"], "dat": [1]}, key), endpoint)
            assert await asyncio.wait_for(states.get(), 1) == {"Pow": 1}
            assert not protocol.ready.is_set()
            assert bound == []
            peer.sendto(peer_packet({}, {"t": "bindok", "key": "accepted"}, key), endpoint)
            assert await asyncio.wait_for(bindings.get(), 1) == "accepted"
            assert bound == ["accepted"]
            assert protocol.ready.is_set()
            assert states.empty()
            assert not errors
    finally:
        protocol.close()
        await asyncio.wait_for(protocol._transport_closed.wait(), 1)
        loop.set_exception_handler(previous_handler)


@pytest.fixture
def issue_210_cipher_v2():
    return CipherV2(b"ThisIsASecretKey")


@pytest.fixture
def issue_210_plain_text():
    return {"message": "Hello, World!"}


@pytest.mark.parametrize("tag", [None, "", "%%%", "YQ==", 1, [], {}])
def test_issue_210_v2_rejects_missing_or_malformed_tag(issue_210_cipher_v2, issue_210_plain_text, tag):
    cipher_v2 = issue_210_cipher_v2
    encrypted, _ = cipher_v2.encrypt(issue_210_plain_text)
    with pytest.raises((ValueError, TypeError)):
        cipher_v2.decrypt(encrypted, tag)


def test_issue_210_v2_rejects_modified_tag(issue_210_cipher_v2, issue_210_plain_text):
    cipher_v2 = issue_210_cipher_v2
    encrypted, tag = cipher_v2.encrypt(issue_210_plain_text)
    modified = bytearray(base64.b64decode(tag))
    modified[0] ^= 1
    with pytest.raises(ValueError):
        cipher_v2.decrypt(encrypted, base64.b64encode(modified).decode())
    with pytest.raises(ValueError):
        cipher_v2.decrypt(encrypted, "!" + tag)


def test_issue_210_v2_rejects_modified_ciphertext_that_remains_valid_json(issue_210_cipher_v2):
    cipher_v2 = issue_210_cipher_v2
    payload = {"t": "dat", "cols": ["Pow"], "dat": [1]}
    encrypted, tag = cipher_v2.encrypt(payload)
    modified = bytearray(base64.b64decode(encrypted))
    modified[json.dumps(payload).encode().rindex(b"1")] ^= ord("1") ^ ord("0")
    with pytest.raises(ValueError):
        cipher_v2.decrypt(base64.b64encode(modified).decode(), tag)


@pytest.mark.parametrize(
    "payload,response,expected",
    [
        ({"t": "dat", "cols": ["Pow"], "dat": [1]}, Response.DATA, {"Pow": 1}),
        ({"t": "bindok", "key": "synthetic-key1"}, Response.BIND_OK, "synthetic-key1"),
    ],
)
@pytest.mark.parametrize(
    "mutation",
    [
        "ciphertext",
        "tag",
        "missing",
        "null",
        "empty",
        "malformed",
        "invalid-alphabet",
        "short",
        "number",
        "list",
        "object",
    ],
)
def test_issue_210_v2_unauthenticated_packets_never_reach_handlers(payload, response, expected, mutation):
    protocol = DeviceProtocol2()
    protocol.device_cipher = CipherV2(b"0123456789abcdef")
    callbacks = MagicMock()
    protocol.add_handler(response, callbacks)
    encrypted, tag = protocol.device_cipher.encrypt(payload)
    valid = {"pack": encrypted, "tag": tag}
    invalid = valid.copy()
    if mutation in ("ciphertext", "tag"):
        field = "pack" if mutation == "ciphertext" else "tag"
        modified = bytearray(base64.b64decode(invalid[field]))
        index = json.dumps(payload).encode().rindex(b"1") if field == "pack" else 0
        modified[index] ^= 1
        invalid[field] = base64.b64encode(modified).decode()
    elif mutation == "missing":
        del invalid["tag"]
    else:
        invalid["tag"] = {
            "null": None,
            "empty": "",
            "malformed": "%%%",
            "invalid-alphabet": "!" + tag,
            "short": "YQ==",
            "number": 17,
            "list": [],
            "object": {},
        }[mutation]

    with patch.object(protocol, "handle_state_update") as state, patch.object(protocol, "handle_device_bound") as bound:
        protocol.datagram_received(json.dumps(invalid).encode(), ("192.0.2.1", 7000))
        state.assert_not_called()
        bound.assert_not_called()
        callbacks.assert_not_called()
        assert not protocol.ready.is_set()

        protocol.datagram_received(json.dumps(valid).encode(), ("192.0.2.1", 7000))
        callbacks.assert_called_once_with(expected)
        if response == Response.DATA:
            state.assert_called_once_with(**expected)
            bound.assert_not_called()
        else:
            bound.assert_called_once_with(expected)
            state.assert_not_called()


@pytest.mark.asyncio
async def test_issue_210_discovery_v2_fallback_rejects_unauthenticated_replies():
    discovery = Discovery()
    listener = _RecoveryListener()
    discovery.add_listener(listener)
    valid = encrypt_payload_v2(DISCOVERY_RESPONSE)
    modified_pack = bytearray(base64.b64decode(valid["pack"]))
    name = DISCOVERY_RESPONSE["pack"]["name"].encode()
    offset = json.dumps(DISCOVERY_RESPONSE["pack"]).encode().index(name)
    modified_pack[offset] ^= 1
    modified_tag = bytearray(base64.b64decode(valid["tag"]))
    modified_tag[0] ^= 1
    invalid = [
        dict(valid, pack=base64.b64encode(modified_pack).decode()),
        dict(valid, tag=base64.b64encode(modified_tag).decode()),
        {"pack": valid["pack"]},
    ]
    invalid += [dict(valid, tag=tag) for tag in (None, "", "%%%", "!" + valid["tag"], "YQ==", 17, [], {})]
    try:
        for packet in invalid:
            discovery.datagram_received(json.dumps(packet).encode(), ("192.0.2.1", 7000))
            await asyncio.gather(*discovery.tasks)
            assert discovery.devices == []
            assert listener.events.empty()

        discovery.datagram_received(json.dumps(valid).encode(), ("192.0.2.1", 7000))
        await asyncio.gather(*discovery.tasks)
        assert len(discovery.devices) == 1
        assert discovery.devices[0].name == DISCOVERY_RESPONSE["pack"]["name"]
        assert listener.events.get_nowait() == ("found", discovery.devices[0])
        assert listener.events.empty()
    finally:
        discovery.close()
