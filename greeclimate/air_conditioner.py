"""Conventional air-conditioner controls and temperature decoding.

MID profiles can narrow the default target limits to representable values.
"""

from asyncio import AbstractEventLoop
from enum import Enum
from typing import Any, Dict, List, Optional

from greeclimate._temperature import (
    _TemperatureSensor,
    _convert_to_units,
    generate_temperature_record,
)
from greeclimate.device import (
    Device,
    Props,
    TemperatureUnits,
    _LEGACY_BUZZER_PROPERTIES,
    _TEMPERATURE_PROPERTIES,
    _property_name,
)
from greeclimate.deviceinfo import DeviceInfo

TEMP_MIN = 8
TEMP_MAX = 30
TEMP_MIN_F = 46
TEMP_MAX_F = 86


class AirConditionerDevice(Device):
    """Air-conditioner controls; raw properties remain available for explicit use."""

    _capability_family = "air_conditioner"
    _capability_names = frozenset(
        {
            "power",
            "mode",
            "target_temperature",
            "temperature_units",
            "current_temperature",
            "fan_speed",
            "fresh_air",
            "xfan",
            "anion",
            "sleep",
            "light",
            "horizontal_swing",
            "vertical_swing",
            "quiet",
            "turbo",
            "steady_heat",
            "power_save",
            "buzzer_control",
        }
    )

    def __init__(self, device_info: DeviceInfo, timeout: int = 120, bind_timeout: int = 10, loop: AbstractEventLoop = None):
        super().__init__(device_info, timeout, bind_timeout, loop)
        if self._mid_profile.celsius_half_flag:
            self._temperature_properties = (*_TEMPERATURE_PROPERTIES, self._mid_profile.celsius_half_flag)
        self._temperature_sensor = _TemperatureSensor()
        self._buzzer = True

    def _status_columns(self) -> List[str]:
        profile = self._mid_profile
        if profile.mid is not None:
            return list(profile.status_columns)
        return ["Pow", "Mod", "SetTem", "TemUn", "TemRec", "TemSen"]

    def set_property(self, name: str | Enum, value: Any) -> None:
        name = _property_name(name)
        # Buzzer flags apply to one command, so a cached value cannot suppress a new write.
        if self._device_profile is not None and name in self._device_profile.buzzer_properties:
            self._dirty[name] = value
            return
        super().set_property(name, value)

    def _command_properties(self) -> Dict[str, Any]:
        props = super()._command_properties()
        if Props.TEMP_SET.value in props:
            props[Props.TEMP_BIT.value] = self._dirty.get(Props.TEMP_BIT.value, self._properties.get(Props.TEMP_BIT.value))
            props[Props.TEMP_UNIT.value] = self._dirty.get(Props.TEMP_UNIT.value, self._properties.get(Props.TEMP_UNIT.value))
        for name, value in self._buzzer_properties().items():
            if name == "BuzzerCtrl" or not self._buzzer:
                props.setdefault(name, value)
        return props

    def _buzzer_properties(self) -> Dict[str, int]:
        props = {}
        profile = self._device_profile
        if profile is not None:
            for name in profile.buzzer_properties:
                if name == "BuzzerCtrl":
                    props[name] = int(self._buzzer)
                elif name in _LEGACY_BUZZER_PROPERTIES:
                    props[name] = int(not self._buzzer)
        return props

    def _update_device_profile(self) -> None:
        previous = self._buzzer_properties()
        super()._update_device_profile()
        current = self._buzzer_properties()
        for old_name in previous.keys() - current.keys():
            if old_name not in self._dirty:
                continue
            pending = self._dirty.pop(old_name)
            for name in current:
                # Only BuzzerCtrl uses 1 for audible instead of muted.
                inverted = "BuzzerCtrl" in (old_name, name)
                self._dirty.setdefault(name, int(not pending) if inverted else pending)

    def _handle_properties_updated(self, properties: Dict[str, Any]) -> None:
        if Props.TEMP_SENSOR.value in properties:
            self._temperature_sensor.update(properties[Props.TEMP_SENSOR.value], self._device_profile)

    @property
    def power(self) -> Optional[bool]:
        prop = self.get_property(Props.POWER)
        return bool(prop) if prop is not None else None

    @power.setter
    def power(self, value: int):
        self.set_property(Props.POWER, int(value))

    @property
    def mode(self) -> Optional[int]:
        return self.get_property(Props.MODE)

    @mode.setter
    def mode(self, value: int):
        self.set_property(Props.MODE, int(value))

    @property
    def target_temperature_step(self) -> float:
        """Smallest target increment in the selected temperature unit."""
        return 0.5 if self.temperature_units == TemperatureUnits.C and self._mid_profile.celsius_half_flag else 1.0

    @property
    def target_temperature(self) -> Optional[float]:
        """Target in device units; setting it requires reported or explicitly selected units."""
        temset = self.get_property(Props.TEMP_SET)
        if temset is None:
            return None
        half_flag = self._mid_profile.celsius_half_flag
        if half_flag and self.temperature_units == TemperatureUnits.C:
            return temset + 0.5 if self.get_property(half_flag) == 1 else temset
        temrec = self.get_property(Props.TEMP_BIT)
        if temrec is None:
            return None
        return _convert_to_units(temset, temrec, self.temperature_units)

    @target_temperature.setter
    def target_temperature(self, value: float):
        def validate(val):
            minimum = self._mid_profile.min_target_c or TEMP_MIN
            if val > TEMP_MAX or val < minimum:
                raise ValueError(f"Specified temperature {val} is out of range.")

        units = self.temperature_units
        if units not in (TemperatureUnits.C, TemperatureUnits.F):
            raise ValueError(
                "Temperature units are unknown; wait for a TemUn status reply "
                "or set temperature_units before setting target_temperature."
            )

        half_flag = self._mid_profile.celsius_half_flag
        if units == TemperatureUnits.C and half_flag and value % self.target_temperature_step:
            raise ValueError(f"Specified temperature {value} must use steps of {self.target_temperature_step}.")

        target_fields = (Props.TEMP_SET.value, Props.TEMP_BIT.value)
        if units == TemperatureUnits.F:
            rec = generate_temperature_record(value)
            validate(rec["temSet"])
            self._discard_pending_half_degree()
            self.set_property(Props.TEMP_SET, rec["temSet"])
            self.set_property(Props.TEMP_BIT, rec["temRec"])
        else:
            validate(value)
            whole = int(value)
            self.set_property(Props.TEMP_SET, whole)
            if half_flag:
                self.set_property(half_flag, int(value != whole))
                target_fields += (half_flag,)
            if self.get_property(Props.TEMP_BIT) is None:
                self.set_property(Props.TEMP_BIT, 0)

        if any(name in self._dirty for name in target_fields):
            # A target and its encoding must survive reports and sends as one command.
            for name in target_fields:
                self._dirty.setdefault(name, self._properties.get(name))
            self._dirty[Props.TEMP_UNIT.value] = units

    def _discard_pending_half_degree(self) -> None:
        flag = self._mid_profile.celsius_half_flag
        if flag and flag in self._dirty:
            # An unsent optimistic value must not suppress a later Celsius write.
            pending = self._dirty.pop(flag)
            if self._properties.get(flag) == pending:
                self._properties.pop(flag, None)

    @property
    def temperature_units(self) -> Optional[int]:
        return self.get_property(Props.TEMP_UNIT)

    @temperature_units.setter
    def temperature_units(self, value: int):
        units = int(value)
        if units == TemperatureUnits.F:
            self._discard_pending_half_degree()
        self.set_property(Props.TEMP_UNIT, units)

    @property
    def current_temperature(self) -> Optional[int]:
        return self._temperature_sensor.read(
            self.get_property(Props.TEMP_SENSOR),
            self.get_property(Props.TEMP_BIT),
            self.temperature_units,
            self._device_profile,
        )

    @property
    def fan_speed(self) -> Optional[int]:
        return self.get_property(Props.FAN_SPEED)

    @fan_speed.setter
    def fan_speed(self, value: int):
        self.set_property(Props.FAN_SPEED, int(value))

    @property
    def fresh_air(self) -> Optional[bool]:
        prop = self.get_property(Props.FRESH_AIR)
        return bool(prop) if prop is not None else None

    @fresh_air.setter
    def fresh_air(self, value: bool):
        self.set_property(Props.FRESH_AIR, int(value))

    @property
    def xfan(self) -> Optional[bool]:
        prop = self.get_property(Props.XFAN)
        return bool(prop) if prop is not None else None

    @xfan.setter
    def xfan(self, value: bool):
        self.set_property(Props.XFAN, int(value))

    @property
    def anion(self) -> Optional[bool]:
        prop = self.get_property(Props.ANION)
        return bool(prop) if prop is not None else None

    @anion.setter
    def anion(self, value: bool):
        self.set_property(Props.ANION, int(value))

    @property
    def sleep(self) -> Optional[bool]:
        prop = self.get_property(Props.SLEEP)
        return bool(prop) if prop is not None else None

    @sleep.setter
    def sleep(self, value: bool):
        self.set_property(Props.SLEEP, int(value))
        self.set_property(Props.SLEEP_MODE, int(value))

    @property
    def light(self) -> Optional[bool]:
        prop = self.get_property(Props.LIGHT)
        return bool(prop) if prop is not None else None

    @light.setter
    def light(self, value: bool):
        self.set_property(Props.LIGHT, int(value))

    @property
    def horizontal_swing(self) -> Optional[int]:
        return self.get_property(Props.SWING_HORIZ)

    @horizontal_swing.setter
    def horizontal_swing(self, value: int):
        self.set_property(Props.SWING_HORIZ, int(value))

    @property
    def vertical_swing(self) -> Optional[int]:
        return self.get_property(Props.SWING_VERT)

    @vertical_swing.setter
    def vertical_swing(self, value: int):
        self.set_property(Props.SWING_VERT, int(value))

    @property
    def quiet(self) -> Optional[int]:
        return self.get_property(Props.QUIET)

    @quiet.setter
    def quiet(self, value: bool):
        self.set_property(Props.QUIET, 2 if value else 0)

    @property
    def turbo(self) -> Optional[bool]:
        prop = self.get_property(Props.TURBO)
        return bool(prop) if prop is not None else None

    @turbo.setter
    def turbo(self, value: bool):
        self.set_property(Props.TURBO, int(value))

    @property
    def steady_heat(self) -> Optional[bool]:
        prop = self.get_property(Props.STEADY_HEAT)
        return bool(prop) if prop is not None else None

    @steady_heat.setter
    def steady_heat(self, value: bool):
        self.set_property(Props.STEADY_HEAT, int(value))

    @property
    def power_save(self) -> Optional[bool]:
        prop = self.get_property(Props.POWER_SAVE)
        return bool(prop) if prop is not None else None

    @power_save.setter
    def power_save(self, value: bool):
        self.set_property(Props.POWER_SAVE, int(value))

    @property
    def buzzer(self) -> bool:
        """Local sound preference, sent on the next push and subsequent commands on supported firmware."""
        return self._buzzer

    @buzzer.setter
    def buzzer(self, value: bool):
        if self.capabilities["buzzer_control"] is not True:
            raise ValueError("Buzzer control is unavailable for this device.")
        enabled = bool(value)
        changed = enabled != self._buzzer
        self._buzzer = enabled
        for name, encoded in self._buzzer_properties().items():
            if changed or name in self._dirty:
                self._dirty[name] = encoded
