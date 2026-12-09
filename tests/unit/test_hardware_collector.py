"""Unit tests for M1-C1 HardwareCollector using ThinkPad X1 Carbon Gen 5 fixtures."""

from __future__ import annotations

import errno
from pathlib import Path

import pytest

from fedora_intelligence.daemon.collectors import hardware_collector as hw_mod
from fedora_intelligence.daemon.collectors.hardware_collector import HardwareCollector


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _build_thinkpad_x1c5_fixture(root: Path) -> dict[str, Path]:
    dmi = root / "dmi"
    _write(dmi / "sys_vendor", "LENOVO\n")
    _write(dmi / "product_name", "20HQS2Y902\n")
    _write(dmi / "product_version", "ThinkPad X1 Carbon 5th\n")
    _write(dmi / "product_family", "ThinkPad X1 Carbon 5th\n")
    _write(dmi / "board_name", "20HQS2Y902\n")
    _write(dmi / "chassis_type", "10\n")
    _write(dmi / "bios_vendor", "LENOVO\n")
    _write(dmi / "bios_version", "N1MET78W (1.63 )\n")
    _write(dmi / "bios_date", "07/22/2024\n")

    cpuinfo = root / "cpuinfo"
    _write(
        cpuinfo,
        "\n".join(
            [
                "processor\t: 0",
                "vendor_id\t: GenuineIntel",
                "model name\t: Intel(R) Core(TM) i7-7600U CPU @ 2.80GHz",
                "physical id\t: 0",
                "core id\t\t: 0",
                "",
                "processor\t: 1",
                "vendor_id\t: GenuineIntel",
                "model name\t: Intel(R) Core(TM) i7-7600U CPU @ 2.80GHz",
                "physical id\t: 0",
                "core id\t\t: 1",
                "",
                "processor\t: 2",
                "vendor_id\t: GenuineIntel",
                "model name\t: Intel(R) Core(TM) i7-7600U CPU @ 2.80GHz",
                "physical id\t: 0",
                "core id\t\t: 0",
                "",
                "processor\t: 3",
                "vendor_id\t: GenuineIntel",
                "model name\t: Intel(R) Core(TM) i7-7600U CPU @ 2.80GHz",
                "physical id\t: 0",
                "core id\t\t: 1",
                "",
            ]
        ),
    )

    cpu_root = root / "cpu"
    cpufreq = cpu_root / "cpu0" / "cpufreq"
    _write(cpufreq / "scaling_driver", "intel_pstate\n")
    _write(cpufreq / "scaling_governor", "powersave\n")
    _write(cpufreq / "energy_performance_preference", "balance_performance\n")
    _write(cpufreq / "scaling_cur_freq", "1200000\n")
    _write(cpufreq / "scaling_min_freq", "400000\n")
    _write(cpufreq / "scaling_max_freq", "3900000\n")

    hwmon = root / "hwmon"
    # hwmon3: NVMe with 65261.85°C sentinel on temp2_max
    _write(hwmon / "hwmon3" / "name", "nvme\n")
    _write(hwmon / "hwmon3" / "temp1_label", "Composite\n")
    _write(hwmon / "hwmon3" / "temp1_input", "39850\n")
    _write(hwmon / "hwmon3" / "temp1_max", "81850\n")
    _write(hwmon / "hwmon3" / "temp1_crit", "84850\n")
    _write(hwmon / "hwmon3" / "temp2_label", "Sensor 1\n")
    _write(hwmon / "hwmon3" / "temp2_input", "40850\n")
    _write(hwmon / "hwmon3" / "temp2_max", "65261850\n")  # Sentinel! Must become None

    # hwmon7: ThinkPad ACPI (temp2 GPU will raise ENXIO; temp3..temp8 inactive 0; fan1 == 0)
    _write(hwmon / "hwmon7" / "name", "thinkpad\n")
    _write(hwmon / "hwmon7" / "temp1_label", "CPU\n")
    _write(hwmon / "hwmon7" / "temp1_input", "49000\n")
    _write(hwmon / "hwmon7" / "temp2_label", "GPU\n")
    _write(hwmon / "hwmon7" / "temp2_input", "0\n")  # Monkeypatched to raise ENXIO
    for idx in range(3, 9):
        _write(hwmon / "hwmon7" / f"temp{idx}_input", "0\n")
    _write(hwmon / "hwmon7" / "fan1_input", "0\n")

    # hwmon9: coretemp
    _write(hwmon / "hwmon9" / "name", "coretemp\n")
    _write(hwmon / "hwmon9" / "temp1_label", "Package id 0\n")
    _write(hwmon / "hwmon9" / "temp1_input", "48000\n")
    _write(hwmon / "hwmon9" / "temp1_max", "100000\n")
    _write(hwmon / "hwmon9" / "temp1_crit", "100000\n")
    _write(hwmon / "hwmon9" / "temp2_label", "Core 0\n")
    _write(hwmon / "hwmon9" / "temp2_input", "47000\n")

    thermal = root / "thermal"
    _write(thermal / "thermal_zone0" / "type", "acpitz\n")
    _write(thermal / "thermal_zone0" / "temp", "48000\n")
    _write(thermal / "thermal_zone0" / "mode", "enabled\n")
    _write(thermal / "thermal_zone3" / "type", "x86_pkg_temp\n")
    _write(thermal / "thermal_zone3" / "temp", "49000\n")

    ibm_acpi = root / "ibm"
    _write(ibm_acpi / "fan", "status:\t\tenabled\nspeed:\t\t0\nlevel:\t\tauto\n")

    drm = root / "drm"
    _write(drm / "card0" / "device" / "uevent", "DRIVER=i915\nPCI_ID=8086:5916\n")
    # Connector subdir must be ignored
    (drm / "card0-eDP-1").mkdir(parents=True, exist_ok=True)

    return {
        "dmi": dmi,
        "cpu_root": cpu_root,
        "hwmon": hwmon,
        "thermal": thermal,
        "ibm": ibm_acpi,
        "drm": drm,
        "cpuinfo": cpuinfo,
    }


@pytest.mark.asyncio
async def test_hardware_collector_thinkpad_x1c5_quirks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = _build_thinkpad_x1c5_fixture(tmp_path)
    enxio_target = paths["hwmon"] / "hwmon7" / "temp2_input"
    real_read_text = hw_mod._read_text

    def _patched_read(path: Path) -> tuple[str | None, OSError | None]:
        if path == enxio_target:
            return None, OSError(errno.ENXIO, "No such device or address")
        return real_read_text(path)

    monkeypatch.setattr(hw_mod, "_read_text", _patched_read)

    collector = HardwareCollector(
        dmi_root=paths["dmi"],
        cpu_root=paths["cpu_root"],
        hwmon_root=paths["hwmon"],
        thermal_root=paths["thermal"],
        ibm_acpi_root=paths["ibm"],
        drm_root=paths["drm"],
        proc_cpuinfo_path=paths["cpuinfo"],
        architecture_fn=lambda: "x86_64",
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"
    assert cap.reason is None

    # DMI & CPU
    assert snap.dmi is not None
    assert snap.dmi.sys_vendor == "LENOVO"
    assert snap.dmi.product_version == "ThinkPad X1 Carbon 5th"
    assert snap.cpu is not None
    assert snap.cpu.physical_cores == 2
    assert snap.cpu.logical_cpus == 4
    assert snap.cpu.scaling_driver == "intel_pstate"
    assert snap.cpu.current_freq_mhz == 1200.0
    assert snap.cpu.max_freq_mhz == 3900.0
    assert snap.cpu_package_temp_c == 48.0

    # NVMe 65261.85°C sentinel filtered out; valid temp preserved
    nvme_sensor1 = next(s for s in snap.sensors if s.driver == "nvme" and s.label == "Sensor 1")
    assert nvme_sensor1.temp_c == 40.85
    assert nvme_sensor1.max_c is None
    for s in snap.sensors:
        assert -40.0 <= s.temp_c <= 200.0
        assert s.max_c is None or s.max_c <= 200.0

    # ThinkPad ENXIO GPU channel and inactive 0°C channels filtered out
    thinkpad_sensors = [s for s in snap.sensors if s.driver == "thinkpad"]
    assert len(thinkpad_sensors) == 1
    assert thinkpad_sensors[0].label == "CPU"
    assert thinkpad_sensors[0].temp_c == 49.0
    # 1 ENXIO + 6 inactive zero channels + 1 NVMe sentinel max_c = 8 filtered
    assert snap.filtered_sensor_count == 8

    # Fan RPM == 0 under auto level is valid and NOT a fault
    assert len(snap.fans) == 1
    assert snap.fans[0].rpm == 0
    assert snap.fans[0].status == "enabled"
    assert snap.fans[0].level == "auto"

    # Missing discrete GPU is `not_detected`, never a collector failure
    assert snap.gpu.drm_cards == ["card0"]
    assert snap.gpu.drivers == ["i915"]
    assert snap.gpu.discrete_gpu_detected is False
    assert snap.gpu.discrete_gpu_telemetry == "not_detected"
    assert snap.features["discrete_gpu"].availability == "not_detected"
    assert snap.features["gpu"].availability == "available"


@pytest.mark.asyncio
async def test_hardware_collector_detects_discrete_gpu(tmp_path: Path) -> None:
    paths = _build_thinkpad_x1c5_fixture(tmp_path)
    _write(paths["drm"] / "card1" / "device" / "uevent", "DRIVER=amdgpu\nPCI_ID=1002:73FF\n")

    collector = HardwareCollector(
        dmi_root=paths["dmi"],
        cpu_root=paths["cpu_root"],
        hwmon_root=paths["hwmon"],
        thermal_root=paths["thermal"],
        ibm_acpi_root=paths["ibm"],
        drm_root=paths["drm"],
        proc_cpuinfo_path=paths["cpuinfo"],
        architecture_fn=lambda: "x86_64",
    )

    snap, cap = await collector.collect()
    assert snap is not None
    assert cap.status == "available"
    assert snap.gpu.discrete_gpu_detected is True
    assert snap.gpu.discrete_gpu_telemetry == "available"
    assert snap.features["discrete_gpu"].availability == "available"
    assert set(snap.gpu.drivers) == {"i915", "amdgpu"}


@pytest.mark.asyncio
async def test_hardware_collector_unavailable_when_all_sources_missing(tmp_path: Path) -> None:
    empty = tmp_path / "nonexistent"
    collector = HardwareCollector(
        dmi_root=empty / "dmi",
        cpu_root=empty / "cpu",
        hwmon_root=empty / "hwmon",
        thermal_root=empty / "thermal",
        ibm_acpi_root=empty / "ibm",
        drm_root=empty / "drm",
        proc_cpuinfo_path=empty / "cpuinfo",
        architecture_fn=lambda: "x86_64",
    )

    snap, cap = await collector.collect()
    assert snap is None
    assert cap.status == "unavailable"
