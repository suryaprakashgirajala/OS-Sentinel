import wmi


def get_devices():
    """Return a set of currently detected USB/removable devices."""
    computer = wmi.WMI()
    devices = set()

    for device in computer.Win32_PnPEntity():
        name = device.Name
        if not name:
            continue

        text = name.lower()

        if (
            "usb" in text
            or "removable" in text
            or "flash" in text
            or "mass storage" in text
        ):
            device_id = device.DeviceID or name
            devices.add((str(device_id), str(name)))

    return devices


if __name__ == "__main__":
    devices = get_devices()

    print("================================")
    print("OS SENTINEL DEVICE CHECK")
    print("================================")
    print(f"Detected devices: {len(devices)}")

    for device_id, name in sorted(devices, key=lambda x: x[1].lower()):
        print(f"- {name}")
        print(f"  ID: {device_id}")
