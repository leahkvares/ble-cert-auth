
import asyncio
from pathlib import Path

from bumble.device import Peer
from bumble.att import ATT_Error
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper

from build_devices import make_devices
from gatt_service import (
    SensorService,
    TEMPERATURE_UUID,
    THRESHOLD_UUID
)


NO_IO = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT


async def test_client(client, bob, name, new_threshold):

    print(f"\n{'=' * 40}")
    print(f"Testing {name}")
    print(f"{'=' * 40}")

    # Establish connection to Bob.
    await bob.start_advertising(auto_restart=False)
    connection = await client.connect(bob.random_address)

    try:
        print(f"{name} connected to Bob")

        peer = Peer(connection)

        await peer.discover_services()
        await peer.discover_characteristics()

        temperature = peer.get_characteristics_by_uuid(
            TEMPERATURE_UUID
        )[0]

        threshold = peer.get_characteristics_by_uuid(
            THRESHOLD_UUID
        )[0]

        # Test access before pairing.
        print("\n--- Before pairing ---")
        print(f"Encrypted: {connection.is_encrypted}")

        try:
            value = await temperature.read_value()
            print(f"Temperature: {value.decode()} C")
        except ATT_Error as error:
            print(f"Access denied: {error}")

        # Establish an encrypted connection.
        await client.pair(connection)

        print("\n--- After Just Works pairing ---")
        print(f"Encrypted: {connection.is_encrypted}")

        # Read protected information.
        value = await temperature.read_value()
        print(f"Temperature: {value.decode()} C")

        # Read current configuration.
        value = await threshold.read_value()
        print(f"Original threshold: {value.decode()} C")

        # Modify configuration.
        await threshold.write_value(
            new_threshold,
            with_response=True
        )

        value = await threshold.read_value()
        print(f"Modified threshold: {value.decode()} C")

    finally:
        await connection.disconnect()


async def main():

    link, devices = make_devices(
        ["alice", "bob", "eve"]
    )

    alice = devices["alice"]
    bob = devices["bob"]
    eve = devices["eve"]

    sensor = SensorService(bob)

    # Create results directory.
    results = Path("results")
    results.mkdir(exist_ok=True)

    # Configure all three devices.
    for device in (alice, bob, eve):
        await device.power_on()

        device.pairing_config_factory = lambda c: PairingConfig(
            sc=True,
            mitm=False,
            bonding=True,
            delegate=PairingDelegate(io_capability=NO_IO)
        )

    # Test legitimate client.
    with open(results / "baseline_alice.pcap", "wb") as capture:
        alice.host.snooper = PcapSnooper(capture)

        try:
            await test_client(alice, bob, "Alice", b"45.0")
        finally:
            alice.host.snooper = None

    # Test unauthorized client.
    with open(results / "baseline_eve.pcap", "wb") as capture:
        eve.host.snooper = PcapSnooper(capture)

        try:
            await test_client(eve, bob, "Eve", b"90.0")
        finally:
            eve.host.snooper = None

    print("\n--- Final server state ---")
    print(f"Temperature: {sensor.temperature.decode()} C")
    print(f"Threshold: {sensor.threshold.decode()} C")

    print("\nPCAP captures saved to results/")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(main(), timeout=60))
