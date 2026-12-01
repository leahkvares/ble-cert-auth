
"""Compare certificate-gated GATT access on one simulated sensor."""

import asyncio
from pathlib import Path

from bumble.att import ATT_Error, ATT_INSUFFICIENT_AUTHORIZATION_ERROR
from bumble.device import Peer
from bumble.l2cap import LeCreditBasedChannelSpec
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper

from build_devices import make_devices
from cert_test import (
    CertificateAuthority,
    Device as CertIdentity,
    CertAuthSession,
    PSM,
    TIMEOUT_SECONDS
)
from gatt_service import (
    SensorService,
    TEMPERATURE_UUID,
    THRESHOLD_UUID
)


ALICE = "Alice's phone"
BOB = "Bob's watch"

NO_IO = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT


async def outcome(session):
    try:
        identity = await asyncio.wait_for(
            session.result,
            TIMEOUT_SECONDS
        )
        return identity

    except Exception as exc:
        print(
            f"Certificate authentication failed: "
            f"{type(exc).__name__}: {exc}"
        )
        return None


async def expect_denied(operation, label):
    try:
        await operation()

    except ATT_Error as exc:
        if exc.error_code != ATT_INSUFFICIENT_AUTHORIZATION_ERROR:
            raise AssertionError(
                f"{label}: unexpected ATT error: {exc}"
            ) from exc

        print(f"[PASS] {label}: INSUFFICIENT_AUTHORIZATION")

    else:
        raise AssertionError(
            f"{label}: unauthorized access succeeded"
        )


async def main():

    # Generate cryptographic identities.
    ca = CertificateAuthority()

    alice_identity = CertIdentity(ALICE, ca)
    bob_identity = CertIdentity(BOB, ca)
    eve_identity = CertIdentity("Eve's device", ca)

    # Create simulated BLE devices.
    link, devices = make_devices(
        ["alice", "bob", "eve"]
    )

    bob = devices["bob"]

    # Store authorized server-side connections.
    authorized = {}

    def authorize(connection):
        return authorized.get(id(connection)) is connection

    # Register certificate-protected GATT service.
    sensor = SensorService(
        bob,
        authorize=authorize
    )

    # Configure Secure Connections Just Works.
    for device in devices.values():
        await device.power_on()

        device.pairing_config_factory = lambda c: PairingConfig(
            sc=True,
            mitm=False,
            bonding=True,
            delegate=PairingDelegate(io_capability=NO_IO)
        )

    # Configure the certificate authentication channel.
    spec = LeCreditBasedChannelSpec(psm=PSM)

    pending = None

    def on_channel(channel):
        # This experiment handles one client at a time.
        if pending is None or pending.done():
            return

        pending.set_result(
            CertAuthSession(
                bob_identity,
                ALICE,
                channel
            )
        )

    bob.create_l2cap_server(
        spec=spec,
        handler=on_channel
    )

    # Create directory for PCAP captures.
    results = Path("results")
    results.mkdir(exist_ok=True)

    async def trial(
        name,
        identity,
        expected_allowed,
        new_threshold
    ):
        nonlocal pending

        client = devices[name]

        print(f"\n=== {name.upper()} ===")

        with (
            results / f"cert_gatt_{name}.pcap"
        ).open("wb") as capture:

            client.host.snooper = PcapSnooper(capture)

            connection = None
            server_connection = None

            try:
                # Establish BLE connection.
                got = asyncio.get_running_loop().create_future()

                bob.once("connection", got.set_result)

                await bob.start_advertising(
                    auto_restart=False
                )

                connection = await client.connect(
                    bob.random_address
                )

                server_connection = await asyncio.wait_for(
                    got,
                    TIMEOUT_SECONDS
                )

                # Perform Just Works pairing.
                await client.pair(connection)

                assert connection.is_encrypted, (
                    "Link is not encrypted"
                )

                print("Just Works: encrypted=True")

                # Discover Bob's GATT resources.
                peer = Peer(connection)

                await peer.discover_services()
                await peer.discover_characteristics()

                temperature = peer.get_characteristics_by_uuid(
                    TEMPERATURE_UUID
                )[0]

                threshold = peer.get_characteristics_by_uuid(
                    THRESHOLD_UUID
                )[0]

                # Verify access is denied before certificate auth.
                await expect_denied(
                    temperature.read_value,
                    "Read before certificate authentication"
                )

                await expect_denied(
                    lambda: threshold.write_value(
                        new_threshold,
                        with_response=True
                    ),
                    "Write before certificate authentication"
                )

                # Establish certificate authentication channel.
                pending = asyncio.get_running_loop().create_future()

                channel = await client.create_l2cap_channel(
                    connection,
                    spec
                )

                initiator = CertAuthSession(
                    identity,
                    BOB,
                    channel
                )

                responder = await asyncio.wait_for(
                    pending,
                    TIMEOUT_SECONDS
                )

                # Start certificate authentication.
                initiator.start()

                client_peer, server_peer = await asyncio.gather(
                    outcome(initiator),
                    outcome(responder)
                )

                print(f"Client verified: {client_peer!r}")
                print(f"Bob verified: {server_peer!r}")

                # Bob grants access based on his own
                # certificate verification result.
                if server_peer == ALICE:
                    authorized[id(server_connection)] = (
                        server_connection
                    )

                assert authorize(server_connection) == expected_allowed

                before = sensor.threshold

                if expected_allowed:

                    # Verify mutual authentication.
                    assert client_peer == BOB, (
                        "Mutual authentication failed"
                    )

                    # Read protected temperature.
                    assert await temperature.read_value() == b"24.5"

                    # Modify protected threshold.
                    await threshold.write_value(
                        new_threshold,
                        with_response=True
                    )

                    # Verify the modification.
                    assert await threshold.read_value() == new_threshold
                    assert sensor.threshold == new_threshold

                    print(
                        f"[PASS] Authenticated read/write; "
                        f"threshold={sensor.threshold.decode()} C"
                    )

                else:

                    # Verify unauthorized access is rejected.
                    await expect_denied(
                        temperature.read_value,
                        "Unauthorized temperature read"
                    )

                    await expect_denied(
                        threshold.read_value,
                        "Unauthorized threshold read"
                    )

                    await expect_denied(
                        lambda: threshold.write_value(
                            new_threshold,
                            with_response=True
                        ),
                        "Unauthorized threshold write"
                    )

                    # Verify Eve did not modify server state.
                    assert sensor.threshold == before, (
                        "Rejected write changed server state"
                    )

                    print(
                        f"[PASS] Server threshold unchanged: "
                        f"{sensor.threshold.decode()} C"
                    )

            finally:

                pending = None

                # Remove authorization when the session ends.
                if server_connection is not None:
                    authorized.pop(
                        id(server_connection),
                        None
                    )

                try:
                    if connection is not None:
                        await connection.disconnect()

                finally:
                    client.host.snooper = None

    # Test legitimate device.
    await trial(
        "alice",
        alice_identity,
        True,
        b"45.0"
    )

    # Test unauthorized device.
    await trial(
        "eve",
        eve_identity,
        False,
        b"90.0"
    )

    # Verify final server state.
    assert sensor.threshold == b"45.0"
    assert not authorized

    print("\nAll certificate/GATT checks passed.")
    print(f"Final threshold: {sensor.threshold.decode()} C")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(main(), timeout=60))
