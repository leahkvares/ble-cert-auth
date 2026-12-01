
"""Compare certificate-gated GATT access on one simulated sensor.

Trials:
    alice              legitimate device, bound mode: read/write allowed
    eve                unauthorized device: read/write denied
    trudy relay bound  Trudy relays the certificate exchange: denied (binding catches it)
    trudy relay unbound  same relay without binding: Trudy gets read/write access
"""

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


async def pair_and_get_ltk(client, connection, server_connection):
    """Just Works pairing. Returns the client's LTK once both sides have finished."""
    loop = asyncio.get_running_loop()
    client_keys = loop.create_future()
    server_keys = loop.create_future()

    connection.on(
        "pairing",
        lambda keys: client_keys.done() or client_keys.set_result(keys)
    )
    server_connection.on(
        "pairing",
        lambda keys: server_keys.done() or server_keys.set_result(keys)
    )

    await client.pair(connection)
    keys, _ = await asyncio.wait_for(
        asyncio.gather(client_keys, server_keys),
        TIMEOUT_SECONDS
    )
    return keys.ltk.value


async def main():

    # Generate cryptographic identities.
    ca = CertificateAuthority()

    alice_identity = CertIdentity(ALICE, ca)
    bob_identity = CertIdentity(BOB, ca)
    eve_identity = CertIdentity("Eve's device", ca)

    # Create simulated BLE devices.
    link, devices = make_devices(
        ["alice", "bob", "eve", "trudy"]
    )

    bob = devices["bob"]
    trudy = devices["trudy"]

    # Store authorized server-side connections.
    authorized = {}

    def authorize(connection):
        return authorized.get(id(connection)) is connection

    # Register certificate-protected GATT service.
    sensor = SensorService(
        bob,
        authorize=authorize
    )

    # Bob remembers each link's LTK (bound mode signs over it).
    bob_ltks = {}

    def on_bob_connection(connection):
        connection.on(
            "pairing",
            lambda keys: bob_ltks.__setitem__(connection.handle, keys.ltk.value)
        )

    bob.on("connection", on_bob_connection)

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
    server_mode = "bound"

    def on_channel(channel):
        # This experiment handles one client at a time.
        if pending is None or pending.done():
            return

        pending.set_result(
            CertAuthSession(
                bob_identity,
                ALICE,
                channel,
                mode=server_mode,
                ltk=bob_ltks.get(channel.connection.handle)
            )
        )

    bob.create_l2cap_server(
        spec=spec,
        handler=on_channel
    )

    # Trudy accepts Alice's certificate channel so she can relay it.
    trudy_pending = None

    def on_trudy_channel(channel):
        if trudy_pending is not None and not trudy_pending.done():
            trudy_pending.set_result(channel)

    trudy.create_l2cap_server(
        spec=spec,
        handler=on_trudy_channel
    )

    # Create directory for PCAP captures.
    results = Path("results")
    results.mkdir(exist_ok=True)

    async def trial(
        name,
        identity,
        expected_allowed,
        new_threshold,
        mode="bound"
    ):
        nonlocal pending, server_mode

        client = devices[name]

        print(f"\n=== {name.upper()} ({mode}) ===")

        with (
            results / f"cert_gatt_{name}.pcap"
        ).open("wb") as capture:

            client.host.snooper = PcapSnooper(capture)

            connection = None
            server_connection = None

            try:
                server_mode = mode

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
                client_ltk = await pair_and_get_ltk(
                    client,
                    connection,
                    server_connection
                )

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
                    channel,
                    mode=mode,
                    ltk=client_ltk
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
                server_mode = "bound"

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

    async def relay_trial(
        mode,
        expected_allowed,
        new_threshold
    ):
        """Trudy pairs with Bob and with Alice, then relays the certificate exchange."""
        nonlocal pending, server_mode, trudy_pending

        alice = devices["alice"]

        print(f"\n=== TRUDY RELAY ({mode}) ===")

        with (
            results / f"cert_gatt_relay_{mode}.pcap"
        ).open("wb") as capture:

            alice.host.snooper = PcapSnooper(capture)

            trudy_connection = None
            bob_side = None
            alice_connection = None

            try:
                server_mode = mode

                # Trudy connects to Bob and pairs (link 2).
                got = asyncio.get_running_loop().create_future()

                bob.once("connection", got.set_result)

                await bob.start_advertising(
                    auto_restart=False
                )

                trudy_connection = await trudy.connect(
                    bob.random_address
                )

                bob_side = await asyncio.wait_for(
                    got,
                    TIMEOUT_SECONDS
                )

                await pair_and_get_ltk(
                    trudy,
                    trudy_connection,
                    bob_side
                )

                # Trudy opens the certificate channel to Bob.
                pending = asyncio.get_running_loop().create_future()

                to_bob = await trudy.create_l2cap_channel(
                    trudy_connection,
                    spec
                )

                bob_session = await asyncio.wait_for(
                    pending,
                    TIMEOUT_SECONDS
                )

                # Alice connects to Trudy, believing she is Bob (link 1).
                got_alice = asyncio.get_running_loop().create_future()

                trudy.once("connection", got_alice.set_result)

                await trudy.start_advertising(
                    auto_restart=False
                )

                alice_connection = await alice.connect(
                    trudy.random_address
                )

                trudy_side = await asyncio.wait_for(
                    got_alice,
                    TIMEOUT_SECONDS
                )

                alice_ltk = await pair_and_get_ltk(
                    alice,
                    alice_connection,
                    trudy_side
                )

                trudy_pending = asyncio.get_running_loop().create_future()

                alice_channel = await alice.create_l2cap_channel(
                    alice_connection,
                    spec
                )

                to_alice = await asyncio.wait_for(
                    trudy_pending,
                    TIMEOUT_SECONDS
                )

                # Trudy forwards every certificate message unchanged.
                to_alice.sink = lambda sdu: to_bob.write(bytes(sdu))
                to_bob.sink = lambda sdu: to_alice.write(bytes(sdu))

                alice_session = CertAuthSession(
                    alice_identity,
                    BOB,
                    alice_channel,
                    mode=mode,
                    ltk=alice_ltk
                )

                alice_session.start()

                alice_peer, bob_peer = await asyncio.gather(
                    outcome(alice_session),
                    outcome(bob_session)
                )

                print(f"Alice verified: {alice_peer!r} (she is connected to Trudy)")
                print(f"Bob verified: {bob_peer!r} (he is connected to Trudy)")

                # Bob grants access to the link he verified, which is Trudy's.
                if bob_peer == ALICE:
                    authorized[id(bob_side)] = bob_side

                assert authorize(bob_side) == expected_allowed

                # Trudy uses her own link to reach Bob's sensor.
                peer = Peer(trudy_connection)

                await peer.discover_services()
                await peer.discover_characteristics()

                temperature = peer.get_characteristics_by_uuid(
                    TEMPERATURE_UUID
                )[0]

                threshold = peer.get_characteristics_by_uuid(
                    THRESHOLD_UUID
                )[0]

                before = sensor.threshold

                if expected_allowed:

                    await threshold.write_value(
                        new_threshold,
                        with_response=True
                    )

                    assert sensor.threshold == new_threshold

                    print(
                        f"[PASS] Relay succeeded without binding: Trudy wrote "
                        f"threshold={sensor.threshold.decode()} C"
                    )

                else:

                    await expect_denied(
                        temperature.read_value,
                        "Trudy's temperature read"
                    )

                    await expect_denied(
                        lambda: threshold.write_value(
                            new_threshold,
                            with_response=True
                        ),
                        "Trudy's threshold write"
                    )

                    assert sensor.threshold == before, (
                        "Rejected write changed server state"
                    )

                    print(
                        f"[PASS] Relay blocked by binding; threshold unchanged: "
                        f"{sensor.threshold.decode()} C"
                    )

            finally:

                pending = None
                trudy_pending = None
                server_mode = "bound"

                if bob_side is not None:
                    authorized.pop(
                        id(bob_side),
                        None
                    )

                try:
                    for connection in (alice_connection, trudy_connection):
                        if connection is not None:
                            await connection.disconnect()

                finally:
                    alice.host.snooper = None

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

    # Test relay MITM with binding: blocked.
    await relay_trial(
        "bound",
        False,
        b"99.0"
    )

    # Test relay MITM without binding: Trudy gets in.
    await relay_trial(
        "unbound",
        True,
        b"99.0"
    )

    # Verify final server state: Trudy's write from the unbound relay.
    assert sensor.threshold == b"99.0"
    assert not authorized

    print("\nAll certificate/GATT checks passed.")
    print(f"Final threshold: {sensor.threshold.decode()} C (written by Trudy in the unbound relay)")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(main(), timeout=60))
