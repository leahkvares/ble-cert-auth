import asyncio, time
from bumble.testing.test_utils import TwoDevices
from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper


async def run(label, sc, mitm, io):
    d = TwoDevices()
    with open(f"{label}.pcap", "wb") as f:
        d.devices[0].host.snooper = PcapSnooper(f)
        await d.setup_connection()
        for i in (0, 1):
            d.connections[i].on('pairing', lambda keys, i=i: d.on_paired(i, keys))
            d.devices[i].pairing_config_factory = lambda c: PairingConfig(
                sc=sc, mitm=mitm, bonding=True,
                delegate=PairingDelegate(io_capability=io))
        t = time.perf_counter()
        await d.devices[0].pair(d.connections[0])
        keys = await d.paired[0]
        print(f"{label}: encrypted={d.connections[0].is_encrypted} "
              f"LTK={(keys.ltk or keys.ltk_peripheral or keys.ltk_central).value.hex()} "
              f"({(time.perf_counter() - t) * 1e3:.1f} ms)")

async def main():
    no_io = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT
    await run("legacy_justworks", sc=False, mitm=False, io=no_io)
    await run("sc_justworks", sc=True, mitm=False, io=no_io)

asyncio.run(main())
