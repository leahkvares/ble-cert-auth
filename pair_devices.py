"""
Two simulated devices pair with LE Secure Connections Just Works. (Run with --no-pcap to disable saving to pair_devices.pcap)
"""
import asyncio
import argparse

from bumble.pairing import PairingConfig, PairingDelegate
from bumble.snoop import PcapSnooper
from build_devices import make_devices

import time

NO_IO = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT

async def main(save_pcap):
    link, d = make_devices(["alice", "bob"])
    alice, bob = d["alice"], d["bob"]
    if save_pcap:
        alice.host.snooper = PcapSnooper(open("results/pair_devices.pcap", "wb")) # capture Alice's side

    for dev in (alice, bob):
        await dev.power_on() # Power on the Alice and Bob devices
        dev.pairing_config_factory = lambda c: PairingConfig(sc=True, mitm=False, bonding=True, delegate=PairingDelegate(io_capability=NO_IO)) # Configure the pairing settings for both devices

    got = asyncio.get_running_loop().create_future()
    bob.once("connection", got.set_result)
    await bob.start_advertising(auto_restart=False) # Bob advertises
    conn = await alice.connect(bob.random_address) # Alice connects to Bob
    bob_conn = await got

    keys = asyncio.get_running_loop().create_future()
    bob_conn.on("pairing", keys.set_result) # 
    start_time = time.perf_counter()
    await alice.pair(conn) # Alice pairs with Bob
    k = await keys # Get the pairing keys from Bob
    elapsed = (time.perf_counter() - start_time) * 1e3
    print(f"encrypted: {conn.is_encrypted} \nLTK: {k.ltk.value.hex()}\nauthenticated: {k.ltk.authenticated}")
    if save_pcap:
        print("capture saved to pair_devices.pcap")
    return elapsed

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--pcap", action=argparse.BooleanOptionalAction, default=True, help="save the HCI capture to pair_devices.pcap (default: yes)")
    asyncio.run(main(parser.parse_args().pcap))