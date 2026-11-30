"""
Create simulated BLE devices with a local link. Creates one Bumble Device per name, each with its own simulated Controller, all attached to a shared LocalLink.
Returns the link and a dictionary that maps each name to its Device.
"""
from bumble.controller import Controller
from bumble.device import Device
from bumble.hci import Address
from bumble.host import Host
from bumble.link import LocalLink
from bumble.transport.common import AsyncPipeSink

def make_devices(names, link=None):
    link = link or LocalLink()
    devices = {}
    for i, name in enumerate(names):
        addr = ":".join([f"F{i}"] * 6)
        controller = Controller(f"ctrl-{name}", link=link, public_address=addr)
        host = Host(controller, AsyncPipeSink(controller))
        dev = Device(name=name, address=Address(addr), host=host)
        devices[name] = dev
    return link, devices
