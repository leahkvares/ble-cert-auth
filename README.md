# ble-cert-auth
CSEC 472 Final Project by [Leah Kvares](https://github.com/leahkvares), [Oleksandr Maniukhin](https://github.com/sandrinus), [Nick Prokhorenko](https://github.com/moos3-ink), & [Caroline Richards](https://github.com/nixandruin).

Certificate-based mutual authentication for Bluetooth Low Energy (BLE), tested on simulated devices with [Bumble](https://google.github.io/bumble).

## Setup

Requires Python 3.11 or newer (Bumble 0.0.236 needs 3.11+). Wireshark optional, but recommended for viewing captures.

```bash
git clone https://github.com/leahkvares/ble-cert-auth.git && cd ble-cert-auth
```

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

```bash
pip install -r requirements.txt
```
