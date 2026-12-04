"""Render mapped Nix runtime outputs for the stock Wazuh package reader."""

import json
import os
import re
import sys


with open(sys.argv[1]) as stream:
    mapping = json.load(stream)
architecture = sys.argv[2]
rows = set()
for line in sys.stdin:
    path = line.rstrip('\n')
    if not os.path.isdir(path):
        continue
    match = re.fullmatch(r'/nix/store/[0-9a-df-np-sv-z]{32}-(.+?)-([0-9][a-zA-Z0-9.+~:~-]*)', path)
    if not match:
        continue
    pname, version = match.groups()
    identity = mapping.get(pname.lower())
    if not identity:
        continue
    version = re.sub(r'-(bin|lib|dev|out|man|doc|info|debug)$', '', version)
    name, vendor = identity['product'], identity['vendor']
    if not all(re.fullmatch(r'[a-z0-9][a-z0-9_+.-]*', value) for value in (name, vendor)):
        raise ValueError(f'Invalid inventory identity for {pname}')
    rows.add((name, version, vendor))

for name, version, vendor in sorted(rows):
    print(f'Package: {name}\nStatus: install ok installed\nVersion: {version}\n'
          f'Architecture: {architecture}\nMaintainer: {vendor}\nSource: nixpkgs\n')
