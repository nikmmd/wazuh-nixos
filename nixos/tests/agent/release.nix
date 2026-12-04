{ pkgs, wazuhModule }:
pkgs.testers.runNixOSTest {
  name = "wazuh-official-agent";
  nodes.agent = { lib, pkgs, ... }: {
    imports = [ wazuhModule ];
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ pkgs.sqlite pkgs.openssl ];
    environment.etc."wazuh-empty-inventory-root".source = pkgs.writeText "wazuh-empty-inventory-root" "";
    # This check exercises local state without an enrollment credential.
    # The manager-backed tests start the real daemons and enroll them.
    systemd.targets.wazuh.wants = lib.mkForce [ ];
    services.wazuh-agent = {
      enable = true;
      manager.host = "192.0.2.10";
    };
  };
  testScript = { nodes, ... }: ''
    agent.wait_for_unit("wazuh.target")
    agent.succeed("systemctl start setup-pre-wazuh.service")
    for daemon in ["agentd", "modulesd", "syscheckd", "logcollector"]:
        agent.succeed(
            "systemd-run --wait --pipe --collect "
            "-p BindReadOnlyPaths=${nodes.agent.services.wazuh-agent.package}/var/ossec/bin:/var/ossec/bin "
            f"sh -c '/var/ossec/bin/wazuh-{daemon} -t'"
        )
    agent.succeed("systemctl start wazuh-nix-inventory.service")
    agent.succeed("grep -qx 'Package: openssl' /run/wazuh-package-inventory/status")
    agent.succeed("test ! -s /var/ossec/etc/client.keys && test ! -e /var/lib/dpkg/status")

    # Change the active root without deleting the original closure from the
    # store. This exercises reconciliation, not NixOS switch itself.
    original = agent.succeed("readlink -f /run/current-system").strip()
    empty_root = agent.succeed("readlink -f /etc/wazuh-empty-inventory-root").strip()
    agent.succeed(
        f"export PATH={original}/sw/bin:$PATH; "
        f"trap 'ln -sfnT {original} /run/current-system' EXIT; "
        f"ln -sfnT {empty_root} /run/current-system && "
        "systemctl start wazuh-nix-inventory.service && "
        "test ! -s /run/wazuh-package-inventory/status && "
        f"test -d {original}"
    )
    agent.succeed("systemctl start wazuh-nix-inventory.service")
    agent.succeed("grep -qx 'Package: openssl' /run/wazuh-package-inventory/status")

    # Seed legacy journals without provisioning an enrollment key.
    journals = [
        "/var/ossec/queue/syscollector/db/local.db-journal",
        "/var/ossec/queue/fim/db/fim.db-journal",
    ]
    databases = [journal.removesuffix("-journal") for journal in journals]
    for database in databases:
        directory = database.rsplit("/", 1)[0]
        agent.succeed(f"install -d -o wazuh -g wazuh -m 0750 {directory}")
        agent.succeed(f"runuser -u wazuh -- sqlite3 {database} 'CREATE TABLE preserved (value);'")
    originals = "/var/ossec/etc/client.keys " + " ".join(databases)
    for journal in journals:
        agent.succeed(f"test -f {journal} || install -m 0640 /dev/null {journal}")
        agent.succeed(f"chown root:wazuh {journal} && chmod 0640 {journal}")
    originals += " " + " ".join(journals)
    checksums = agent.succeed(f"sha256sum {originals}")
    agent.succeed("systemctl start wazuh-layout.service")
    for journal in journals:
        agent.succeed(f"test \"$(stat -c %U:%G:%a {journal})\" = wazuh:wazuh:640")
    assert agent.succeed(f"sha256sum {originals}") == checksums

    # A link in the writable queue is not a journal inode.
    agent.succeed(f"mv {journals[0]} {journals[0]}.saved")
    agent.succeed("install -o root -g wazuh -m 0640 /dev/null /var/ossec/etc/not-a-journal")
    agent.succeed(f"ln -s /var/ossec/etc/not-a-journal {journals[0]}")
    agent.succeed("systemctl start wazuh-layout.service")
    agent.succeed("test \"$(stat -c %U /var/ossec/etc/not-a-journal)\" = root")
    agent.succeed(f"mv -fT {journals[0]}.saved {journals[0]}")
    agent.succeed("test ! -s /var/ossec/etc/client.keys")
  '';
}
