{ pkgs, wazuhModule }:
pkgs.testers.runNixOSTest {
  name = "wazuh-official-agent";
  nodes.agent = { pkgs, ... }: {
    imports = [ wazuhModule ];
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ pkgs.sqlite pkgs.openssl ];
    environment.etc."wazuh-alternate-closure".source = pkgs.writeText "wazuh-alternate-closure" "";
    systemd.tmpfiles.rules = [
      "d /var/ossec/etc 1770 root wazuh -"
      "f /var/ossec/etc/client.keys 0640 wazuh wazuh - 001 agent any ${builtins.hashString "sha256" "isolated VM key"}"
    ];
    services.wazuh-agent = {
      enable = true;
      manager.host = "192.0.2.10";
      config = ''
        <ossec_config>
          <client><server><address>192.0.2.10</address></server><enrollment><enabled>no</enabled></enrollment></client>
          <active-response><disabled>yes</disabled></active-response>
          <agent-upgrade><enabled>no</enabled></agent-upgrade>
          <rootcheck><disabled>yes</disabled></rootcheck>
          <syscheck><disabled>no</disabled><directories>/etc</directories></syscheck>
          <localfile><location>journald</location><log_format>journald</log_format></localfile>
          <wodle name="syscollector"><interval>2s</interval><scan_on_start>yes</scan_on_start><packages>yes</packages></wodle>
        </ossec_config>
      '';
    };
  };
  testScript = ''
    import shlex

    agent.wait_for_unit("wazuh-modulesd.service")
    agent.wait_for_unit("wazuh-logcollector.service")
    agent.wait_for_unit("wazuh-syscheckd.service")
    agent.wait_for_unit("wazuh-agentd.service")
    def openssl_rows():
        return (
            "sqlite3 -readonly /var/ossec/queue/syscollector/db/local.db "
            "\"select count(*) from dbsync_packages where name='openssl' and vendor='openssl' and source='nixpkgs'\""
        )

    agent.wait_until_succeeds(openssl_rows() + " | grep -E '^[1-9][0-9]*$'", timeout=45)
    agent.succeed("test ! -f /var/lib/dpkg/status")

    # Change the active root without deleting the original closure from the
    # store. This exercises reconciliation, not NixOS switch itself.
    original = agent.succeed("readlink -f /run/current-system").strip()
    alternate = agent.succeed("readlink -f /etc/wazuh-alternate-closure").strip()
    agent.succeed(
        f"export PATH={original}/sw/bin:$PATH; "
        f"trap 'ln -sfnT {original} /run/current-system' EXIT; "
        f"ln -sfnT {alternate} /run/current-system && "
        "systemctl start wazuh-nix-inventory.service && "
        "test ! -s /run/wazuh-package-inventory/status && "
        "systemctl restart wazuh-modulesd.service && "
        f"test -d {original} && "
        f"timeout 30 bash -c {shlex.quote('until ' + openssl_rows() + ' | grep -qx 0; do sleep 1; done')}"
    )
    agent.succeed("systemctl start wazuh-nix-inventory.service")
    agent.succeed("systemctl restart wazuh-modulesd.service")
    agent.wait_until_succeeds(openssl_rows() + " | grep -E '^[1-9][0-9]*$'", timeout=30)

    # Simulate a legacy handoff after verifying the clean-start path above.
    agent.wait_until_succeeds("test -s /var/ossec/queue/fim/db/fim.db")
    agent.succeed("systemctl stop wazuh.target")
    journals = [
        "/var/ossec/queue/syscollector/db/local.db-journal",
        "/var/ossec/queue/fim/db/fim.db-journal",
    ]
    originals = (
        "/var/ossec/etc/client.keys "
        "/var/ossec/queue/syscollector/db/local.db /var/ossec/queue/fim/db/fim.db"
    )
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
    agent.succeed("systemctl start wazuh.target")
    agent.wait_until_succeeds(openssl_rows() + " | grep -E '^[1-9][0-9]*$'", timeout=30)
  '';
}
