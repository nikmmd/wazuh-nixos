{ pkgs, wazuhModule }:
pkgs.testers.runNixOSTest {
  name = "wazuh-official-agent";
  nodes.agent = { pkgs, ... }: {
    imports = [ wazuhModule ];
    virtualisation.memorySize = 1024;
    environment.systemPackages = [ pkgs.sqlite pkgs.openssl ];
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
          <wodle name="syscollector"><scan_on_start>yes</scan_on_start><packages>yes</packages></wodle>
        </ossec_config>
      '';
    };
  };
  testScript = ''
    agent.wait_for_unit("wazuh-modulesd.service")
    agent.wait_for_unit("wazuh-logcollector.service")
    agent.wait_for_unit("wazuh-syscheckd.service")
    agent.wait_for_unit("wazuh-agentd.service")
    agent.wait_until_succeeds(
        "sqlite3 /var/ossec/queue/syscollector/db/local.db "
        "\"select count(*) from dbsync_packages where name='openssl' and vendor='openssl' and source='nixpkgs'\" | grep -E '^[1-9][0-9]*$'",
        timeout=45,
    )
    agent.succeed("test ! -f /var/lib/dpkg/status")
  '';
}
