{
  lib,
  stdenvNoCC,
  dpkg,
  autoPatchelfHook,
  elfutils,
  systemd,
  zlib,
  src,
}:
stdenvNoCC.mkDerivation (finalAttrs: {
  pname = "wazuh-agent-release";
  version = "4.14.10";
  inherit src;

  nativeBuildInputs = [ dpkg autoPatchelfHook ];
  buildInputs = [ elfutils zlib ];
  # Journald support loads libsystemd.so.0 via dlopen.
  runtimeDependencies = [ (lib.getLib systemd) ];

  dontUnpack = true;
  dontBuild = true;
  dontStrip = true;
  passthru.officialRelease = true;

  installPhase = ''
    runHook preInstall
    test "$(dpkg-deb --field "$src" Package)" = wazuh-agent
    test "$(dpkg-deb --field "$src" Version)" = ${finalAttrs.version}-1
    case ${stdenvNoCC.hostPlatform.system} in
      x86_64-linux) expectedArch=amd64 ;;
      aarch64-linux) expectedArch=arm64 ;;
    esac
    test "$(dpkg-deb --field "$src" Architecture)" = "$expectedArch"
    dpkg-deb --extract "$src" unpacked
    mkdir -p "$out/var"
    cp -a unpacked/var/ossec "$out/var/"
    install -Dm444 "$out/var/ossec/etc/ossec.conf" "$out/share/wazuh-agent/ossec-agent.conf"
    test -x "$out/var/ossec/bin/wazuh-agentd"
    test -x "$out/var/ossec/bin/wazuh-modulesd"
    test -f "$out/var/ossec/lib/libwazuhext.so"
    runHook postInstall
  '';

  meta = {
    description = "Official Wazuh agent binary distribution";
    homepage = "https://wazuh.com/";
    license = lib.licenses.gpl2Only;
    platforms = [ "x86_64-linux" "aarch64-linux" ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
})
