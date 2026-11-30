# Vybrané vzorky z Splunk attack_data (ke schválení)

Zdroj: https://github.com/splunk/attack_data (Apache-2.0), větev `master`, cesta `datasets/attack_techniques/<cesta>`.
Data jsou v Git LFS, stahují se z `media.githubusercontent.com/media/splunk/attack_data/master/...`.
Stáhne se 25 logů (celkem cca 250 KB) a k nim 25 YAML souborů s metadaty (každý pod 3 KB). Repozitář se celý neklonuje (má přes 9 GB).

Výběr: z každé techniky jeden nejmenší konkrétní dataset s logy Windows (Security, Sysmon, PowerShell), aby se data vešla do slabého Splunku i do kontextu LLM. Pokrytí 11 taktik ATT&CK.

| ID | Technika | Taktika (ground truth) | Log | KB |
|---|---|---|---|---|
| S01 | T1059.001 PowerShell | execution | encoded_powershell/windows-security.log | 1,4 |
| S02 | T1047 WMI | execution | lateral_movement/wmi_remote_process_powershell.log | 1,2 |
| S03 | T1053.005 Scheduled Task | execution, persistence, privilege-escalation | schtask_system/windows-sysmon.log | 2,1 |
| S04 | T1569.002 Service Execution | execution | remcom/4688_remcom_windows-security.log | 10,1 |
| S05 | T1547.001 Registry Run Keys / BootExecute | persistence, privilege-escalation | atomic_red_team/bootexecute-windows-sysmon.log | 21,4 |
| S06 | T1136.001 Local Account | persistence | net_create_user/net_user_security.log | 6,6 |
| S07 | T1543.003 Windows Service | persistence, privilege-escalation | atomic_red_team/remote_service_create_windows-sysmon.log | 4,1 |
| S08 | T1548.002 UAC Bypass | privilege-escalation, defense-evasion | ssa_eventvwr/windows-sysmon-registry.log | 16,2 |
| S09 | T1070.001 Clear Windows Event Logs | defense-evasion | windows_event_log_cleared/windows-security.log | 0,9 |
| S10 | T1562.001 Disable or Modify Tools | defense-evasion | unload_sysmon/windows-sysmon.log | 4,6 |
| S11 | T1218.011 Rundll32 | defense-evasion | atomic_red_team/ordinal_windows-sysmon.log | 21,5 |
| S12 | T1112 Modify Registry (WDigest) | defense-evasion | atomic_red_team/wdigest_windows-sysmon.log | 1,1 |
| S13 | T1003.001 LSASS Memory | credential-access | atomic_red_team/createdump_windows-sysmon.log | 10,4 |
| S14 | T1110.001 Password Guessing (RDP) | credential-access | rdp_brute_sysmon/sysmon.log | 31,7 |
| S15 | T1558.003 Kerberoasting | credential-access | atomic_red_team/windows-security.log | 1,2 |
| S16 | T1003.003 NTDS | credential-access | atomic_red_team/4688_windows-security.log | 10,9 |
| S17 | T1087.002 Domain Account Discovery | discovery | AD_discovery/adsisearcher-powershell.log | 1,0 |
| S18 | T1018 Remote System Discovery | discovery | unconstrained2/windows-powershell.log | 11,8 |
| S19 | T1021.002 SMB/Admin Shares | lateral-movement | impacket_smbexec/windows_security_xml.log | 2,9 |
| S20 | T1550.002 Pass the Hash | defense-evasion, lateral-movement | atomic_red_team/windows-powershell.log | 18,8 |
| S21 | T1560.001 Archive via Utility | collection | archive_tools/windows-security.log | 32,6 |
| S22 | T1071.004 DNS | command-and-control | long_dns_query/dns-sysmon.log | 14,0 |
| S23 | T1105 Ingress Tool Transfer | command-and-control | atomic_red_team/T1105_explorer-windows-security.log | 11,1 |
| S24 | T1048.003 Exfiltration over Unencrypted Protocol | exfiltration | nslookup_exfil/windows-security.log | 9,9 |
| S25 | T1490 Inhibit System Recovery | impact | shadowcopy_del/wmicshadowcopydelete_sysmon.log | 2,0 |

Poznámky:
- Taktiky jsou podle mé znalosti ATT&CK Enterprise. **Před vyhodnocením je ověřím** proti oficiálním datům MITRE (u T1112 si nejsem jistý, jestli v aktuální verzi nemá i taktiku persistence).
- Některé logy mohou obsahovat i nesouvisející „šum“. Ve fázi se Splunkem alert vytvoří SPL detekce, předtím se pro test použije přímo obsah logu (zkrácený).
