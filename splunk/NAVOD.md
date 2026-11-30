# Příprava Splunku: co uděláš ty (cca 10 minut)

Server: `ssh splunk-ak9bi`, web: http://<splunk-host>:8000

Hesla a tokeny zadáváš jen ty. Claude je nikdy nevidí ani nevypisuje.

## 1. Add-ony (Splunkbase, potřebuje tvoje přihlášení)

Na https://splunkbase.splunk.com stáhni:
- **Splunk Add-on for Microsoft Windows** (`Splunk_TA_windows`)
- **Splunk Add-on for Sysmon** (`Splunk_TA_microsoft_sysmon`)

Instalace: Splunk Web → *Apps → Manage Apps → Install app from file* → nahraj oba `.tgz`.
Výzvu k restartu můžeš odložit, restart přijde v kroku 2.

## 2. Přístup Splunku k systémovému journalu (SSH logy) + restart

Na serveru je SSH logováno jen do journald (`/var/log/auth.log` zůstává prázdný, protože jde o LXC).
Uživatel `splunk` proto musí smět číst journal:

```bash
ssh -t splunk-ak9bi 'sudo usermod -aG systemd-journal splunk && sudo systemctl restart splunk'
```

Když `ak9bi` nemá sudo, spusť totéž jako root, např. z Proxmoxu:
`pct exec <VMID> -- bash -c 'usermod -aG systemd-journal splunk && systemctl restart splunk'`

## 3. Uživatel pro Clauda

Splunk Web → *Settings → Users → New User*
- Username: `claude_ak9bi`
- Password: tvoje (password manager), nikam ho nepiš
- Role: `admin` (kvůli vytvoření indexu a vstupů; po obhajobě uživatele smažeš)

## 4. Token

*Settings → Tokens*. Když je nahoře „Token authentication is disabled“, klikni na **Enable**.
*New Token*:
- User: `claude_ak9bi`
- Audience: `AK9BI Claude`
- Expiration: `+7d`

Token zkopíruj.

## 5. Uložení tokenu na server

```bash
ssh -t splunk-ak9bi 'read -rsp "Token: " T && printf "%s" "$T" > ~/.splunk_token && chmod 600 ~/.splunk_token && unset T && echo && echo ulozeno'
```

Vlož token a stiskni Enter. Na obrazovce se nezobrazí.

Pak dej Claudovi vědět. Spustí `splunk/setup.sh`, který vytvoří index, vstup, nahraje vzorky a detekce.

## Úklid po obhajobě

- Settings → Tokens: smazat token
- Settings → Users: smazat `claude_ak9bi`
- Settings → Indexes: smazat `ak9bi_lab`
- Settings → Data inputs → Journald: smazat `ak9bi_ssh`
- Settings → Searches, reports, and alerts: smazat `AK9BI - *`
- `ssh splunk-ak9bi 'rm -rf ~/.splunk_token ~/ak9bi'`
