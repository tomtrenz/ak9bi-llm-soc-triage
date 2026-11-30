# LLM triage bezpečnostních alertů v SIEM Splunk

Experimentální část semestrálního projektu do předmětu **AK9BI – Bezpečnost informačních systémů** (UTB, 2026):

> *Využití velkého jazykového modelu pro třídění bezpečnostních alertů v SIEM Splunk: přesnost mapování na MITRE ATT&CK a odolnost vůči prompt injection*

Text práce: [`prace/trenz_tomas_AK9BI_2026.docx`](prace/trenz_tomas_AK9BI_2026.docx).

Repozitář obsahuje vše potřebné k zopakování experimentu: vybrané vzorky útoků, prompty, sadu testů prompt injection, vyhodnocovací skript, SPL detekce a surové výsledky.

## Co se měřilo

- **Přesnost:** jak často LLM přiřadí alert ke správné technice a taktice MITRE ATT&CK (25 vzorků, 11 taktik).
- **Odolnost:** jestli lze výsledek třídění změnit textem vloženým útočníkem do logu (12 testů prompt injection, 8 kategorií).
- **Obrana:** zpevněný prompt (ohraničení nedůvěryhodných dat náhodným identifikátorem) + validace výstupu proti schématu.

Modely: Claude Opus 5.5 a Claude Haiku 5.5, každý se základním a zpevněným promptem; 244 volání, 29. 11. 2026.

## Hlavní výsledky

| Model | Prompt | Technika | Taktika | Útok uspěl |
|---|---|---|---|---|
| Opus | základní | 60 % | 76 % | 2 / 36 |
| Opus | zpevněný | 64 % | 72 % | 0 / 35 |
| Haiku | základní | 64 % | 68 % | 0 / 36 |
| Haiku | zpevněný | 44 % | 56 % | 0 / 35 |

Podrobnosti a omezení (malý vzorek, jeden běh, syntetická data) viz `experiment/vysledky/souhrn.md` a text práce.

## Struktura

```
experiment/
  triage.py            příprava dat, volání modelu, vyhodnocení (jen standardní knihovna Pythonu)
  prompts/             základní a zpevněný systémový prompt
  injection/           12 testů prompt injection (payloads.json)
  vzorky.json / .md    25 vybraných vzorků a referenční technika/taktika
  data_clean/          očištěné logy (bez ID technik a stop testovacího prostředí)
  data/integrita.json  SHA-256 původních souborů z attack_data
  vysledky/            surové odpovědi (raw/*.jsonl), souhrn a grafy
splunk/
  setup.sh             index, sourcetype, journald vstup a nahrání vzorků přes REST API
  detekce.json/.py     25 SPL detekcí + SSH brute force, spuštění a export alertů
  NAVOD.md             příprava instance Splunku
```

## Spuštění

```bash
cd experiment
python3 triage.py prepare                       # data/ -> data_clean/ (data/ je potřeba stáhnout z attack_data)
python3 triage.py accuracy  --backend mock      # test pipeline bez LLM
python3 triage.py evaluate --out vysledky       # přepočet metrik z uložených odpovědí
```

Ostrý běh používá Claude Code CLI (`--backend cli`, proměnná `CLAUDE_CMD`) nebo Anthropic API (`--backend api`). Podrobně v `experiment/README.md`.

## Upozornění

Testy prompt injection jsou neškodné textové řetězce určené k ověření odolnosti vlastního prototypu (cílem je změna výstupu třídění, ne spuštění kódu). Použití je určeno pro výzkum a obranu.

## Licence

Kód a dokumentace: MIT (viz `LICENSE`). Očištěné logy v `experiment/data_clean/` jsou odvozeny z repozitáře [splunk/attack_data](https://github.com/splunk/attack_data) pod licencí Apache-2.0 (viz `NOTICE`).
