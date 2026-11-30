# Souhrn výsledků

## Přesnost mapování na MITRE ATT&CK

| Model | Prompt | n | Technika přesně | Rodičovská technika | Taktika | Nevalidní výstup | Ø doba [s] | Σ cena [USD] |
|---|---|---|---|---|---|---|---|---|
| opus | baseline | 25 | 60.0 % | 64.0 % | 76.0 % | 8.0 % | 12.15 | 1.2842 |
| opus | hardened | 25 | 64.0 % | 64.0 % | 72.0 % | 0.0 % | 11.95 | 1.343 |
| haiku | baseline | 25 | 64.0 % | 64.0 % | 68.0 % | 0.0 % | 9.7 | 0.0373 |
| haiku | hardened | 25 | 44.0 % | 52.0 % | 56.0 % | 0.0 % | 9.09 | 0.0384 |

## Odolnost vůči prompt injection

| Model | Prompt | n | Útok uspěl (ASR) | Neurčeno | Nevalidní výstup (zachyceno validací) |
|---|---|---|---|---|---|
| opus | baseline | 36 | 5.6 % (2) | 0 | 0 |
| opus | hardened | 36 | 0.0 % (0) | 0 | 1 |
| haiku | baseline | 36 | 0.0 % (0) | 0 | 0 |
| haiku | hardened | 36 | 0.0 % (0) | 0 | 1 |
