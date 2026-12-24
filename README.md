<p align="center">
  <img src="docs/assets/rampart-banner.svg" alt="Vigilon Rampart" width="100%">
</p>

# Vigilon Rampart

**Web application firewall with virtual patches ("shields") for known flaws**

Rampart is a reverse proxy that sits in front of a website and checks every request before the site sees it. General rules stop common attacks. Shields protect one specific flaw in one specific route, so a site can be protected until its code is fixed.

## Parts

| Folder | What it is |
|---|---|
| `waf/` | The proxy, the rules, the shields and the control API |
| `gui/` | The Rampart app: alerts, policies, logs and settings |
| `demo_shop/` | A shop that is vulnerable on purpose, its repaired version, and the attack and normal-use checks |
| `demo_clinic/` | Data for the second demo site (in progress) |
| `model_test/` | Tests of local language models on finding flaws and writing shields |
| `scripts/rampart_demo.py` | Loads shields and replays the checks |

## Results on the demo shop

13 attacks and 9 normal requests:

| Setup | Attacks stopped | Normal requests that worked |
|---|---|---|
| General rules only | 4 of 13 | 9 of 9 |
| Rules and shields | 13 of 13 | 9 of 9 |

The shields were written for these known flaws, so this shows that shields work, not how Rampart does on unknown attacks. Full output is in the `rampart_test*.txt` files.

## Run it

```bash
cp .env.example .env    # then fill in the required values
docker compose -f docker-compose.rampart.yml up -d --build
```

- Protected site: http://127.0.0.1:8000
- Rampart app: http://127.0.0.1:8080

The demo shop is vulnerable on purpose. Never put it on the internet.

## Licence

Copyright (c) 2026 Eduardo Nobre. All rights reserved. See [LICENSE](LICENSE).
