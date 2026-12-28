# The certificate of the chat

What makes "Offline" of SkLoL work: a certificate for `*.sklol-chat.duckdns.org`, whose names all lead to the own computer of
whoever asks. `renew.py` gets a new one from Let's Encrypt, and `.github/workflows/renew.yml` runs it on the days 1 and 15.
SkLoL downloads `chat.bin` from here.

The file has the key too, and it is **not** a secret: everybody who has SkLoL has it. Never use the domain for anything else.

This folder is kept in the repository of SkLoL (`tools/certificate`) and is copied to `fky-kauany/sklol-chat`, which has to be
public. That one needs the token of DuckDNS as the secret `DUCKDNS_TOKEN` (Settings, Secrets and variables, Actions).

- **It failed**: GitHub sends an e-mail. There are weeks to fix it, and SkLoL goes on with the one it has.
- **It was revoked**: run it by hand (Actions, Renew, Run workflow). Each SkLoL gets the new one in less than a day.
- **To try a change**: `python renew.py test.bin --staging`, with the token in the environment.
- **To update the libraries**: change `requirements.in`, then `pip-compile --generate-hashes requirements.in`.
