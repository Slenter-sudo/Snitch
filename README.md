# Snitch

Snitch finds broken authorization (BOLA and BFLA) in APIs. It plants a secret in each user's data, then tries to read it as a different user. If the secret leaks, it reports a proven breach. Status: early development (concours MVP). Folders: see contracts/README.md for the data file formats.

Demo target app (deliberately vulnerable, localhost only): see [target_app/README.md](target_app/README.md).
