+++
title = "H2C"
description = "Request smuggling through HTTP/2 cleartext upgrades"
+++

The H2C check looks for request smuggling during HTTP/2 cleartext (h2c) upgrades. The front-end may forward an `Upgrade: h2c` request to a back-end that handles it differently.

## Tested Payloads

smugglex sends 20+ h2c payload variations including different `Connection` and `Upgrade` header combinations.

## Run

```bash
smugglex -c h2c https://target.com
```
