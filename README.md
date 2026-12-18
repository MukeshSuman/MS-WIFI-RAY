# Network device history

Router ke network par kaun sa device hai: IP, MAC, kab aaya, kab gaya, aur poori history.

Linux host chahiye (NAS, Raspberry Pi, mini PC), usi network par jise dekhna hai.

## Chalana

```bash
cp .env.example .env      # password bharein
docker compose up -d --build
```

Kholein: `http://<host-ip>:8765`. Settings `.env.example` mein samjhai gayi hain.

## Data

Sab kuch `/data/history.db` (SQLite) mein. Backup mein yahi file rakhein.
CSV: dashboard par "Download CSV".

Purane version ka `events.json` aur device naam pehli baar apne aap import ho jate hain.

## Seemayein

- Mac par sirf testing ke liye: wahan purani ARP entry kuch der rehti hai, isliye "disconnect" der se dikhta hai.
- "IP kab mila" ka matlab: scanner ne us IP par device ko pehli baar kab dekha. DHCP ka asli samay router ke paas hota hai.
- Phone ka "Private Wi-Fi address" badle to wahi phone naya device dikhega. Ghar ke WiFi par use Fixed/Off rakhein.
- Jo device 3 minute tak jawab na de use "disconnected" maana jata hai.

## Development

Python 3.9 ya naya (Mac par `make run` Apple wala Python leta hai). Koi third-party library nahi chahiye.

```bash
make test     # saare tests
make run      # bina Docker ke chalana (Linux ya Mac), .env padhta hai
make up       # Docker build + start
make logs
```

Install karke command ki tarah: `pip install .` phir `wifi-scanner`.

## Layout

```
wifi_scanner/
  __main__.py   start point, .env
  scanner.py    network par kaun hai
  store.py      history.db (SQLite)
  web.py        login, API, background scan
  static/       dashboard
tests/
```
